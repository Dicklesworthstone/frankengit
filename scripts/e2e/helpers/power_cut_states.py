#!/usr/bin/env python3
"""frankengit-power-cut-states-suite-i3dqf: POSIX power-cut state generator and oracle.

Records real filesystem writes, renames, links, truncations, syncs, and socket replies
from a strace-traced `fg` server (with io_uring disabled via ENOSYS so no writes bypass
the trace), builds POSIX-permitted power-cut disk states on copies using deterministic
seeded cuts, prunes startup-irrelevant equivalent states, and verifies each state with
`fg doctor`, a real pinned-Git clone + `git fsck`, acknowledged-effect checks, and a
live post-recovery push.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from typing import Any

COVERAGE_STATEMENT = (
    "These states follow from the calls the server made in this run and from what POSIX allows. "
    "A disk that lies about a sync, damaged sectors and network file systems are not covered."
)

TRACE_CALLS = (
    "io_uring_setup,io_uring_enter,io_uring_register,msync,mmap,"
    "openat,open,creat,write,pwrite64,writev,pwritev,"
    "rename,renameat,renameat2,link,linkat,unlink,unlinkat,"
    "mkdir,mkdirat,fsync,fdatasync,sync_file_range,syncfs,"
    "ftruncate,sendto,sendmsg,copy_file_range"
)

REQUIRED_OPERATIONS = (
    "push",
    "merge",
    "branch_deletion",
    "token_revocation",
    "approval",
    "webhook_settlement",
    "backup",
    "first_start_existing_store",
)

MAINTENANCE_CUT_OPERATIONS = (
    "checkpoint",
    "pack_publication",
    "outbox_compaction",
    "garbage_collection",
)

SHARD_OPERATIONS: dict[str, tuple[str, ...]] = {
    "git_writes": (
        "kill9_control",
        "push",
        "branch_deletion",
    ),
    "merge_approval": (
        "kill9_control",
        "approval",
        "merge",
    ),
    "auth_startup": (
        "kill9_control",
        "token_revocation",
        "first_start_existing_store",
    ),
    "forge_auth": (
        "kill9_control",
        "approval",
        "merge",
        "token_revocation",
        "first_start_existing_store",
    ),
    "pack_publication": (
        "kill9_control",
        "pack_publication",
    ),
    "pack_planted_fault": (
        "kill9_control",
        "pack_planted_fault",
    ),
    "checkpoint": (
        "kill9_control",
        "checkpoint",
    ),
    "pack_checkpoint": (
        "kill9_control",
        "pack_publication",
        "checkpoint",
    ),
    "webhook_backup_gc": (
        "kill9_control",
        "webhook_settlement",
        "outbox_compaction",
        "backup",
        "garbage_collection",
    ),
    "all": (
        "kill9_control",
        "push",
        "branch_deletion",
        "approval",
        "merge",
        "token_revocation",
        "first_start_existing_store",
        "pack_publication",
        "checkpoint",
        "webhook_settlement",
        "outbox_compaction",
        "backup",
        "garbage_collection",
    ),
}

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_OWNER = "33333333333333333333333333333333"
PRINCIPAL_REVIEWER = "44444444444444444444444444444444"
PRINCIPAL_AGENT = "55555555555555555555555555555555"

PAGE_SIZE = 4096


class HarnessControlFailure(RuntimeError):
    """Raised when the plain kill -9 control fails (AC 4 harness error)."""


class DiskCapExceeded(RuntimeError):
    """Raised when disk consumption exceeds the configured --max-disk-mib cap (AC 6)."""


class MissingOperationCutError(RuntimeError):
    """Raised when a required DELIVER operation lacks a post-reply cut (AC 5)."""


class TracerUnavailableError(RuntimeError):
    """Raised when strace/ptrace is unavailable (AC 7 unsupported)."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_tracer_available() -> tuple[bool, str]:
    """Return (available, detail) for strace + ptrace support without passing blindly."""
    if os.environ.get("POWER_CUT_DISABLE_TRACER") == "1":
        return False, "tracer disabled via POWER_CUT_DISABLE_TRACER=1"
    strace_path = shutil.which("strace")
    if not strace_path:
        return False, "strace binary not found in PATH"
    probe = subprocess.run(
        [
            strace_path,
            "-f",
            "--seccomp-bpf",
            "-ttt",
            "-T",
            "-y",
            "-s",
            "16",
            "-e",
            "trace=io_uring_setup,fsync",
            "-e",
            "inject=io_uring_setup:error=ENOSYS",
            "-o",
            "/dev/null",
            "/bin/true",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if probe.returncode == 0:
        return True, f"strace --seccomp-bpf operational ({strace_path})"
    # Fallback check without --seccomp-bpf (still starting child under tracer).
    probe2 = subprocess.run(
        [
            strace_path,
            "-f",
            "-ttt",
            "-T",
            "-y",
            "-s",
            "16",
            "-e",
            "trace=io_uring_setup,fsync",
            "-e",
            "inject=io_uring_setup:error=ENOSYS",
            "-o",
            "/dev/null",
            "/bin/true",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if probe2.returncode == 0:
        return True, f"strace operational without --seccomp-bpf ({strace_path})"
    detail = (probe.stderr or probe2.stderr or "ptrace refused").strip().splitlines()
    return False, f"strace probe failed: {detail[0] if detail else 'unknown'}"


def strace_supports_seccomp() -> bool:
    strace_path = shutil.which("strace")
    if not strace_path:
        return False
    probe = subprocess.run(
        [
            strace_path,
            "-f",
            "--seccomp-bpf",
            "-e",
            "trace=io_uring_setup",
            "-e",
            "inject=io_uring_setup:error=ENOSYS",
            "-o",
            "/dev/null",
            "/bin/true",
        ],
        capture_output=True,
        timeout=10,
        check=False,
    )
    return probe.returncode == 0


class DiskBudget:
    """Tracks disk usage under work_root and stops with a message if --max-disk-mib is hit."""

    def __init__(self, root: Path, max_disk_mib: int) -> None:
        self.root = root
        self.max_bytes = max(1, max_disk_mib) * 1024 * 1024
        self.peak_bytes = 0

    def current_bytes(self) -> int:
        total = 0
        if not self.root.exists():
            return 0
        for dirpath, _, filenames in os.walk(self.root):
            for name in filenames:
                p = Path(dirpath) / name
                try:
                    st = p.lstat()
                    if not p.is_symlink():
                        total += st.st_size
                except OSError:
                    continue
        if total > self.peak_bytes:
            self.peak_bytes = total
        return total

    def check(self, context: str) -> int:
        used = self.current_bytes()
        if used > self.max_bytes:
            raise DiskCapExceeded(
                f"power-cut suite disk cap exceeded at {context}: "
                f"{used / (1024 * 1024):.1f} MiB > limit {self.max_bytes / (1024 * 1024):.1f} MiB"
            )
        return used


class StepLogger:
    """Writes one scrubbed NDJSON record per step (AC 9: zero secrets/repo/tenant IDs)."""

    def __init__(self, path: Path, sha: str, fg_digest: str) -> None:
        self.path = path
        self.sha = sha
        self.fg_digest = fg_digest
        self.secrets: set[str] = {TENANT_ID, REPO_ID}
        self.records: list[dict[str, Any]] = []
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("", encoding="utf-8")

    def add_secret(self, value: str) -> None:
        if value and len(value) >= 8:
            self.secrets.add(value)

    def scrub(self, text: str) -> str:
        out = text
        for secret in sorted(self.secrets, key=len, reverse=True):
            if secret in out:
                out = out.replace(secret, "<REDACTED>")
        # Also scrub bearer headers / 64-hex PATs that might appear in diagnostics.
        out = re.sub(r"fg_pat_[0-9a-fA-F]{16,}", "<REDACTED_PAT>", out)
        out = re.sub(r"fgagent_[0-9a-zA-Z_-]{16,}", "<REDACTED_AGENT_TOK>", out)
        return out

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
        extra: dict[str, Any] | None = None,
    ) -> None:
        rec: dict[str, Any] = {
            "sha": self.sha,
            "fg_digest": self.fg_digest,
            "object_format": fmt,
            "step": self.scrub(step),
            "input": self.scrub(inp),
            "expected": self.scrub(expected),
            "actual": self.scrub(actual),
            "exit_code": int(exit_code),
            "elapsed_ms": int(elapsed_ms),
        }
        if extra:
            rec["meta"] = json.loads(self.scrub(json.dumps(extra, sort_keys=True)))
        line = json.dumps(rec, sort_keys=True)
        for secret in self.secrets:
            if secret in line:
                raise AssertionError(f"NDJSON scrubbing failed for step {step}: leaked secret/ID")
        self.records.append(rec)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def verify_no_leaks(self) -> None:
        text = self.path.read_text(encoding="utf-8")
        for secret in self.secrets:
            if secret in text:
                raise AssertionError(f"NDJSON log leaked forbidden token/ID of length {len(secret)}")


# ---------------------------------------------------------------------------
# POSIX strace parser & ALICE / CrashMonkey state algebra
# ---------------------------------------------------------------------------

_LINE_RE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$")
_RESUMED_RE = re.compile(r"^<\.\.\.\s+(\w+)\s+resumed>(.*)$")
_DUR_RE = re.compile(r"<(\d+\.\d+)>$")
_FD_PATH_RE = re.compile(r"(\d+)<([^>]*)>")
_AT_PATH_RE = re.compile(r'(AT_FDCWD(?:<[^>]*>)?|\d+<[^>]*>),\s*"([^"]*)"')
_RET_RE = re.compile(r"\)\s*=\s*(-?\d+|\?)")
_PWRITE_OFFSET_RE = re.compile(r",\s*(\d+)\s*\)\s*=")
_TRUNC_LEN_RE = re.compile(r",\s*(\d+)\s*\)\s*=")


def _resolve_dirfd_path(dirfd_token: str, raw_path: str) -> str:
    if raw_path.startswith("/"):
        return os.path.normpath(raw_path)
    if "<" in dirfd_token and ">" in dirfd_token:
        base = dirfd_token.split("<", 1)[1].rsplit(">", 1)[0]
        return os.path.normpath(os.path.join(base, raw_path))
    return raw_path


def reassemble_strace_events(raw_text: str) -> list[tuple[float, float, str, str]]:
    """Join `<unfinished ...>` / `<... resumed>` strace lines and return sorted (start, end, tid, body)."""
    pending: dict[str, tuple[float, str]] = {}
    events: list[tuple[float, float, str, str]] = []
    for line in raw_text.splitlines():
        m = _LINE_RE.match(line)
        if not m:
            continue
        tid, ts_s, body = m.group(1), float(m.group(2)), m.group(3)
        if body.endswith("<unfinished ...>"):
            pending[tid] = (ts_s, body[: -len("<unfinished ...>")])
            continue
        res = _RESUMED_RE.match(body)
        if res and tid in pending:
            ts_s, head = pending.pop(tid)
            body = head + res.group(2)
        dur_m = _DUR_RE.search(body)
        end_s = ts_s + (float(dur_m.group(1)) if dur_m else 0.0)
        events.append((ts_s, end_s, tid, body))
    events.sort(key=lambda item: (item[0], item[1]))
    return events


def _rel_under(path: str, root: Path) -> str | None:
    norm_root = os.path.normpath(str(root))
    norm_path = os.path.normpath(path)
    if norm_path == norm_root:
        return "."
    prefix = norm_root + os.sep
    if norm_path.startswith(prefix):
        return norm_path[len(prefix) :]
    return None


def is_startup_relevant(rel_path: str) -> bool:
    """Return True if the store reads this path at startup/recovery; prune irrelevant scratch files."""
    if not rel_path or rel_path == ".":
        return False
    name = os.path.basename(rel_path)
    # Lock files, ephemeral staging temps, and derived combiner telemetry are not canonical open state.
    if name.endswith((".lock", ".tmp", ".pending", ".staging")):
        return False
    if name.startswith(".tmp") or ".tmp." in name:
        return False
    if "/staging/" in f"/{rel_path}/" or rel_path.startswith("staging/"):
        return False
    if rel_path == "maintenance/adaptive-combiner.json":
        return False
    return True


def is_shm_or_mmap_only(rel_path: str) -> bool:
    """Files written via shared memory (-shm) count as never synced (HOW IT WORKS #2)."""
    name = os.path.basename(rel_path)
    return name.endswith("-shm")


def parse_trace_operations(
    trace_text: str,
    storage_root: Path,
    *,
    drop_sync_matching: str | None = None,
) -> dict[str, Any]:
    """Parse a strace log into ordered filesystem/sync/reply events scoped to `storage_root`.

    If `drop_sync_matching` is set (AC 2 planted fault), ignores any fsync/fdatasync whose
    relative path contains that substring so the power-cut generator treats it as unsynced.
    """
    raw_events = reassemble_strace_events(trace_text)
    ops: list[dict[str, Any]] = []
    reply_timestamps: list[float] = []
    sync_timestamps: list[tuple[float, str, str]] = []
    io_uring_blocked = 0
    io_uring_succeeded = 0
    dropped_planted_syncs: list[str] = []

    # If `drop_sync_matching` names a published file created via link/rename from
    # a staging file, also identify that staging source so removing the single
    # file sync on the staging source propagates unsynced data to the final file.
    linked_sources_to_drop: set[str] = set()
    if drop_sync_matching:
        for _, _, _, body in raw_events:
            if "(" not in body:
                continue
            sc = body.split("(", 1)[0].strip()
            if sc in ("rename", "renameat", "renameat2", "link", "linkat"):
                pairs = _AT_PATH_RE.findall(body)
                if len(pairs) >= 2:
                    src_abs = _resolve_dirfd_path(pairs[0][0], pairs[0][1])
                    dst_abs = _resolve_dirfd_path(pairs[1][0], pairs[1][1])
                else:
                    quoted = re.findall(r'"([^"]*)"', body)
                    if len(quoted) < 2:
                        continue
                    src_abs, dst_abs = quoted[0], quoted[1]
                src_rel = _rel_under(src_abs, storage_root)
                dst_rel = _rel_under(dst_abs, storage_root)
                if dst_rel and src_rel and drop_sync_matching in dst_rel:
                    linked_sources_to_drop.add(src_rel)

    for start_ts, end_ts, tid, body in raw_events:
        if "(" not in body:
            continue
        syscall = body.split("(", 1)[0].strip()
        ret_m = _RET_RE.search(body)
        ret_code = int(ret_m.group(1)) if (ret_m and ret_m.group(1) != "?") else None

        if syscall == "io_uring_setup":
            if ret_code is not None and ret_code < 0:
                io_uring_blocked += 1
            else:
                io_uring_succeeded += 1
            continue

        # Socket reply timestamps (last write/sendto/sendmsg to a TCP/socket fd).
        if syscall in ("sendto", "sendmsg", "write", "writev"):
            fd_m = _FD_PATH_RE.search(body)
            if fd_m and (fd_m.group(2).startswith("TCP:") or fd_m.group(2).startswith("socket:")):
                if ret_code is None or ret_code >= 0:
                    reply_timestamps.append(end_ts)
                continue

        if ret_code is not None and ret_code < 0:
            continue

        if syscall in ("write", "pwrite64", "writev", "pwritev", "ftruncate", "copy_file_range"):
            fd_m = _FD_PATH_RE.search(body)
            if not fd_m:
                continue
            rel = _rel_under(fd_m.group(2), storage_root)
            if rel is None or rel == ".":
                continue
            offset = None
            if syscall == "pwrite64":
                off_m = _PWRITE_OFFSET_RE.search(body)
                if off_m:
                    offset = int(off_m.group(1))
            elif syscall == "ftruncate":
                tr_m = _TRUNC_LEN_RE.search(body)
                if tr_m:
                    offset = int(tr_m.group(1))
            ops.append(
                {
                    "ts": start_ts,
                    "end_ts": end_ts,
                    "tid": tid,
                    "kind": "write" if syscall != "ftruncate" else "truncate",
                    "syscall": syscall,
                    "rel": rel,
                    "offset": offset,
                    "length": ret_code if (syscall != "ftruncate" and ret_code and ret_code > 0) else None,
                }
            )
            continue

        if syscall in ("mmap", "msync"):
            fd_m = _FD_PATH_RE.search(body)
            if fd_m:
                rel = _rel_under(fd_m.group(2), storage_root)
                if rel and rel != ".":
                    ops.append(
                        {
                            "ts": start_ts,
                            "end_ts": end_ts,
                            "tid": tid,
                            "kind": "mmap",
                            "syscall": syscall,
                            "rel": rel,
                        }
                    )
            continue

        if syscall in ("fsync", "fdatasync", "sync_file_range", "syncfs"):
            if syscall == "syncfs":
                ops.append({"ts": start_ts, "end_ts": end_ts, "tid": tid, "kind": "syncfs", "syscall": syscall, "rel": "."})
                sync_timestamps.append((end_ts, syscall, "."))
                continue
            fd_m = _FD_PATH_RE.search(body)
            if not fd_m:
                continue
            rel = _rel_under(fd_m.group(2), storage_root)
            if rel is None:
                continue
            if drop_sync_matching and (
                drop_sync_matching in rel or rel in linked_sources_to_drop
            ):
                dropped_planted_syncs.append(rel)
                continue
            ops.append(
                {
                    "ts": start_ts,
                    "end_ts": end_ts,
                    "tid": tid,
                    "kind": "sync",
                    "syscall": syscall,
                    "rel": rel,
                }
            )
            sync_timestamps.append((end_ts, syscall, rel))
            continue

        if syscall in ("rename", "renameat", "renameat2", "link", "linkat"):
            pairs = _AT_PATH_RE.findall(body)
            if len(pairs) >= 2:
                src_abs = _resolve_dirfd_path(pairs[0][0], pairs[0][1])
                dst_abs = _resolve_dirfd_path(pairs[1][0], pairs[1][1])
            else:
                quoted = re.findall(r'"([^"]*)"', body)
                if len(quoted) < 2:
                    continue
                src_abs, dst_abs = quoted[0], quoted[1]
            src_rel = _rel_under(src_abs, storage_root)
            dst_rel = _rel_under(dst_abs, storage_root)
            if dst_rel and dst_rel != ".":
                ops.append(
                    {
                        "ts": start_ts,
                        "end_ts": end_ts,
                        "tid": tid,
                        "kind": "rename" if syscall.startswith("rename") else "link",
                        "syscall": syscall,
                        "src_rel": src_rel,
                        "rel": dst_rel,
                        "dir_rel": os.path.dirname(dst_rel) or ".",
                    }
                )
            continue

        if syscall in ("openat", "open", "creat"):
            if "O_CREAT" not in body and syscall != "creat":
                continue
            pairs = _AT_PATH_RE.findall(body)
            if pairs:
                abs_p = _resolve_dirfd_path(pairs[0][0], pairs[0][1])
            else:
                quoted = re.findall(r'"([^"]*)"', body)
                if not quoted:
                    continue
                abs_p = quoted[0]
            rel = _rel_under(abs_p, storage_root)
            if rel and rel != ".":
                ops.append(
                    {
                        "ts": start_ts,
                        "end_ts": end_ts,
                        "tid": tid,
                        "kind": "creat",
                        "syscall": syscall,
                        "rel": rel,
                        "dir_rel": os.path.dirname(rel) or ".",
                    }
                )
            continue

        if syscall in ("unlink", "unlinkat"):
            pairs = _AT_PATH_RE.findall(body)
            if pairs:
                abs_p = _resolve_dirfd_path(pairs[0][0], pairs[0][1])
            else:
                quoted = re.findall(r'"([^"]*)"', body)
                if not quoted:
                    continue
                abs_p = quoted[0]
            rel = _rel_under(abs_p, storage_root)
            if rel and rel != ".":
                ops.append(
                    {
                        "ts": start_ts,
                        "end_ts": end_ts,
                        "tid": tid,
                        "kind": "unlink",
                        "syscall": syscall,
                        "rel": rel,
                        "dir_rel": os.path.dirname(rel) or ".",
                    }
                )

    return {
        "ops": ops,
        "reply_timestamps": reply_timestamps,
        "sync_timestamps": sync_timestamps,
        "io_uring_blocked": io_uring_blocked,
        "io_uring_succeeded": io_uring_succeeded,
        "dropped_planted_syncs": dropped_planted_syncs,
    }


def evaluate_cut_durability(
    trace_info: dict[str, Any],
    before_files: set[str],
    after_files: set[str],
    *,
    cut_ts: float | None = None,
) -> dict[str, Any]:
    """Compute synced vs unsynced files up to `cut_ts` (default: end of trace).

    POSIX rules (HOW IT WORKS #2):
    - A file write/truncate is durable iff a sync of that file returned after it.
    - A newly created/renamed/linked name is durable iff its parent dir was synced after it.
    - `-shm` and mmap-written files ALWAYS count as unsynced.
    """
    dirty_data: set[str] = set()
    unsynced_names: dict[str, str] = {}
    mmap_touched: set[str] = set()
    synced_files: set[str] = set()
    synced_dirs: set[str] = set()
    written_files: set[str] = set()
    existed_at_cut: set[str] = set(before_files)

    for ev in trace_info["ops"]:
        if cut_ts is not None and ev["ts"] > cut_ts:
            break
        kind = ev["kind"]
        rel = ev["rel"]
        if kind in ("write", "truncate"):
            written_files.add(rel)
            existed_at_cut.add(rel)
            if is_shm_or_mmap_only(rel):
                mmap_touched.add(rel)
            else:
                dirty_data.add(rel)
        elif kind == "mmap":
            if is_shm_or_mmap_only(rel):
                mmap_touched.add(rel)
        elif kind == "creat":
            existed_at_cut.add(rel)
            if rel not in before_files:
                unsynced_names[rel] = ev.get("dir_rel", os.path.dirname(rel) or ".")
        elif kind in ("rename", "link"):
            src_rel = ev.get("src_rel")
            existed_at_cut.add(rel)
            if src_rel and kind == "rename":
                existed_at_cut.discard(src_rel)
            if src_rel and src_rel in dirty_data:
                dirty_data.add(rel)
                if kind == "rename":
                    dirty_data.discard(src_rel)
            if src_rel and src_rel in unsynced_names and kind == "rename":
                unsynced_names.pop(src_rel, None)
            unsynced_names[rel] = ev.get("dir_rel", os.path.dirname(rel) or ".")
            written_files.add(rel)
        elif kind == "unlink":
            existed_at_cut.discard(rel)
            dirty_data.discard(rel)
            unsynced_names.pop(rel, None)
        elif kind == "sync":
            if is_shm_or_mmap_only(rel):
                continue
            synced_files.add(rel)
            dirty_data.discard(rel)
            synced_dirs.add(rel)
            for name_rel in [k for k, d in unsynced_names.items() if d == rel]:
                unsynced_names.pop(name_rel, None)
        elif kind == "syncfs":
            dirty_data.clear()
            unsynced_names.clear()

    created_after_cut = (
        sorted(rel for rel in after_files if rel not in existed_at_cut)
        if cut_ts is not None
        else []
    )
    created_after_set = set(created_after_cut)
    visible_files = before_files | (after_files - created_after_set)

    # Any -shm file present in visible files ALWAYS counts as never synced.
    for rel in visible_files:
        if is_shm_or_mmap_only(rel):
            mmap_touched.add(rel)

    all_unsynced = (dirty_data | set(unsynced_names.keys()) | mmap_touched) & visible_files
    relevant_unsynced = sorted(p for p in all_unsynced if is_startup_relevant(p))
    pruned_irrelevant = sorted(p for p in all_unsynced if not is_startup_relevant(p))

    return {
        "cut_ts": cut_ts,
        "written_files": sorted(written_files),
        "synced_files": sorted(synced_files),
        "synced_dirs": sorted(synced_dirs),
        "dirty_data": sorted(dirty_data),
        "unsynced_names": sorted(unsynced_names.keys()),
        "mmap_or_shm": sorted(mmap_touched),
        "created_after_cut": created_after_cut,
        "all_unsynced": sorted(all_unsynced),
        "relevant_unsynced": relevant_unsynced,
        "pruned_irrelevant": pruned_irrelevant,
    }


def snapshot_file_map(root: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not root.exists():
        return out
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            rel = str(p.relative_to(root))
            try:
                out[rel] = p.read_bytes()
            except OSError:
                continue
    return out


def plan_power_cut_states(
    before_map: dict[str, bytes],
    after_map: dict[str, bytes],
    cut_eval: dict[str, Any],
    *,
    seed: int,
    random_samples: int = 2,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build deterministic pruned candidate disk states for one cut (HOW IT WORKS #3 & STATE COUNT).

    Returns (states, state_counts), where each state has:
      - `name`: deterministic label
      - `files`: dict[rel, bytes | None] (None means absent)
      - `signature`: SHA-256 of startup-relevant file digests (used for equivalence pruning)
    """
    relevant_unsynced: list[str] = cut_eval["relevant_unsynced"]
    all_unsynced: list[str] = cut_eval["all_unsynced"]
    created_after_cut: set[str] = set(cut_eval.get("created_after_cut", []))
    base_after_map: dict[str, bytes] = {
        k: v for k, v in after_map.items() if k not in created_after_cut
    }

    # Combinatorial upper bound across all unsynced files (including startup-irrelevant ones).
    possible_total = 1 << min(len(all_unsynced), 30)

    def make_state(name: str, overrides: dict[str, bytes | None]) -> dict[str, Any]:
        full_overrides: dict[str, bytes | None] = {rel: None for rel in created_after_cut}
        full_overrides.update(overrides)
        files: dict[str, bytes | None] = dict(base_after_map)
        for rel, val in overrides.items():
            if val is None:
                files.pop(rel, None)
            else:
                files[rel] = val
        # Equivalence-class signature considers ONLY startup-relevant files.
        h = hashlib.sha256()
        for rel in sorted(k for k in files if is_startup_relevant(k)):
            data = files[rel]
            assert data is not None
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(hashlib.sha256(data).digest())
        return {
            "name": name,
            "overrides": full_overrides,
            "files": files,
            "signature": h.hexdigest(),
        }

    candidates: list[dict[str, Any]] = []

    # 1. Nothing unsynced survived (`all_dropped`).
    drop_all_ov: dict[str, bytes | None] = {}
    for rel in relevant_unsynced:
        if is_shm_or_mmap_only(rel):
            # Reverts -shm to pre-op state (or empty if newly created).
            drop_all_ov[rel] = before_map.get(rel, b"")
        else:
            drop_all_ov[rel] = before_map.get(rel)
    candidates.append(make_state("all_dropped", drop_all_ov))

    # 2. Everything survived (`all_kept`).
    candidates.append(make_state("all_kept", {}))

    # 3. Each single unsynced file left behind (`drop_one:<rel>`).
    for rel in relevant_unsynced:
        val = before_map.get(rel, b"") if is_shm_or_mmap_only(rel) else before_map.get(rel)
        candidates.append(make_state(f"drop_one:{rel}", {rel: val}))

    # 4. Each single unsynced file kept (`keep_one:<rel>`).
    for rel in relevant_unsynced:
        ov = dict(drop_all_ov)
        if rel in after_map:
            ov[rel] = after_map[rel]
        else:
            ov.pop(rel, None)
        candidates.append(make_state(f"keep_one:{rel}", ov))

    # 5. Seeded random 4 KiB page subsets for unsynced multi-page files.
    rng = random.Random(seed)
    multi_page_unsynced = [
        rel
        for rel in relevant_unsynced
        if not is_shm_or_mmap_only(rel)
        and max(len(before_map.get(rel, b"")), len(after_map.get(rel, b""))) >= PAGE_SIZE
        and before_map.get(rel, b"") != after_map.get(rel, b"")
    ]
    for sample_idx in range(random_samples):
        if not multi_page_unsynced:
            break
        ov: dict[str, bytes | None] = {}
        changed_summary = []
        for rel in multi_page_unsynced:
            old_b = before_map.get(rel, b"")
            new_b = after_map.get(rel, b"")
            n_pages = (max(len(old_b), len(new_b)) + PAGE_SIZE - 1) // PAGE_SIZE
            diff_pages = [
                p
                for p in range(n_pages)
                if old_b[p * PAGE_SIZE : (p + 1) * PAGE_SIZE]
                != new_b[p * PAGE_SIZE : (p + 1) * PAGE_SIZE]
            ]
            if not diff_pages:
                continue
            buf = bytearray(old_b)
            if len(new_b) > len(buf):
                buf.extend(b"\x00" * (len(new_b) - len(buf)))
            kept = [p for p in diff_pages if rng.random() < 0.5]
            if not kept and diff_pages:
                kept = [diff_pages[0]]
            for p in kept:
                s = p * PAGE_SIZE
                e = min(len(new_b), (p + 1) * PAGE_SIZE)
                if e > s:
                    buf[s:e] = new_b[s:e]
            # Trim to new_b len if all trailing pages were zeroed and old_b was longer.
            target_len = max(len(old_b), max((p + 1) * PAGE_SIZE for p in kept))
            target_len = min(target_len, max(len(old_b), len(new_b)))
            ov[rel] = bytes(buf[:target_len])
            changed_summary.append(f"{rel}:{len(kept)}/{len(diff_pages)}p")
        if ov:
            candidates.append(
                make_state(f"rand_pages:seed={seed}:i={sample_idx}({','.join(changed_summary)})", ov)
            )

    # Deduplicate by startup-relevant equivalence signature while preserving deterministic order.
    unique_states: list[dict[str, Any]] = []
    seen_sigs: set[str] = set()
    for state in candidates:
        sig = state["signature"]
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        unique_states.append(state)

    possible_total = max(possible_total, len(candidates))
    counts = {
        "possible": possible_total,
        "generated_raw": len(candidates),
        "pruned_unique": len(unique_states),
        "built": len(unique_states),
        "pruned_irrelevant_files": len(cut_eval["pruned_irrelevant"]),
        "relevant_unsynced_files": len(relevant_unsynced),
        "selection_policy": (
            f"all_dropped + all_kept + drop_one + keep_one + {random_samples} seeded 4KiB page subsets "
            f"(seed={seed}), deduplicated by startup-relevant file content signature"
        ),
    }
    return unique_states, counts


def materialize_state(after_root: Path, state: dict[str, Any], dest_root: Path) -> None:
    if dest_root.exists():
        shutil.rmtree(dest_root)
    shutil.copytree(after_root, dest_root, symlinks=True)
    for rel, content in state["overrides"].items():
        target = dest_root / rel
        if content is None:
            if target.exists():
                target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)


def check_required_operations_covered(
    recorded_post_reply_ops: set[str],
    required_ops: tuple[str, ...] = REQUIRED_OPERATIONS,
) -> None:
    """Fail closed naming any required DELIVER operation lacking a post-reply cut (AC 5)."""
    missing = [op for op in required_ops if op not in recorded_post_reply_ops]
    if missing:
        raise MissingOperationCutError(
            f"required DELIVER operation(s) missing post-reply power-cut coverage: {', '.join(missing)}"
        )


# ---------------------------------------------------------------------------
# Subprocess, Git oracle, HTTP, and webhook helpers
# ---------------------------------------------------------------------------


def git_env(git_bin: Path, home: Path, *, token: str | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
        "GIT_AUTHOR_NAME": "PowerCut",
        "GIT_AUTHOR_EMAIL": "powercut@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "PowerCut",
        "GIT_COMMITTER_EMAIL": "powercut@example.invalid",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
    }
    libexec = git_bin.resolve().parent.parent / "libexec" / "git-core"
    if libexec.is_dir():
        env["GIT_EXEC_PATH"] = str(libexec)
    if token is not None:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {token}"
    return env


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        check=False,
    )


def run_traced_cmd(
    argv: list[str],
    trace_out: Path,
    *,
    use_seccomp: bool,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 90,
    kill_on_sync_when: int | None = None,
    kill_on_sync_path: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = ["strace", "-f"]
    if use_seccomp:
        cmd.append("--seccomp-bpf")
    cmd += [
        "-ttt",
        "-T",
        "-y",
        "-s",
        "64",
        "-e",
        f"trace={TRACE_CALLS}",
        "-e",
        "inject=io_uring_setup:error=ENOSYS",
        "-o",
        str(trace_out),
    ]
    if kill_on_sync_path is not None:
        cmd += ["-P", str(kill_on_sync_path)]
    if kill_on_sync_when is not None:
        cmd += ["-e", f"inject=fsync,fdatasync:signal=KILL:when={kill_on_sync_when}"]
    cmd += [
        "--",
        *argv,
    ]
    return run_cmd(cmd, cwd=cwd, env=env, timeout=timeout)


def make_credentials_file(
    fg_bin: Path,
    storage: Path,
    creds_path: Path,
    owner_token: str,
    reviewer_token: str,
) -> str:
    hdr = run_cmd(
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
    if hdr.returncode != 0:
        raise RuntimeError(f"print-credentials-header failed: {hdr.stdout} {hdr.stderr}")
    header_line = [
        line.strip()
        for line in hdr.stdout.splitlines()
        if line.strip().startswith("frankengit-http-credentials-v1 ")
    ][0]
    incarnation = header_line.split()[3]
    rows = sorted(
        [
            (
                sha256_bytes(owner_token.encode("ascii")),
                PRINCIPAL_OWNER,
                "read,receive,issues-read,issues-write,pulls-read,pulls-write,reviews-read,merges-write",
            ),
            (
                sha256_bytes(reviewer_token.encode("ascii")),
                PRINCIPAL_REVIEWER,
                "read,pulls-read,reviews-read,reviews-write",
            ),
        ]
    )
    content = header_line + "\n" + "".join(f"{d} {p} {s}\n" for d, p, s in rows)
    creds_path.parent.mkdir(parents=True, exist_ok=True)
    if creds_path.exists():
        creds_path.unlink()
    fd = os.open(creds_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return incarnation


def start_http_server(
    fg_bin: Path,
    storage: Path,
    creds_path: Path,
    stop_file: Path,
    err_log: Path,
    *,
    strace_out: Path | None = None,
    use_seccomp: bool = True,
    allow_receive: bool = True,
    allow_pulls: bool = True,
    kill_on_sync_when: int | None = None,
    kill_on_sync_path: Path | None = None,
) -> tuple[subprocess.Popen[str], Any, str]:
    if stop_file.exists():
        stop_file.unlink()
    fg_argv = [
        str(fg_bin),
        "serve-http",
        str(storage),
        TENANT_ID,
        REPO_ID,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_path),
        "--continuous",
        "--stop-file",
        str(stop_file),
    ]
    if allow_receive:
        fg_argv.append("--allow-receive")
    if allow_pulls:
        fg_argv.extend(["--allow-pulls", "--allow-issues", "--allow-outcomes"])
    if strace_out is not None:
        cmd = ["strace", "-f"]
        if use_seccomp:
            cmd.append("--seccomp-bpf")
        cmd += [
            "-ttt",
            "-T",
            "-y",
            "-s",
            "64",
            "-e",
            f"trace={TRACE_CALLS}",
            "-e",
            "inject=io_uring_setup:error=ENOSYS",
            "-o",
            str(strace_out),
        ]
        if kill_on_sync_path is not None:
            cmd += ["-P", str(kill_on_sync_path)]
        if kill_on_sync_when is not None:
            cmd += ["-e", f"inject=fsync,fdatasync:signal=KILL:when={kill_on_sync_when}"]
        cmd += [
            "--",
            *fg_argv,
        ]
    else:
        cmd = fg_argv
    err_fh = err_log.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=err_fh,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 30.0
    ready_url: str | None = None
    assert proc.stdout is not None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err_fh.flush()
            err_txt = err_log.read_text(encoding="utf-8", errors="replace")[-600:]
            err_fh.close()
            raise RuntimeError(f"fg serve-http exited early ({proc.returncode}): {err_txt}")
        line = proc.stdout.readline()
        if not line:
            time.sleep(0.02)
            continue
        stripped = line.strip()
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                if "url" in obj:
                    ready_url = str(obj["url"])
                    break
            except json.JSONDecodeError:
                pass
    if not ready_url:
        proc.kill()
        proc.wait(timeout=5)
        err_fh.close()
        raise RuntimeError("timed out waiting for fg serve-http ready JSON")
    return proc, err_fh, ready_url


def stop_http_server(
    proc: subprocess.Popen[str],
    err_fh: Any,
    stop_file: Path,
    *,
    kill: bool = False,
) -> int:
    try:
        if kill:
            proc.send_signal(signal.SIGKILL)
        else:
            stop_file.write_text("stop\n", encoding="utf-8")
        try:
            rc = proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait(timeout=5)
    finally:
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        try:
            err_fh.close()
        except OSError:
            pass
    return rc


def http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    token: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
    key: str | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    headers: dict[str, str] = {
        "Authorization": f"Bearer {token}",
        "Connection": "close",
    }
    if content_type:
        headers["Content-Type"] = content_type
    if key:
        headers["Idempotency-Key"] = key
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, raw, resp_headers
    finally:
        conn.close()


def parse_multipart_bundle(content_type: str, raw: bytes) -> tuple[dict[str, Any], bytes]:
    m = re.search(r'boundary="?([^";\s]+)"?', content_type)
    if not m:
        raise ValueError(f"missing multipart boundary in {content_type!r}")
    boundary = ("--" + m.group(1)).encode("ascii")
    parts = raw.split(boundary)
    meta: dict[str, Any] | None = None
    bundle: bytes | None = None
    for part in parts[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        hdr_raw, _, payload = part.partition(b"\r\n\r\n")
        hdr_text = hdr_raw.decode("utf-8", errors="replace").lower()
        if 'name="metadata"' in hdr_text or "application/json" in hdr_text:
            meta = json.loads(payload.decode("utf-8"))
        elif 'name="bundle"' in hdr_text or "application/octet-stream" in hdr_text:
            bundle = payload
    if meta is None or bundle is None:
        raise ValueError("multipart response missing metadata or bundle part")
    return meta, bundle


def encode_multipart(form_urlencoded: str, bundle: bytes) -> tuple[str, bytes]:
    boundary = "----FrankenGitPowerCutBoundary7f9a"
    chunks = [
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="command"\r\n'
        f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        f"{form_urlencoded}\r\n".encode("utf-8"),
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="bundle"; filename="candidate.bundle"\r\n'
        f"Content-Type: application/x-git-bundle\r\n\r\n".encode("utf-8"),
        bundle,
        f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


class LocalWebhookReceiver:
    def __init__(self) -> None:
        self.received: list[bytes] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                outer.received.append(self.rfile.read(length))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/hook"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> LocalWebhookReceiver:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


# ---------------------------------------------------------------------------
# Recovery oracle per reconstructed disk state (HOW IT WORKS #5)
# ---------------------------------------------------------------------------


def verify_recovered_state(
    *,
    fg_bin: Path,
    git_bin: Path,
    state_dir: Path,
    scratch_dir: Path,
    fmt: str,
    owner_token: str,
    reviewer_token: str,
    expected_check: dict[str, Any],
    allow_clean_refusal: bool = False,
) -> dict[str, Any]:
    """Run fg doctor, live git clone + git fsck, expected-effect check, and a new post-recovery push."""
    scratch_dir.mkdir(parents=True, exist_ok=True)
    home = scratch_dir / "home"
    home.mkdir(exist_ok=True)

    # 1. fg doctor (must exit 0 or refuse cleanly in words, never panic/crash).
    # On a stale -shm power-cut state, strictly read-only doctor intentionally returns
    # FG_DOCTOR_READ_ONLY_WAL_RECOVERY_REQUIRED rather than mutating -shm in place;
    # in that case verify recovery agreement with `--allow-open-repair` on a fresh copy.
    doc_proc = run_cmd([str(fg_bin), "doctor", str(state_dir), TENANT_ID, REPO_ID, "--json"])
    doc_out = (doc_proc.stdout + "\n" + doc_proc.stderr).strip()
    if "panicked at" in doc_out or doc_proc.returncode < 0:
        return {
            "ok": False,
            "reason": f"fg doctor panicked/crashed (rc={doc_proc.returncode}): {doc_out[:240]}",
            "doctor_rc": doc_proc.returncode,
            "clone_rc": None,
        }
    effective_doctor_rc = doc_proc.returncode
    effective_doctor_out = doc_out
    if doc_proc.returncode != 0 and "FG_DOCTOR_READ_ONLY_WAL_RECOVERY_REQUIRED" in doc_out:
        doc_copy = scratch_dir / "doctor_wal_recovery_copy"
        if doc_copy.exists():
            shutil.rmtree(doc_copy)
        shutil.copytree(state_dir, doc_copy, symlinks=True)
        rec_proc = run_cmd(
            [
                str(fg_bin),
                "doctor",
                str(doc_copy),
                TENANT_ID,
                REPO_ID,
                "--allow-open-repair",
                "--json",
            ]
        )
        shutil.rmtree(doc_copy, ignore_errors=True)
        effective_doctor_rc = rec_proc.returncode
        effective_doctor_out = (rec_proc.stdout + "\n" + rec_proc.stderr).strip()

    # 2. Try starting fg serve-http + real git clone + git fsck.
    creds = scratch_dir / "verify.creds"
    stop_f = scratch_dir / "verify.stop"
    err_f = scratch_dir / "verify.err"
    clone_dir = scratch_dir / "clone"
    env_auth = git_env(git_bin, home, token=owner_token)

    try:
        make_credentials_file(fg_bin, state_dir, creds, owner_token, reviewer_token)
        proc, fh, url = start_http_server(
            fg_bin, state_dir, creds, stop_f, err_f, allow_pulls=bool(expected_check.get("expect_pr_approved") or expected_check.get("revoked_token"))
        )
    except Exception as exc:
        if effective_doctor_rc == 0:
            return {
                "ok": False,
                "reason": f"fg doctor exited 0 on a store that serve-http refused to open: {exc}",
                "doctor_rc": 0,
                "clone_rc": 2,
            }
        if allow_clean_refusal and bool(effective_doctor_out):
            return {
                "ok": True,
                "clean_refusal": True,
                "doctor_rc": effective_doctor_rc,
                "clone_rc": 2,
                "reason": "store refused cleanly in words by both doctor and serve-http",
            }
        return {
            "ok": False,
            "reason": f"store failed to open after cut (doctor_rc={effective_doctor_rc}): {exc}",
            "doctor_rc": effective_doctor_rc,
            "clone_rc": 2,
        }

    try:
        clone_proc = run_cmd([str(git_bin), "clone", url, str(clone_dir)], env=env_auth)
        if clone_proc.returncode != 0:
            if effective_doctor_rc == 0:
                return {
                    "ok": False,
                    "reason": (
                        f"fg doctor exited 0 but real git clone failed (rc={clone_proc.returncode}): "
                        f"{clone_proc.stderr.strip()[:240]}"
                    ),
                    "doctor_rc": 0,
                    "clone_rc": clone_proc.returncode,
                }
            if allow_clean_refusal and bool(effective_doctor_out):
                return {
                    "ok": True,
                    "clean_refusal": True,
                    "doctor_rc": effective_doctor_rc,
                    "clone_rc": clone_proc.returncode,
                    "reason": "store refused cleanly by both doctor and clone",
                }
            return {
                "ok": False,
                "reason": f"git clone failed (rc={clone_proc.returncode}, doctor_rc={effective_doctor_rc}): {clone_proc.stderr.strip()[:200]}",
                "doctor_rc": effective_doctor_rc,
                "clone_rc": clone_proc.returncode,
            }

        # Check doctor/clone agreement when clone succeeded.
        if effective_doctor_rc != 0:
            return {
                "ok": False,
                "reason": f"git clone succeeded but fg doctor exited {effective_doctor_rc}: {effective_doctor_out[:240]}",
                "doctor_rc": effective_doctor_rc,
                "clone_rc": 0,
            }

        # 3. git fsck on the fresh clone.
        fsck_proc = run_cmd([str(git_bin), "fsck", "--full", "--strict"], cwd=clone_dir, env=env_auth)
        if fsck_proc.returncode != 0:
            return {
                "ok": False,
                "reason": f"git fsck failed on clone: {fsck_proc.stderr.strip()[:240]}",
                "doctor_rc": doc_proc.returncode,
                "clone_rc": 0,
            }

        # 4. Verify acknowledged effect before the cut.
        ls_proc = run_cmd([str(git_bin), "ls-remote", url], env=env_auth)
        refs_map: dict[str, str] = {}
        for line in ls_proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                refs_map[parts[1].strip()] = parts[0].strip()

        parsed = urllib.parse.urlparse(url)
        host, port, route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")

        for ref_name, want_oid in expected_check.get("refs_equal", {}).items():
            got_oid = refs_map.get(ref_name)
            if got_oid != want_oid:
                return {
                    "ok": False,
                    "reason": f"acknowledged ref {ref_name} lost/mismatched: expected {want_oid[:12]}, got {str(got_oid)[:12]}",
                    "doctor_rc": 0,
                    "clone_rc": 0,
                }

        for ref_name in expected_check.get("refs_absent", []):
            if ref_name in refs_map:
                return {
                    "ok": False,
                    "reason": f"acknowledged branch deletion reverted: {ref_name} reappeared",
                    "doctor_rc": 0,
                    "clone_rc": 0,
                }

        if expected_check.get("expect_pr_approved"):
            st_r, body_r, _ = http_req(host, port, "GET", f"{route}/api/v1/pulls/1/reviews", owner_token)
            body_txt = body_r.decode("utf-8", errors="replace")
            if st_r != 200 or "approv" not in body_txt.lower():
                return {
                    "ok": False,
                    "reason": f"acknowledged PR approval lost after power cut (status={st_r})",
                    "doctor_rc": 0,
                    "clone_rc": 0,
                }

        revoked_tok = expected_check.get("revoked_token")
        if revoked_tok:
            st_rev, _, _ = http_req(host, port, "GET", f"{route}/api/v1/pulls", revoked_tok)
            if st_rev != 401:
                return {
                    "ok": False,
                    "reason": f"acknowledged token revocation lost: revoked token returned HTTP {st_rev} instead of 401",
                    "doctor_rc": 0,
                    "clone_rc": 0,
                }

        # 5. Live post-recovery push MUST succeed!
        post_branch = f"refs/heads/post-recovery-{secrets.token_hex(4)}"
        (clone_dir / "post_recovery.txt").write_text(f"recovered-{time.time_ns()}\n", encoding="utf-8")
        add_p = run_cmd([str(git_bin), "add", "post_recovery.txt"], cwd=clone_dir, env=env_auth)
        com_p = run_cmd([str(git_bin), "commit", "-q", "-m", "post-recovery write"], cwd=clone_dir, env=env_auth)
        if add_p.returncode != 0 or com_p.returncode != 0:
            return {
                "ok": False,
                "reason": f"post-recovery commit prep failed: {com_p.stderr.strip()[:200]}",
                "doctor_rc": 0,
                "clone_rc": 0,
            }
        new_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=clone_dir, env=env_auth).stdout.strip()
        push_p = run_cmd([str(git_bin), "push", "origin", f"HEAD:{post_branch}"], cwd=clone_dir, env=env_auth)
        if push_p.returncode != 0:
            return {
                "ok": False,
                "reason": f"post-recovery push failed (rc={push_p.returncode}): {push_p.stderr.strip()[:240]}",
                "doctor_rc": 0,
                "clone_rc": 0,
            }
        ls_after = run_cmd([str(git_bin), "ls-remote", url, post_branch], env=env_auth)
        if new_oid not in ls_after.stdout:
            return {
                "ok": False,
                "reason": f"post-recovery push was not visible on {post_branch}",
                "doctor_rc": 0,
                "clone_rc": 0,
            }
    finally:
        stop_http_server(proc, fh, stop_f)

    # 6. Post-stop CLI verification (e.g., webhook outbox settled / compacted).
    if expected_check.get("expect_outbox_empty"):
        ob = run_cmd(
            [
                str(fg_bin),
                "webhook",
                "outbox",
                str(state_dir),
                TENANT_ID,
                REPO_ID,
                "--trusted-local",
                "--object-format",
                fmt,
            ]
        )
        if ob.returncode != 0:
            return {
                "ok": False,
                "reason": f"fg webhook outbox failed after cut: {ob.stderr.strip()[:200]}",
                "doctor_rc": 0,
                "clone_rc": 0,
            }
        entries = json.loads(ob.stdout).get("entries", [])
        if entries:
            return {
                "ok": False,
                "reason": f"acknowledged webhook settlement/compaction reverted: {len(entries)} outbox entries reappeared",
                "doctor_rc": 0,
                "clone_rc": 0,
            }

    return {"ok": True, "doctor_rc": 0, "clone_rc": 0}


# ---------------------------------------------------------------------------
# Repository seed & operation runners
# ---------------------------------------------------------------------------


def seed_repository(
    fg_bin: Path,
    git_bin: Path,
    area: Path,
    fmt: str,
    owner_token: str,
    reviewer_token: str,
) -> dict[str, Any]:
    area.mkdir(parents=True, exist_ok=True)
    storage = area / "node"
    home = area / "home"
    home.mkdir(exist_ok=True)
    src = area / "src"
    src.mkdir(exist_ok=True)
    env = git_env(git_bin, home)

    init_args = ["init", "-q", "-b", "main"]
    if fmt == "sha256":
        init_args.append("--object-format=sha256")
    r = run_cmd([str(git_bin), *init_args, str(src)], env=env)
    if r.returncode != 0:
        raise RuntimeError(f"git init failed: {r.stderr}")
    (src / "README.md").write_text("seed\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "."], cwd=src, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-q", "-m", "seed"], cwd=src, env=env).returncode == 0
    main_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=src, env=env).stdout.strip()

    assert run_cmd([str(git_bin), "checkout", "-q", "-b", "topic-delete"], cwd=src, env=env).returncode == 0
    (src / "del.txt").write_text("delete-me\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "."], cwd=src, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-q", "-m", "del"], cwd=src, env=env).returncode == 0

    assert run_cmd([str(git_bin), "checkout", "-q", "main"], cwd=src, env=env).returncode == 0
    assert run_cmd([str(git_bin), "checkout", "-q", "-b", "topic-pr"], cwd=src, env=env).returncode == 0
    (src / "pr.txt").write_text("pr-change\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "."], cwd=src, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-q", "-m", "pr"], cwd=src, env=env).returncode == 0
    pr_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=src, env=env).stdout.strip()
    assert run_cmd([str(git_bin), "checkout", "-q", "main"], cwd=src, env=env).returncode == 0

    r_init = run_cmd([str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt])
    if r_init.returncode != 0:
        raise RuntimeError(f"fg init failed: {r_init.stdout} {r_init.stderr}")
    r_imp = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_OWNER,
            f"seed-{fmt}",
            str(src / ".git"),
        ]
    )
    if r_imp.returncode != 0:
        raise RuntimeError(f"fg import failed: {r_imp.stdout} {r_imp.stderr}")

    creds = area / "http.creds"
    incarnation = make_credentials_file(fg_bin, storage, creds, owner_token, reviewer_token)
    return {
        "storage": storage,
        "src": src,
        "home": home,
        "creds": creds,
        "incarnation": incarnation,
        "main_oid": main_oid,
        "pr_oid": pr_oid,
    }


def run_mid_checkpoint_torn_db_cut(
    *,
    op_name: str,
    cut_label: str,
    fg_bin: Path,
    git_bin: Path,
    fmt: str,
    area: Path,
    seed_storage: Path,
    src: Path,
    base_oid: str,
    home: Path,
    owner_token: str,
    reviewer_token: str,
    seed: int,
    use_seccomp: bool,
    disk_budget: DiskBudget,
    logger: StepLogger,
    num_pushes: int = 4,
    num_states: int = 4,
    expect_failure: bool = False,
) -> dict[str, Any]:
    """Real mid-checkpoint cut using `strace -P authority.fsqlite -e inject=fsync,fdatasync:signal=KILL:when=1`.

    Pass 1 runs an unkilled traced checkpoint to determine from the actual syscall trace
    whether `authority.fsqlite-wal` was synced before the first DB write during checkpoint.
    Pass 2 kills the server on entering the FIRST sync of `authority.fsqlite`, capturing
    the genuine on-disk files at that exact instant, diffs the written-but-unsynced DB pages,
    and tests torn DB page subsets (reverting the WAL ONLY when the trace proves the WAL
    was NOT synced before the first DB write).
    """
    t0 = time.monotonic()
    area.mkdir(parents=True, exist_ok=True)
    env_auth = git_env(git_bin, home, token=owner_token)
    db_name = "authority.fsqlite"
    wal_name = "authority.fsqlite-wal"

    def run_pushes_and_stop(root: Path, trace_file: Path, kill_at_db_sync: bool, tag: str) -> tuple[str, Path]:
        creds_p = area / f"creds-{tag}"
        stop_p = area / f"stop-{tag}"
        err_p = area / f"err-{tag}"
        make_credentials_file(fg_bin, root, creds_p, owner_token, reviewer_token)
        proc, fh, url = start_http_server(
            fg_bin,
            root,
            creds_p,
            stop_p,
            err_p,
            strace_out=trace_file,
            use_seccomp=use_seccomp,
            allow_pulls=False,
            kill_on_sync_path=(root / db_name) if kill_at_db_sync else None,
            kill_on_sync_when=1 if kill_at_db_sync else None,
        )
        try:
            assert run_cmd([str(git_bin), "checkout", "-q", "-B", f"ckpt-{tag}", base_oid], cwd=src, env=env_auth).returncode == 0
            for idx in range(num_pushes):
                (src / f"ckpt_{tag}_{idx}.txt").write_text(
                    f"ckpt-{tag}-{idx}-" + ("Q" * 3072) + "\n", encoding="utf-8"
                )
                assert run_cmd([str(git_bin), "add", "."], cwd=src, env=env_auth).returncode == 0
                assert run_cmd([str(git_bin), "commit", "-q", "-m", f"ckpt {tag} {idx}"], cwd=src, env=env_auth).returncode == 0
                p = run_cmd([str(git_bin), "push", "-q", url, "HEAD:refs/heads/main"], cwd=src, env=env_auth)
                if p.returncode != 0:
                    raise RuntimeError(f"checkpoint push {tag}/{idx} failed: {p.stderr}")
            tip = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=src, env=env_auth).stdout.strip()
            before_stop = area / f"before-stop-{tag}"
            if before_stop.exists():
                shutil.rmtree(before_stop)
            shutil.copytree(root, before_stop, symlinks=True)
        finally:
            stop_http_server(proc, fh, stop_p, kill=False)
        return tip, before_stop

    # Pass 1: full trace (unkilled) to prove whether WAL was synced before first DB write.
    probe_root = area / "probe_store"
    shutil.copytree(seed_storage, probe_root, symlinks=True)
    probe_trace = area / "probe_trace.log"
    _, probe_before = run_pushes_and_stop(probe_root, probe_trace, False, "probe")
    probe_info = parse_trace_operations(probe_trace.read_text(encoding="utf-8", errors="replace"), probe_root)
    db_writes = [o["ts"] for o in probe_info["ops"] if o["kind"] == "write" and o["rel"] == db_name]
    db_syncs = [o["ts"] for o in probe_info["ops"] if o["kind"] == "sync" and o["rel"] == db_name]
    wal_writes = [o["ts"] for o in probe_info["ops"] if o["kind"] == "write" and o["rel"] == wal_name]
    wal_syncs = [o.get("end_ts", o["ts"]) for o in probe_info["ops"] if o["kind"] == "sync" and o["rel"] == wal_name]
    if not db_writes or not db_syncs:
        raise RuntimeError(
            f"{op_name}:{cut_label} observed no DB checkpoint writes/syncs "
            f"(writes={len(db_writes)}, syncs={len(db_syncs)})"
        )
    ckpt_start = (
        min(w for w in db_writes if w > max(wal_writes))
        if (wal_writes and max(wal_writes) < max(db_writes))
        else min(db_writes)
    )
    prior_wal_writes = [w for w in wal_writes if w < ckpt_start]
    if prior_wal_writes:
        last_wal_write_before_ckpt = max(prior_wal_writes)
        log_safe = any(last_wal_write_before_ckpt < s < ckpt_start for s in wal_syncs)
    else:
        log_safe = True
    shutil.rmtree(probe_root, ignore_errors=True)
    shutil.rmtree(probe_before, ignore_errors=True)

    # Pass 2: real strace SIGKILL on entering the FIRST sync of authority.fsqlite!
    cut_store = area / "cut_store"
    shutil.copytree(seed_storage, cut_store, symlinks=True)
    log_at_start = (cut_store / wal_name).read_bytes() if (cut_store / wal_name).is_file() else b""
    kill_trace = area / "kill_trace.log"
    tip, before_stop = run_pushes_and_stop(cut_store, kill_trace, True, "kill")
    at_cut = area / "at_cut"
    shutil.copytree(cut_store, at_cut, symlinks=True)

    old_db = (before_stop / db_name).read_bytes()
    new_db = (at_cut / db_name).read_bytes()
    n_pages = (max(len(old_db), len(new_db)) + PAGE_SIZE - 1) // PAGE_SIZE
    changed_pages = [
        p
        for p in range(n_pages)
        if old_db[p * PAGE_SIZE : (p + 1) * PAGE_SIZE] != new_db[p * PAGE_SIZE : (p + 1) * PAGE_SIZE]
    ]
    if not changed_pages:
        raise RuntimeError(
            f"{op_name}:{cut_label} cut at first DB sync yielded 0 written-but-unsynced DB pages"
        )

    rng = random.Random(seed)
    failures: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []
    for n in range(num_states):
        disk_budget.check(f"{op_name}/{cut_label}/state-{n}")
        st_dir = area / f"torn_state_{n}"
        sc_dir = area / f"torn_verify_{n}"
        shutil.copytree(at_cut, st_dir, symlinks=True)
        image = bytearray(old_db.ljust(max(len(old_db), len(new_db)), b"\x00"))
        if n == 0:
            kept = changed_pages[: max(1, len(changed_pages) // 2)]
        else:
            kept = [p for p in changed_pages if rng.random() < 0.5]
            if not kept:
                kept = [changed_pages[n % len(changed_pages)]]
        for p in kept:
            s_off = p * PAGE_SIZE
            chunk = new_db[s_off : s_off + PAGE_SIZE].ljust(PAGE_SIZE, b"\x00")
            image[s_off : s_off + PAGE_SIZE] = chunk
        trimmed_len = max(len(old_db), (max(kept, default=0) + 1) * PAGE_SIZE)
        trimmed_len = min(trimmed_len, max(len(old_db), len(new_db)))
        (st_dir / db_name).write_bytes(bytes(image[:trimmed_len]))
        if not log_safe:
            # Trace proved WAL was NOT synced before the first DB write: power cut may drop it.
            (st_dir / wal_name).write_bytes(log_at_start)

        res = verify_recovered_state(
            fg_bin=fg_bin,
            git_bin=git_bin,
            state_dir=st_dir,
            scratch_dir=sc_dir,
            fmt=fmt,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": tip}},
        )
        verdict = {
            "state": f"torn_db_pages:{len(kept)}/{len(changed_pages)}:log_safe={log_safe}",
            "kept_pages": len(kept),
            "changed_pages": len(changed_pages),
            **res,
        }
        verdicts.append(verdict)
        if not res["ok"]:
            failures.append(verdict)
        shutil.rmtree(st_dir, ignore_errors=True)
        shutil.rmtree(sc_dir, ignore_errors=True)

    shutil.rmtree(cut_store, ignore_errors=True)
    shutil.rmtree(before_stop, ignore_errors=True)
    shutil.rmtree(at_cut, ignore_errors=True)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    passed = (len(failures) > 0) if expect_failure else (len(failures) == 0)
    counts = {
        "possible": 1 << min(len(changed_pages), 30),
        "generated_raw": num_states,
        "pruned_unique": num_states,
        "built": num_states,
        "changed_db_pages": len(changed_pages),
        "log_synced_before_first_db_write": log_safe,
        "selection_policy": f"real strace SIGKILL on first {db_name} sync + {num_states} seeded torn page subsets (seed={seed})",
    }
    logger.log(
        step=f"{op_name}:{cut_label}",
        fmt=fmt,
        inp=(
            f"op={op_name} cut={cut_label} changed_db_pages={len(changed_pages)} "
            f"log_safe={log_safe} states={num_states}"
        ),
        expected="defect_detected" if expect_failure else "all_torn_db_states_recover_all_pushes",
        actual=(
            f"failures={len(failures)}/{num_states} changed_db_pages={len(changed_pages)} "
            f"log_safe={log_safe}"
            + (f" first_fail={failures[0]['state']}:{failures[0]['reason']}" if failures else "")
        ),
        exit_code=0 if passed else 1,
        elapsed_ms=elapsed_ms,
        extra={"counts": counts},
    )
    return {
        "op": op_name,
        "cut": cut_label,
        "passed": passed,
        "counts": counts,
        "unsynced": [db_name] + ([] if log_safe else [wal_name]),
        "changed_db_pages": len(changed_pages),
        "log_synced_before_first_db_write": log_safe,
        "failures": failures,
        "verdicts": verdicts,
    }


def run_cut_and_verify(
    *,
    op_name: str,
    cut_label: str,
    fg_bin: Path,
    git_bin: Path,
    fmt: str,
    area: Path,
    before_root: Path,
    after_root: Path,
    trace_text: str,
    traced_storage: Path,
    owner_token: str,
    reviewer_token: str,
    expected_check: dict[str, Any],
    seed: int,
    disk_budget: DiskBudget,
    logger: StepLogger,
    cut_ts: float | None = None,
    drop_sync_matching: str | None = None,
    random_samples: int = 1,
    allow_clean_refusal: bool = False,
    expect_failure: bool = False,
) -> dict[str, Any]:
    t0 = time.monotonic()
    before_map = snapshot_file_map(before_root)
    after_map = snapshot_file_map(after_root)
    trace_info = parse_trace_operations(
        trace_text, traced_storage, drop_sync_matching=drop_sync_matching
    )
    if cut_ts is None and trace_info["reply_timestamps"]:
        cut_ts = trace_info["reply_timestamps"][-1]
    cut_eval = evaluate_cut_durability(
        trace_info, set(before_map.keys()), set(after_map.keys()), cut_ts=cut_ts
    )
    states, counts = plan_power_cut_states(
        before_map, after_map, cut_eval, seed=seed, random_samples=random_samples
    )

    failures: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []
    cut_dir = area / f"cuts-{op_name}-{cut_label}"
    for idx, state in enumerate(states):
        disk_budget.check(f"{op_name}/{cut_label}/state-{idx}")
        st_dir = cut_dir / f"state-{idx:02d}"
        sc_dir = cut_dir / f"verify-{idx:02d}"
        materialize_state(after_root, state, st_dir)
        res = verify_recovered_state(
            fg_bin=fg_bin,
            git_bin=git_bin,
            state_dir=st_dir,
            scratch_dir=sc_dir,
            fmt=fmt,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check=expected_check,
            allow_clean_refusal=allow_clean_refusal,
        )
        verdict = {"state": state["name"], "signature": state["signature"][:16], **res}
        verdicts.append(verdict)
        if not res["ok"]:
            failures.append(verdict)
        # Reclaim scratch/state dirs immediately after checking to stay well under disk cap.
        shutil.rmtree(st_dir, ignore_errors=True)
        shutil.rmtree(sc_dir, ignore_errors=True)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    passed = (len(failures) > 0) if expect_failure else (len(failures) == 0)
    logger.log(
        step=f"{op_name}:{cut_label}",
        fmt=fmt,
        inp=f"op={op_name} cut={cut_label} states={counts['built']} (possible={counts['possible']} pruned_unique={counts['pruned_unique']})",
        expected="defect_detected" if expect_failure else "all_states_durable_and_consistent",
        actual=(
            f"failures={len(failures)}/{len(states)} unsynced={cut_eval['relevant_unsynced']}"
            + (f" first_fail={failures[0]['state']}:{failures[0]['reason']}" if failures else "")
        ),
        exit_code=0 if passed else 1,
        elapsed_ms=elapsed_ms,
        extra={
            "counts": counts,
            "io_uring_blocked": trace_info["io_uring_blocked"],
            "io_uring_succeeded": trace_info["io_uring_succeeded"],
            "dropped_planted_syncs": trace_info["dropped_planted_syncs"],
        },
    )
    return {
        "op": op_name,
        "cut": cut_label,
        "passed": passed,
        "counts": counts,
        "unsynced": cut_eval["relevant_unsynced"],
        "failures": failures,
        "verdicts": verdicts,
        "trace_syncs": len(trace_info["sync_timestamps"]),
        "io_uring_blocked": trace_info["io_uring_blocked"],
    }


def run_shard(
    *,
    fg_bin: Path,
    git_bin: Path,
    work_root: Path,
    fmt: str,
    shard: str,
    seed: int,
    max_disk_mib: int,
    use_seccomp: bool,
    logger: StepLogger,
    plant_control_failure: bool = False,
    plant_missing_pack_sync: bool = False,
) -> dict[str, Any]:
    ops_to_run = SHARD_OPERATIONS[shard]
    shard_root = work_root / f"shard-{shard}-{fmt}"
    shard_root.mkdir(parents=True, exist_ok=True)
    budget = DiskBudget(shard_root, max_disk_mib)

    owner_token = secrets.token_hex(32)
    reviewer_token = secrets.token_hex(32)
    logger.add_secret(owner_token)
    logger.add_secret(reviewer_token)

    ctx = seed_repository(fg_bin, git_bin, shard_root / "repo", fmt, owner_token, reviewer_token)
    storage: Path = ctx["storage"]
    src: Path = ctx["src"]
    home: Path = ctx["home"]
    creds: Path = ctx["creds"]
    env_auth = git_env(git_bin, home, token=owner_token)

    results: list[dict[str, Any]] = []
    post_reply_covered: set[str] = set()
    push_seq = 0

    def commit_and_push_on(
        url: str, branch: str, filename: str, content: str, msg: str
    ) -> str:
        nonlocal push_seq
        push_seq += 1
        assert run_cmd([str(git_bin), "checkout", "-q", branch], cwd=src, env=env_auth).returncode == 0
        (src / filename).write_text(content, encoding="utf-8")
        assert run_cmd([str(git_bin), "add", filename], cwd=src, env=env_auth).returncode == 0
        assert run_cmd([str(git_bin), "commit", "-q", "-m", msg], cwd=src, env=env_auth).returncode == 0
        oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=src, env=env_auth).stdout.strip()
        p = run_cmd([str(git_bin), "push", url, f"refs/heads/{branch}"], cwd=src, env=env_auth)
        if p.returncode != 0:
            raise RuntimeError(f"git push {branch} failed: {p.stderr}")
        return oid

    # ------------------------------------------------------------------
    # Control state: plain kill -9 (HOW IT WORKS #6 & AC 4)
    # ------------------------------------------------------------------
    if "kill9_control" in ops_to_run:
        t0 = time.monotonic()
        ctrl_area = shard_root / "ctrl_kill9"
        ctrl_area.mkdir(exist_ok=True)
        stop_f, err_f = ctrl_area / "stop", ctrl_area / "err"
        proc, fh, url = start_http_server(fg_bin, storage, creds, stop_f, err_f)
        try:
            oid_k9 = commit_and_push_on(url, "main", "ctrl.txt", "kill9-ok\n", "kill9 control")
            ctx["main_oid"] = oid_k9
        finally:
            stop_http_server(proc, fh, stop_f, kill=True)
        k9_copy = ctrl_area / "copy"
        shutil.copytree(storage, k9_copy, symlinks=True)
        if plant_control_failure:
            # Plant a fatal corruption in the control copy to prove AC 4 halts the suite.
            (k9_copy / "authority.fsqlite").write_bytes(b"PLANTED-CONTROL-FAILURE")
        ver = verify_recovered_state(
            fg_bin=fg_bin,
            git_bin=git_bin,
            state_dir=k9_copy,
            scratch_dir=ctrl_area / "verify",
            fmt=fmt,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": oid_k9}},
        )
        shutil.rmtree(k9_copy, ignore_errors=True)
        shutil.rmtree(ctrl_area / "verify", ignore_errors=True)
        logger.log(
            step="kill9_control",
            fmt=fmt,
            inp="plain SIGKILL immediately after acknowledged push",
            expected="control_state_passes",
            actual="pass" if ver["ok"] else str(ver.get("reason", "failed")),
            exit_code=0 if ver["ok"] else 1,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
        if not ver["ok"]:
            raise HarnessControlFailure(
                f"plain kill -9 control failed ({fmt}): {ver.get('reason', 'unknown')}"
            )

    # ------------------------------------------------------------------
    # Operation: push (post-reply cut)
    # ------------------------------------------------------------------
    if "push" in ops_to_run:
        op_area = shard_root / "op_push"
        op_area.mkdir(exist_ok=True)
        before_d = op_area / "before"
        after_d = op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        proc, fh, url = start_http_server(
            fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
        )
        try:
            oid_push = commit_and_push_on(url, "main", "push.txt", f"push-{seed}\n", "durable push")
            ctx["main_oid"] = oid_push
            shutil.copytree(storage, after_d, symlinks=True)
        finally:
            stop_http_server(proc, fh, op_area / "stop", kill=True)
        res = run_cut_and_verify(
            op_name="push",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": oid_push}},
            seed=seed + 1,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)
        post_reply_covered.add("push")
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: branch_deletion (post-reply cut)
    # ------------------------------------------------------------------
    if "branch_deletion" in ops_to_run:
        op_area = shard_root / "op_branch_deletion"
        op_area.mkdir(exist_ok=True)
        before_d = op_area / "before"
        after_d = op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        proc, fh, url = start_http_server(
            fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
        )
        try:
            p_del = run_cmd([str(git_bin), "push", url, ":refs/heads/topic-delete"], cwd=src, env=env_auth)
            if p_del.returncode != 0:
                raise RuntimeError(f"branch delete failed: {p_del.stderr}")
            shutil.copytree(storage, after_d, symlinks=True)
        finally:
            stop_http_server(proc, fh, op_area / "stop", kill=True)
        res = run_cut_and_verify(
            op_name="branch_deletion",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_absent": ["refs/heads/topic-delete"]},
            seed=seed + 2,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)
        post_reply_covered.add("branch_deletion")
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operations: approval & merge (PR #1 open/prepare -> approval cut -> merge cut)
    # ------------------------------------------------------------------
    if "approval" in ops_to_run or "merge" in ops_to_run:
        prep_area = shard_root / "op_pr_prep"
        prep_area.mkdir(exist_ok=True)
        proc, fh, url = start_http_server(fg_bin, storage, creds, prep_area / "stop", prep_area / "err")
        parsed = urllib.parse.urlparse(url)
        host, port, route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
        try:
            open_form = urllib.parse.urlencode(
                {
                    "object_format": fmt,
                    "expected_version": "0",
                    "source_ref": "refs/heads/topic-pr",
                    "target_ref": "refs/heads/main",
                    "source_tip": ctx["pr_oid"],
                    "target_tip": ctx["main_oid"],
                    "title": "PowerCut PR",
                    "body": "Verify approval and merge power-cut durability",
                }
            ).encode("utf-8")
            st_o, body_o, _ = http_req(
                host,
                port,
                "POST",
                f"{route}/api/v1/pulls/1/open",
                owner_token,
                body=open_form,
                content_type="application/x-www-form-urlencoded",
                key=f"pc-open-{fmt}",
            )
            if st_o != 200:
                raise RuntimeError(f"open PR failed ({st_o}): {body_o!r}")
            prep_form = urllib.parse.urlencode(
                {
                    "object_format": fmt,
                    "pull_request_version": "1",
                    "policy_epoch": "1",
                    "source_ref": "refs/heads/topic-pr",
                    "target_ref": "refs/heads/main",
                    "source_tip": ctx["pr_oid"],
                    "target_tip": ctx["main_oid"],
                    "author": "PowerCut <powercut@example.invalid>",
                    "committer": "PowerCut <powercut@example.invalid>",
                    "timestamp": "10",
                    "message": "merge powercut pr\n",
                    "method": "merge-commit",
                }
            ).encode("utf-8")
            st_p, raw_p, hdr_p = http_req(
                host,
                port,
                "POST",
                f"{route}/api/v1/pulls/1/prepare",
                owner_token,
                body=prep_form,
                content_type="application/x-www-form-urlencoded",
            )
            if st_p != 200:
                raise RuntimeError(f"prepare PR failed ({st_p}): {raw_p!r}")
            meta, bundle = parse_multipart_bundle(hdr_p["content-type"], raw_p)
            cand = meta.get("candidate") or meta
            merge_base = cand["merge_base"]
            candidate_commit = cand.get("commit") or cand["candidate_commit"]
        finally:
            stop_http_server(proc, fh, prep_area / "stop")

        if "approval" in ops_to_run:
            op_area = shard_root / "op_approval"
            op_area.mkdir(exist_ok=True)
            before_d, after_d = op_area / "before", op_area / "after"
            shutil.copytree(storage, before_d, symlinks=True)
            tr = op_area / "trace.log"
            proc, fh, url = start_http_server(
                fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
            )
            parsed = urllib.parse.urlparse(url)
            host, port, route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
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
                ct, payload = encode_multipart(app_form, bundle)
                st_a, body_a, _ = http_req(
                    host,
                    port,
                    "POST",
                    f"{route}/api/v1/pulls/1/reviews/approve",
                    reviewer_token,
                    body=payload,
                    content_type=ct,
                    key=f"pc-approve-{fmt}",
                )
                if st_a != 200:
                    raise RuntimeError(f"approve failed ({st_a}): {body_a!r}")
                shutil.copytree(storage, after_d, symlinks=True)
            finally:
                stop_http_server(proc, fh, op_area / "stop", kill=True)
            res = run_cut_and_verify(
                op_name="approval",
                cut_label="post_reply",
                fg_bin=fg_bin,
                git_bin=git_bin,
                fmt=fmt,
                area=op_area,
                before_root=before_d,
                after_root=after_d,
                trace_text=tr.read_text(encoding="utf-8", errors="replace"),
                traced_storage=storage,
                owner_token=owner_token,
                reviewer_token=reviewer_token,
                expected_check={"expect_pr_approved": True},
                seed=seed + 3,
                disk_budget=budget,
                logger=logger,
            )
            results.append(res)
            post_reply_covered.add("approval")
            shutil.rmtree(before_d, ignore_errors=True)
            shutil.rmtree(after_d, ignore_errors=True)

        if "merge" in ops_to_run:
            op_area = shard_root / "op_merge"
            op_area.mkdir(exist_ok=True)
            before_d, after_d = op_area / "before", op_area / "after"
            shutil.copytree(storage, before_d, symlinks=True)
            tr = op_area / "trace.log"
            proc, fh, url = start_http_server(
                fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
            )
            parsed = urllib.parse.urlparse(url)
            host, port, route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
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
                ct, payload = encode_multipart(merge_form, bundle)
                st_m, body_m, _ = http_req(
                    host,
                    port,
                    "POST",
                    f"{route}/api/v1/pulls/1/merge",
                    owner_token,
                    body=payload,
                    content_type=ct,
                    key=f"pc-merge-{fmt}",
                )
                if st_m != 200 or json.loads(body_m.decode("utf-8")).get("outcome") != "committed":
                    raise RuntimeError(f"merge failed ({st_m}): {body_m!r}")
                ctx["main_oid"] = candidate_commit
                shutil.copytree(storage, after_d, symlinks=True)
            finally:
                stop_http_server(proc, fh, op_area / "stop", kill=True)
            res = run_cut_and_verify(
                op_name="merge",
                cut_label="post_reply",
                fg_bin=fg_bin,
                git_bin=git_bin,
                fmt=fmt,
                area=op_area,
                before_root=before_d,
                after_root=after_d,
                trace_text=tr.read_text(encoding="utf-8", errors="replace"),
                traced_storage=storage,
                owner_token=owner_token,
                reviewer_token=reviewer_token,
                expected_check={"refs_equal": {"refs/heads/main": candidate_commit}},
                seed=seed + 4,
                disk_budget=budget,
                logger=logger,
            )
            results.append(res)
            post_reply_covered.add("merge")
            shutil.rmtree(before_d, ignore_errors=True)
            shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: token_revocation (post-reply cut)
    # ------------------------------------------------------------------
    if "token_revocation" in ops_to_run:
        op_area = shard_root / "op_token_revocation"
        op_area.mkdir(exist_ok=True)
        tok_file = op_area / "agent.tok"
        assert (
            run_cmd([str(fg_bin), "agent-credential", "generate-token", "--output", str(tok_file)]).returncode
            == 0
        )
        agent_token = tok_file.read_text(encoding="utf-8").strip()
        logger.add_secret(agent_token)
        now_s = int(time.time())
        iss = run_cmd(
            [
                str(fg_bin),
                "agent-credential",
                "issue",
                str(storage),
                TENANT_ID,
                REPO_ID,
                "--trusted-local",
                "--incarnation",
                ctx["incarnation"],
                "--principal",
                PRINCIPAL_OWNER,
                "--agent",
                PRINCIPAL_AGENT,
                "--sponsor-kind",
                "human",
                "--token-file",
                str(tok_file),
                "--issued-at",
                str(now_s - 1),
                "--expires-at",
                str(now_s + 3600),
                "--operations",
                "pulls-read",
                "--idempotency-key",
                f"pc-issue-{fmt}",
                "--object-format",
                fmt,
            ]
        )
        if iss.returncode != 0:
            raise RuntimeError(f"agent-credential issue failed: {iss.stdout} {iss.stderr}")
        cred_id = str(json.loads(iss.stdout)["credential_id"])

        # Permitted twin: confirm the issued agent token authenticates BEFORE revocation.
        pre_proc, pre_fh, pre_url = start_http_server(
            fg_bin, storage, creds, op_area / "pre_stop", op_area / "pre_err"
        )
        pre_p = urllib.parse.urlparse(pre_url)
        try:
            st_pre, _, _ = http_req(
                pre_p.hostname or "127.0.0.1",
                pre_p.port or 80,
                "GET",
                f"{pre_p.path.rstrip('/')}/api/v1/pulls",
                agent_token,
            )
        finally:
            stop_http_server(pre_proc, pre_fh, op_area / "pre_stop")
        if st_pre != 200:
            raise RuntimeError(f"issued agent token did not authenticate before revoke: HTTP {st_pre}")

        before_d, after_d = op_area / "before", op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        rev = run_traced_cmd(
            [
                str(fg_bin),
                "agent-credential",
                "revoke",
                str(storage),
                TENANT_ID,
                REPO_ID,
                "--trusted-local",
                "--incarnation",
                ctx["incarnation"],
                "--principal",
                PRINCIPAL_OWNER,
                "--credential-id",
                cred_id,
                "--expected-version",
                "1",
                "--idempotency-key",
                f"pc-revoke-{fmt}",
                "--object-format",
                fmt,
            ],
            tr,
            use_seccomp=use_seccomp,
        )
        if rev.returncode != 0:
            raise RuntimeError(f"agent-credential revoke failed: {rev.stdout} {rev.stderr}")
        shutil.copytree(storage, after_d, symlinks=True)
        res = run_cut_and_verify(
            op_name="token_revocation",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"revoked_token": agent_token},
            seed=seed + 5,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)
        post_reply_covered.add("token_revocation")
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: first_start_existing_store (traced open & ready cut)
    # ------------------------------------------------------------------
    if "first_start_existing_store" in ops_to_run:
        op_area = shard_root / "op_first_start"
        op_area.mkdir(exist_ok=True)
        before_d, after_d = op_area / "before", op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        proc, fh, url = start_http_server(
            fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
        )
        try:
            ls = run_cmd([str(git_bin), "ls-remote", url, "refs/heads/main"], env=env_auth)
            if ls.returncode != 0 or ctx["main_oid"] not in ls.stdout:
                raise RuntimeError(f"first start ls-remote failed: {ls.stdout} {ls.stderr}")
            shutil.copytree(storage, after_d, symlinks=True)
        finally:
            stop_http_server(proc, fh, op_area / "stop", kill=True)
        res = run_cut_and_verify(
            op_name="first_start_existing_store",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": ctx["main_oid"]}},
            seed=seed + 6,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)
        post_reply_covered.add("first_start_existing_store")
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: pack_publication (between-syncs cut + optional AC 2 planted fault!)
    # ------------------------------------------------------------------
    if "pack_publication" in ops_to_run:
        op_area = shard_root / "op_pack_publication"
        op_area.mkdir(exist_ok=True)
        before_d, after_d = op_area / "before", op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        proc, fh, url = start_http_server(
            fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
        )
        try:
            oid_pack = commit_and_push_on(
                url, "main", "pack_payload.bin", "Z" * 16384 + f"-{seed}\n", "pack publication"
            )
            ctx["main_oid"] = oid_pack
            shutil.copytree(storage, after_d, symlinks=True)
        finally:
            stop_http_server(proc, fh, op_area / "stop", kill=True)
        trace_text = tr.read_text(encoding="utf-8", errors="replace")
        parsed_tr = parse_trace_operations(trace_text, storage)

        # Cut 1: post-reply cut (must pass on healthy server).
        res = run_cut_and_verify(
            op_name="pack_publication",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=trace_text,
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": oid_pack}},
            seed=seed + 7,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)

        # Cut 2: real mid-operation cuts inside pack publication using strace SIGKILL on
        # entering sync #1 and sync #(N/2) on fresh copies of `before_d` so the files on disk
        # ARE literally the state at that sync (zero later-synced files can ever leak in!).
        syncs = parsed_tr["sync_timestamps"]
        mid_whens = [1]
        if len(syncs) >= 4:
            mid_whens.append(max(2, len(syncs) // 2))
        for cut_idx, when_n in enumerate(mid_whens, start=1):
            mid_area = op_area / f"mid_sync_{when_n}"
            mid_area.mkdir(exist_ok=True)
            mid_store = mid_area / "store"
            shutil.copytree(before_d, mid_store, symlinks=True)
            mid_creds = mid_area / "creds"
            make_credentials_file(fg_bin, mid_store, mid_creds, owner_token, reviewer_token)
            mid_tr = mid_area / "kill_trace.log"
            mid_proc, mid_fh, mid_url = start_http_server(
                fg_bin,
                mid_store,
                mid_creds,
                mid_area / "stop",
                mid_area / "err",
                strace_out=mid_tr,
                use_seccomp=use_seccomp,
                allow_pulls=False,
                kill_on_sync_when=when_n,
            )
            try:
                # Push the exact same commit onto the copy; server is SIGKILLed on sync #when_n.
                _ = run_cmd([str(git_bin), "push", mid_url, "refs/heads/main"], cwd=src, env=env_auth)
            finally:
                stop_http_server(mid_proc, mid_fh, mid_area / "stop", kill=True)
            mid_after = mid_area / "at_cut"
            shutil.copytree(mid_store, mid_after, symlinks=True)
            res_mid = run_cut_and_verify(
                op_name="pack_publication",
                cut_label=f"mid_sync_when_{when_n}",
                fg_bin=fg_bin,
                git_bin=git_bin,
                fmt=fmt,
                area=mid_area,
                before_root=before_d,
                after_root=mid_after,
                trace_text=mid_tr.read_text(encoding="utf-8", errors="replace"),
                traced_storage=mid_store,
                owner_token=owner_token,
                reviewer_token=reviewer_token,
                expected_check={},
                seed=seed + 80 + cut_idx,
                disk_budget=budget,
                logger=logger,
                random_samples=1,
                allow_clean_refusal=True,
            )
            results.append(res_mid)
            shutil.rmtree(mid_store, ignore_errors=True)
            shutil.rmtree(mid_after, ignore_errors=True)

        # Optional AC 2 planted fault: strip one pack/object sync from the trace and prove
        # the suite catches the missing sync and names the exact file and cut.
        if plant_missing_pack_sync:
            new_obj_files = sorted(
                rel
                for rel in (set(snapshot_file_map(after_d)) - set(snapshot_file_map(before_d)))
                if is_startup_relevant(rel) and not rel.startswith("authority.fsqlite")
            )
            if not new_obj_files:
                raise RuntimeError("pack_publication created no new object/pack file to plant fault on")
            target_file = new_obj_files[0]
            res_planted = run_cut_and_verify(
                op_name="pack_publication",
                cut_label=f"planted_missing_sync:{target_file}",
                fg_bin=fg_bin,
                git_bin=git_bin,
                fmt=fmt,
                area=op_area,
                before_root=before_d,
                after_root=after_d,
                trace_text=trace_text,
                traced_storage=storage,
                owner_token=owner_token,
                reviewer_token=reviewer_token,
                expected_check={"refs_equal": {"refs/heads/main": oid_pack}},
                seed=seed + 9,
                disk_budget=budget,
                logger=logger,
                drop_sync_matching=target_file,
                expect_failure=True,
            )
            results.append(res_planted)
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: pack_planted_fault (dedicated sub-60s AC 2 planted fault shard)
    # ------------------------------------------------------------------
    if "pack_planted_fault" in ops_to_run:
        op_area = shard_root / "op_pack_planted_fault"
        op_area.mkdir(exist_ok=True)
        before_d, after_d = op_area / "before", op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        proc, fh, url = start_http_server(
            fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
        )
        try:
            oid_pack = commit_and_push_on(
                url, "main", "pack_planted.bin", "Y" * 16384 + f"-{seed}\n", "pack planted fault"
            )
            ctx["main_oid"] = oid_pack
            shutil.copytree(storage, after_d, symlinks=True)
        finally:
            stop_http_server(proc, fh, op_area / "stop", kill=True)
        trace_text = tr.read_text(encoding="utf-8", errors="replace")
        new_obj_files = sorted(
            rel
            for rel in (set(snapshot_file_map(after_d)) - set(snapshot_file_map(before_d)))
            if is_startup_relevant(rel) and not rel.startswith("authority.fsqlite")
        )
        if not new_obj_files:
            raise RuntimeError("pack_planted_fault created no new object/pack file to plant fault on")
        target_file = new_obj_files[0]
        res_planted = run_cut_and_verify(
            op_name="pack_publication",
            cut_label=f"planted_missing_sync:{target_file}",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=trace_text,
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": oid_pack}},
            seed=seed + 9,
            disk_budget=budget,
            logger=logger,
            drop_sync_matching=target_file,
            expect_failure=True,
        )
        results.append(res_planted)
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: checkpoint (cuts inside checkpoint: stale -shm + real mid-checkpoint torn DB)
    # ------------------------------------------------------------------
    if "checkpoint" in ops_to_run:
        op_area = shard_root / "op_checkpoint"
        op_area.mkdir(exist_ok=True)
        seed_for_ckpt = op_area / "seed_for_ckpt"
        shutil.copytree(storage, seed_for_ckpt, symlinks=True)
        base_ckpt_oid = ctx["main_oid"]

        before_d, after_d = op_area / "before", op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "trace.log"
        proc, fh, url = start_http_server(
            fg_bin, storage, creds, op_area / "stop", op_area / "err", strace_out=tr, use_seccomp=use_seccomp
        )
        try:
            oid_ckpt = ctx["main_oid"]
            for i in range(4):
                oid_ckpt = commit_and_push_on(
                    url, "main", f"ckpt_{i}.txt", f"ckpt-data-{i}-" + ("A" * 2048), f"ckpt {i}"
                )
            ctx["main_oid"] = oid_ckpt
            mid_d = op_area / "pre_stop"
            shutil.copytree(storage, mid_d, symlinks=True)
        finally:
            # Orderly stop triggers checkpoint flush of WAL into authority.fsqlite!
            stop_http_server(proc, fh, op_area / "stop", kill=False)
        shutil.copytree(storage, after_d, symlinks=True)
        trace_text = tr.read_text(encoding="utf-8", errors="replace")

        # Cut 1: checkpoint post-stop synced state + stale -shm (catches owayu on old fg).
        res_ckpt = run_cut_and_verify(
            op_name="checkpoint",
            cut_label="stale_shm_and_post_stop",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=mid_d,
            trace_text=trace_text,
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": oid_ckpt}},
            seed=seed + 10,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res_ckpt)

        # Cut 2: real strace SIGKILL on entering the FIRST sync of authority.fsqlite during
        # checkpoint, producing genuinely torn DB pages + trace-verified WAL safety!
        res_torn = run_mid_checkpoint_torn_db_cut(
            op_name="checkpoint",
            cut_label="mid_checkpoint_torn_db",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area / "real_mid_ckpt",
            seed_storage=seed_for_ckpt,
            src=src,
            base_oid=base_ckpt_oid,
            home=home,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            seed=seed + 11,
            use_seccomp=use_seccomp,
            disk_budget=budget,
            logger=logger,
            num_pushes=4,
            num_states=4,
            expect_failure=False,
        )
        results.append(res_torn)
        shutil.rmtree(seed_for_ckpt, ignore_errors=True)
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(mid_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operations: webhook_settlement & outbox_compaction
    # ------------------------------------------------------------------
    if "webhook_settlement" in ops_to_run or "outbox_compaction" in ops_to_run:
        op_area = shard_root / "op_webhook"
        op_area.mkdir(exist_ok=True)
        scope = [str(storage), TENANT_ID, REPO_ID, "--trusted-local"]
        hook_secret = secrets.token_hex(32)
        logger.add_secret(hook_secret)

        with LocalWebhookReceiver() as receiver:
            r_reg = run_cmd(
                [
                    str(fg_bin),
                    "webhook",
                    "register",
                    *scope,
                    "--id",
                    "7",
                    "--url",
                    receiver.url,
                    "--filter",
                    "all",
                    "--secret",
                    hook_secret,
                    "--permissive-for-tests",
                ]
            )
            if r_reg.returncode != 0:
                raise RuntimeError(f"webhook register failed: {r_reg.stdout} {r_reg.stderr}")
            r_iss = run_cmd(
                [
                    str(fg_bin),
                    "issue",
                    "open",
                    str(storage),
                    TENANT_ID,
                    REPO_ID,
                    "1",
                    "--trusted-local",
                    "--principal",
                    PRINCIPAL_OWNER,
                    "--idempotency-key",
                    f"pc-wh-issue-{fmt}",
                    "--expected-version",
                    "0",
                    "--title",
                    "Webhook powercut",
                    "--body",
                    "Trigger outbox entry",
                    "--object-format",
                    fmt,
                ]
            )
            if r_iss.returncode != 0:
                raise RuntimeError(f"issue open for webhook failed: {r_iss.stdout} {r_iss.stderr}")
            ob_pre = run_cmd([str(fg_bin), "webhook", "outbox", *scope, "--object-format", fmt])
            if ob_pre.returncode != 0:
                raise RuntimeError(f"webhook outbox failed: {ob_pre.stderr}")
            entries = json.loads(ob_pre.stdout).get("entries", [])
            if not entries:
                raise RuntimeError("expected webhook outbox entry after issue open")
            dest = entries[0]["destination"]

            if "webhook_settlement" in ops_to_run:
                before_d, after_d = op_area / "settle_before", op_area / "settle_after"
                shutil.copytree(storage, before_d, symlinks=True)
                tr = op_area / "settle_trace.log"
                r_disp = run_traced_cmd(
                    [
                        str(fg_bin),
                        "webhook",
                        "dispatch",
                        "fanout",
                        *scope,
                        "--at-least-once",
                        "--canonical-principal",
                        PRINCIPAL_OWNER,
                        "--route",
                        f"7:{dest}",
                        "--permissive-for-tests",
                        "--object-format",
                        fmt,
                    ],
                    tr,
                    use_seccomp=use_seccomp,
                )
                if r_disp.returncode != 0:
                    raise RuntimeError(f"webhook dispatch fanout failed: {r_disp.stdout} {r_disp.stderr}")
                shutil.copytree(storage, after_d, symlinks=True)
                res = run_cut_and_verify(
                    op_name="webhook_settlement",
                    cut_label="post_reply",
                    fg_bin=fg_bin,
                    git_bin=git_bin,
                    fmt=fmt,
                    area=op_area,
                    before_root=before_d,
                    after_root=after_d,
                    trace_text=tr.read_text(encoding="utf-8", errors="replace"),
                    traced_storage=storage,
                    owner_token=owner_token,
                    reviewer_token=reviewer_token,
                    expected_check={"expect_outbox_empty": True},
                    seed=seed + 12,
                    disk_budget=budget,
                    logger=logger,
                )
                results.append(res)
                post_reply_covered.add("webhook_settlement")
                shutil.rmtree(before_d, ignore_errors=True)
                shutil.rmtree(after_d, ignore_errors=True)

            if "outbox_compaction" in ops_to_run:
                before_d, after_d = op_area / "compact_before", op_area / "compact_after"
                shutil.copytree(storage, before_d, symlinks=True)
                tr = op_area / "compact_trace.log"
                r_cmp = run_traced_cmd(
                    [
                        str(fg_bin),
                        "webhook",
                        "compact",
                        *scope,
                        "--principal",
                        PRINCIPAL_OWNER,
                        "--object-format",
                        fmt,
                    ],
                    tr,
                    use_seccomp=use_seccomp,
                )
                if r_cmp.returncode != 0:
                    raise RuntimeError(f"webhook compact failed: {r_cmp.stdout} {r_cmp.stderr}")
                shutil.copytree(storage, after_d, symlinks=True)
                res = run_cut_and_verify(
                    op_name="outbox_compaction",
                    cut_label="post_reply",
                    fg_bin=fg_bin,
                    git_bin=git_bin,
                    fmt=fmt,
                    area=op_area,
                    before_root=before_d,
                    after_root=after_d,
                    trace_text=tr.read_text(encoding="utf-8", errors="replace"),
                    traced_storage=storage,
                    owner_token=owner_token,
                    reviewer_token=reviewer_token,
                    expected_check={"expect_outbox_empty": True},
                    seed=seed + 13,
                    disk_budget=budget,
                    logger=logger,
                )
                results.append(res)

                # Real mid-operation cut inside outbox compaction (strace SIGKILL on sync #1).
                cmp_mid_area = op_area / "compact_mid_sync_1"
                cmp_mid_area.mkdir(exist_ok=True)
                cmp_mid_store = cmp_mid_area / "store"
                shutil.copytree(before_d, cmp_mid_store, symlinks=True)
                cmp_mid_tr = cmp_mid_area / "kill_trace.log"
                _ = run_traced_cmd(
                    [
                        str(fg_bin),
                        "webhook",
                        "compact",
                        str(cmp_mid_store),
                        TENANT_ID,
                        REPO_ID,
                        "--trusted-local",
                        "--principal",
                        PRINCIPAL_OWNER,
                        "--object-format",
                        fmt,
                    ],
                    cmp_mid_tr,
                    use_seccomp=use_seccomp,
                    kill_on_sync_when=1,
                )
                cmp_mid_after = cmp_mid_area / "at_cut"
                shutil.copytree(cmp_mid_store, cmp_mid_after, symlinks=True)
                res_cmp_mid = run_cut_and_verify(
                    op_name="outbox_compaction",
                    cut_label="mid_sync_when_1",
                    fg_bin=fg_bin,
                    git_bin=git_bin,
                    fmt=fmt,
                    area=cmp_mid_area,
                    before_root=before_d,
                    after_root=cmp_mid_after,
                    trace_text=cmp_mid_tr.read_text(encoding="utf-8", errors="replace"),
                    traced_storage=cmp_mid_store,
                    owner_token=owner_token,
                    reviewer_token=reviewer_token,
                    expected_check={"refs_equal": {"refs/heads/main": ctx["main_oid"]}},
                    seed=seed + 113,
                    disk_budget=budget,
                    logger=logger,
                    random_samples=1,
                    allow_clean_refusal=True,
                )
                results.append(res_cmp_mid)
                shutil.rmtree(cmp_mid_store, ignore_errors=True)
                shutil.rmtree(cmp_mid_after, ignore_errors=True)
                shutil.rmtree(before_d, ignore_errors=True)
                shutil.rmtree(after_d, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: backup (export + restore post-reply cut)
    # ------------------------------------------------------------------
    if "backup" in ops_to_run:
        op_area = shard_root / "op_backup"
        op_area.mkdir(exist_ok=True)
        bak_file = op_area / "repo.fgbak"
        r_exp = run_cmd(
            [
                str(fg_bin),
                "backup",
                "export",
                str(storage),
                str(bak_file),
                TENANT_ID,
                REPO_ID,
                "--trusted-local",
                "--object-format",
                fmt,
            ]
        )
        if r_exp.returncode != 0:
            raise RuntimeError(f"backup export failed: {r_exp.stdout} {r_exp.stderr}")
        bak_sha = sha256_file(bak_file)

        restored_dir = op_area / "restored"
        before_d = op_area / "before_empty"
        before_d.mkdir(exist_ok=True)
        tr = op_area / "restore_trace.log"
        r_rst = run_traced_cmd(
            [
                str(fg_bin),
                "backup",
                "restore",
                str(bak_file),
                str(restored_dir),
                "--trusted-local",
                "--expected-sha256",
                bak_sha,
                "--destination-instance",
                "77",
            ],
            tr,
            use_seccomp=use_seccomp,
        )
        if r_rst.returncode != 0:
            raise RuntimeError(f"backup restore failed: {r_rst.stdout} {r_rst.stderr}")
        after_d = op_area / "after_restored"
        shutil.copytree(restored_dir, after_d, symlinks=True)
        res = run_cut_and_verify(
            op_name="backup",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=restored_dir,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": ctx["main_oid"]}},
            seed=seed + 14,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)
        post_reply_covered.add("backup")
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)
        shutil.rmtree(restored_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # Operation: garbage_collection (post-reply cut during fg gc --apply)
    # ------------------------------------------------------------------
    if "garbage_collection" in ops_to_run:
        op_area = shard_root / "op_gc"
        op_area.mkdir(exist_ok=True)
        before_d, after_d = op_area / "before", op_area / "after"
        shutil.copytree(storage, before_d, symlinks=True)
        tr = op_area / "gc_trace.log"
        r_gc = run_traced_cmd(
            [
                str(fg_bin),
                "gc",
                str(storage),
                TENANT_ID,
                REPO_ID,
                "--trusted-local",
                "--object-format",
                fmt,
                "--apply",
            ],
            tr,
            use_seccomp=use_seccomp,
        )
        if r_gc.returncode != 0:
            raise RuntimeError(f"fg gc --apply failed: {r_gc.stdout} {r_gc.stderr}")
        shutil.copytree(storage, after_d, symlinks=True)
        res = run_cut_and_verify(
            op_name="garbage_collection",
            cut_label="post_reply",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=op_area,
            before_root=before_d,
            after_root=after_d,
            trace_text=tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=storage,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": ctx["main_oid"]}},
            seed=seed + 15,
            disk_budget=budget,
            logger=logger,
        )
        results.append(res)

        # Real mid-operation cut inside garbage collection (strace SIGKILL on sync #1).
        gc_mid_area = op_area / "gc_mid_sync_1"
        gc_mid_area.mkdir(exist_ok=True)
        gc_mid_store = gc_mid_area / "store"
        shutil.copytree(before_d, gc_mid_store, symlinks=True)
        gc_mid_tr = gc_mid_area / "kill_trace.log"
        _ = run_traced_cmd(
            [
                str(fg_bin),
                "gc",
                str(gc_mid_store),
                TENANT_ID,
                REPO_ID,
                "--trusted-local",
                "--object-format",
                fmt,
                "--apply",
            ],
            gc_mid_tr,
            use_seccomp=use_seccomp,
            kill_on_sync_when=1,
        )
        gc_mid_after = gc_mid_area / "at_cut"
        shutil.copytree(gc_mid_store, gc_mid_after, symlinks=True)
        res_gc_mid = run_cut_and_verify(
            op_name="garbage_collection",
            cut_label="mid_sync_when_1",
            fg_bin=fg_bin,
            git_bin=git_bin,
            fmt=fmt,
            area=gc_mid_area,
            before_root=before_d,
            after_root=gc_mid_after,
            trace_text=gc_mid_tr.read_text(encoding="utf-8", errors="replace"),
            traced_storage=gc_mid_store,
            owner_token=owner_token,
            reviewer_token=reviewer_token,
            expected_check={"refs_equal": {"refs/heads/main": ctx["main_oid"]}},
            seed=seed + 115,
            disk_budget=budget,
            logger=logger,
            random_samples=1,
            allow_clean_refusal=True,
        )
        results.append(res_gc_mid)
        shutil.rmtree(gc_mid_store, ignore_errors=True)
        shutil.rmtree(gc_mid_after, ignore_errors=True)
        shutil.rmtree(before_d, ignore_errors=True)
        shutil.rmtree(after_d, ignore_errors=True)

    return {
        "shard": shard,
        "format": fmt,
        "post_reply_covered": sorted(post_reply_covered),
        "peak_disk_mib": round(budget.peak_bytes / (1024 * 1024), 2),
        "results": results,
    }


def run_before_fg_control(
    *,
    before_fg: Path,
    before_sha: str,
    git_bin: Path,
    work_root: Path,
    seed: int,
    use_seccomp: bool,
    logger: StepLogger,
) -> dict[str, Any]:
    """AC 1: Prove the suite catches all three durability defects on the pre-fix binary."""
    area = work_root / "before_fg_control"
    area.mkdir(parents=True, exist_ok=True)
    owner_token = secrets.token_hex(32)
    reviewer_token = secrets.token_hex(32)
    logger.add_secret(owner_token)
    logger.add_secret(reviewer_token)
    budget = DiskBudget(area, 1024)
    fmt = "sha1"

    ctx = seed_repository(before_fg, git_bin, area / "repo", fmt, owner_token, reviewer_token)
    storage: Path = ctx["storage"]
    src: Path = ctx["src"]
    home: Path = ctx["home"]
    creds: Path = ctx["creds"]
    env_auth = git_env(git_bin, home, token=owner_token)

    def push_one(url: str, name: str, body: str) -> str:
        (src / name).write_text(body, encoding="utf-8")
        assert run_cmd([str(git_bin), "add", name], cwd=src, env=env_auth).returncode == 0
        assert run_cmd([str(git_bin), "commit", "-q", "-m", name], cwd=src, env=env_auth).returncode == 0
        oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=src, env=env_auth).stdout.strip()
        p = run_cmd([str(git_bin), "push", url, "refs/heads/main"], cwd=src, env=env_auth)
        if p.returncode != 0:
            raise RuntimeError(f"before-fg push failed: {p.stderr}")
        return oid

    # 1. Defect 9kt0k: acknowledged push lost when unsynced WAL tail is dropped.
    before_p, after_p = area / "d1_before", area / "d1_after"
    shutil.copytree(storage, before_p, symlinks=True)
    tr_p = area / "d1_trace.log"
    proc, fh, url = start_http_server(
        before_fg, storage, creds, area / "d1_stop", area / "d1_err", strace_out=tr_p, use_seccomp=use_seccomp, allow_pulls=False
    )
    try:
        oid_1 = push_one(url, "before1.txt", "defect-9kt0k\n")
        shutil.copytree(storage, after_p, symlinks=True)
    finally:
        stop_http_server(proc, fh, area / "d1_stop", kill=True)
    d1 = run_cut_and_verify(
        op_name="before_9kt0k_push",
        cut_label="post_reply",
        fg_bin=before_fg,
        git_bin=git_bin,
        fmt=fmt,
        area=area / "d1_eval",
        before_root=before_p,
        after_root=after_p,
        trace_text=tr_p.read_text(encoding="utf-8", errors="replace"),
        traced_storage=storage,
        owner_token=owner_token,
        reviewer_token=reviewer_token,
        expected_check={"refs_equal": {"refs/heads/main": oid_1}},
        seed=seed + 101,
        disk_budget=budget,
        logger=logger,
        expect_failure=True,
    )

    # 2. Defect owayu: stale -shm alongside complete WAL hides acknowledged push.
    before_s = area / "d2_before"
    shutil.copytree(storage, before_s, symlinks=True)
    proc, fh, url = start_http_server(before_fg, storage, creds, area / "d2_stop", area / "d2_err", allow_pulls=False)
    try:
        oid_2 = push_one(url, "before2.txt", "defect-owayu\n")
        after_s = area / "d2_after"
        shutil.copytree(storage, after_s, symlinks=True)
    finally:
        stop_http_server(proc, fh, area / "d2_stop", kill=True)
    d2_state = area / "d2_stale_shm"
    shutil.copytree(after_s, d2_state, symlinks=True)
    old_shm = before_s / "authority.fsqlite-shm"
    if old_shm.is_file():
        (d2_state / "authority.fsqlite-shm").write_bytes(old_shm.read_bytes())
    d2_ver = verify_recovered_state(
        fg_bin=before_fg,
        git_bin=git_bin,
        state_dir=d2_state,
        scratch_dir=area / "d2_verify",
        fmt=fmt,
        owner_token=owner_token,
        reviewer_token=reviewer_token,
        expected_check={"refs_equal": {"refs/heads/main": oid_2}},
    )
    d2_caught = not d2_ver["ok"]
    logger.log(
        step="before_owayu_stale_shm",
        fmt=fmt,
        inp=f"before_sha={before_sha} stale -shm with complete WAL",
        expected="defect_detected",
        actual=f"caught={d2_caught} reason={d2_ver.get('reason', 'passed')}",
        exit_code=0 if d2_caught else 1,
        elapsed_ms=0,
    )

    # 3. Defect iq68j: honest trace-governed mid-checkpoint torn DB cut using
    #    `strace -P authority.fsqlite -e inject=fsync,fdatasync:signal=KILL:when=1`.
    #    Both pre-fix and repaired binaries go through the exact same steps: WAL is
    #    dropped ONLY if the trace proves the binary did NOT sync the WAL before the
    #    first DB checkpoint write (so repaired binaries report caught=False!).
    d3_res = run_mid_checkpoint_torn_db_cut(
        op_name="before_iq68j_torn_checkpoint",
        cut_label=f"before_sha={before_sha}",
        fg_bin=before_fg,
        git_bin=git_bin,
        fmt=fmt,
        area=area / "d3_real_cut",
        seed_storage=storage,
        src=src,
        base_oid=oid_2,
        home=home,
        owner_token=owner_token,
        reviewer_token=reviewer_token,
        seed=seed + 303,
        use_seccomp=use_seccomp,
        disk_budget=budget,
        logger=logger,
        num_pushes=4,
        num_states=4,
        expect_failure=True,
    )
    d3_caught = bool(d3_res["passed"])

    return {
        "before_sha": before_sha,
        "before_fg_digest": sha256_file(before_fg),
        "caught_9kt0k": d1["passed"],
        "caught_owayu": d2_caught,
        "caught_iq68j": d3_caught,
        "iq68j_log_synced_before_first_db_write": d3_res["log_synced_before_first_db_write"],
        "iq68j_changed_db_pages": d3_res["changed_db_pages"],
        "all_three_caught": bool(d1["passed"] and d2_caught and d3_caught),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True, help="Path to fg binary under test")
    parser.add_argument("--git", type=Path, required=True, help="Path to pinned Git oracle binary")
    parser.add_argument("--work", type=Path, required=True, help="Scratch working directory")
    parser.add_argument("--ndjson", type=Path, required=True, help="Per-step NDJSON output path")
    parser.add_argument("--summary-json", type=Path, required=True, help="Summary JSON output path")
    parser.add_argument("--sha", type=str, default="unknown", help="Git SHA under test")
    parser.add_argument(
        "--formats",
        type=str,
        default="sha1,sha256",
        help="Comma-separated object formats (sha1,sha256)",
    )
    parser.add_argument(
        "--shard",
        choices=[*sorted(SHARD_OPERATIONS.keys()), "before_only"],
        default="all",
        help="Sub-shard to run (each shard uses separate stores and stays <60s)",
    )
    parser.add_argument("--seed", type=int, default=20261225, help="Deterministic RNG seed")
    parser.add_argument("--max-disk-mib", type=int, default=512, help="Hard disk usage cap in MiB")
    parser.add_argument("--before-fg", type=Path, default=None, help="Optional pre-fix fg binary (AC 1)")
    parser.add_argument("--before-sha", type=str, default="0aa6090db", help="SHA of --before-fg binary")
    parser.add_argument("--plant-missing-pack-sync", action="store_true", help="AC 2 planted fault check")
    parser.add_argument("--plant-control-failure", action="store_true", help="AC 4 planted control check")
    args = parser.parse_args(argv)

    print(f"COVERAGE STATEMENT: {COVERAGE_STATEMENT}", flush=True)

    tracer_ok, tracer_detail = check_tracer_available()
    if not tracer_ok:
        print(f"UNSUPPORTED: {tracer_detail}", file=sys.stderr, flush=True)
        return 77

    use_seccomp = strace_supports_seccomp()
    fg_bin = args.fg.resolve(strict=True)
    git_bin = args.git.resolve(strict=True)
    args.work.mkdir(parents=True, exist_ok=True)
    fg_digest = sha256_file(fg_bin)
    logger = StepLogger(args.ndjson, args.sha, fg_digest)

    formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    shard_summaries: list[dict[str, Any]] = []
    covered_by_fmt: dict[str, set[str]] = {}
    all_passed = True

    if args.shard != "before_only":
        for fmt in formats:
            s_res = run_shard(
                fg_bin=fg_bin,
                git_bin=git_bin,
                work_root=args.work,
                fmt=fmt,
                shard=args.shard,
                seed=args.seed,
                max_disk_mib=args.max_disk_mib,
                use_seccomp=use_seccomp,
                logger=logger,
                plant_control_failure=args.plant_control_failure,
                plant_missing_pack_sync=args.plant_missing_pack_sync,
            )
            shard_summaries.append(s_res)
            covered_by_fmt[fmt] = set(s_res["post_reply_covered"])
            for r in s_res["results"]:
                if not r["passed"]:
                    all_passed = False

    # Enforce AC 5 when running the full `all` shard: every DELIVER operation must have a post-reply cut.
    if args.shard == "all":
        for fmt in formats:
            check_required_operations_covered(covered_by_fmt[fmt], REQUIRED_OPERATIONS)

    before_summary = None
    if args.before_fg is not None:
        before_summary = run_before_fg_control(
            before_fg=args.before_fg.resolve(strict=True),
            before_sha=args.before_sha,
            git_bin=git_bin,
            work_root=args.work,
            seed=args.seed,
            use_seccomp=use_seccomp,
            logger=logger,
        )
        if not before_summary["all_three_caught"]:
            all_passed = False

    logger.verify_no_leaks()

    total_possible = sum(
        r["counts"]["possible"] for s in shard_summaries for r in s["results"]
    )
    total_unique = sum(
        r["counts"]["pruned_unique"] for s in shard_summaries for r in s["results"]
    )
    total_built = sum(
        r["counts"]["built"] for s in shard_summaries for r in s["results"]
    )

    summary = {
        "bead": "frankengit-power-cut-states-suite-i3dqf",
        "sha": args.sha,
        "fg_digest": fg_digest,
        "shard": args.shard,
        "seed": args.seed,
        "tracer": tracer_detail,
        "coverage_statement": COVERAGE_STATEMENT,
        "state_counts_total": {
            "possible": total_possible,
            "pruned_unique": total_unique,
            "built": total_built,
        },
        "shards": shard_summaries,
        "before_fg_control": before_summary,
        "status": "pass" if all_passed else "fail",
    }
    args.summary_json.parent.mkdir(parents=True, exist_ok=True)
    args.summary_json.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": summary["status"],
                "shard": args.shard,
                "formats": formats,
                "state_counts_total": summary["state_counts_total"],
                "before_fg_all_three_caught": (
                    before_summary["all_three_caught"] if before_summary else None
                ),
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
