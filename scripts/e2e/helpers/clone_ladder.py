#!/usr/bin/env python3
"""Clone-at-size ladder (frankengit-epic-zy8q.53).

For each rung of `scripts/e2e/suites/transport/clone_ladder.tsv`, runs two
stages against the real `fg`:

  clone   a stock `git clone --mirror` over loopback smart HTTP from a separate
          `fg serve-http` process started with the production pack flags;
  export  `fg export` of the same storage root.

Each stage is classified as `pass` (completed, refs equal to the rung's
expected refs, reachable object set equal to the pinned source, `git fsck
--strict` clean), `refusal` (fg reported a typed cause), or `failure` (anything
else: a timeout, a disconnect, a verification mismatch, a crash, or a refusal
whose cause the server did not log, recorded as `cause_unlogged`). The gate
that reads these results counts a refusal as a failure.

Subcommands:
  prepare   create a rung's storage root (`fg import` of an exact-closure bare
            copy, or a copy of a crash-consistent storage snapshot) and record
            how it was made;
  run       run the stages for the selected rungs and append one NDJSON record
            per rung and stage; exit 1 if any record is not a pass (every rung
            is still attempted), 3 if a rung's storage root or listener
            matches a configured live one (nothing is started);
  describe  print a manifest row (objects, expanded and packed bytes) for a
            pinned commit, by the method the manifest header states;
  generate  write a deterministic synthetic repository (smoke variant).

This is a development/benchmark harness. It never touches a live storage root:
the live set is declared by the operator (--live-config) and checked before any
process starts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import re
import secrets
import select
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = "frankengit.clone-ladder.v1"
TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"

# The upload flags each public forge's `fg serve-http` runs with on the host that
# serves frankengit.com (forge.sh serve, plus SERVE_EXTRA in that forge's site.env),
# by manifest repository. Recorded verbatim in every clone record. The asupersync
# forge raises two upload bounds its history needs: a 35.1 MiB blob
# (.beads/issues.jsonl at 3be80e0d) is over the default --pack-max-blob-mib, and
# the visibility proof over its history is over the default
# --upload-max-graph-edges. With the defaults, discovery of that storage refuses
# before any ref is advertised. Its receive-only flags (--receive-*,
# --processing-timeout-secs) are left out: the ladder never receives.
BASE_SERVE_FLAGS = (
    "--max-in-flight", "16",
    "--pack-max-expanded-mib", "16384",
    "--pack-cache-mib", "1024",
    "--session-timeout-secs", "900",
)
# `generated` is the smoke suite's synthetic repository (clone_ladder_smoke.sh,
# `describe --repository generated`): no forge serves it, so it takes the base
# flags. Any other undeclared repository refuses rather than guessing.
SMOKE_REPOSITORY = "generated"
PRODUCTION_SERVE_FLAGS = {
    "frankengit": BASE_SERVE_FLAGS,
    SMOKE_REPOSITORY: BASE_SERVE_FLAGS,
    "asupersync": (
        "--max-in-flight", "16",
        "--pack-max-expanded-mib", "16384",
        "--pack-cache-mib", "1024",
        "--session-timeout-secs", "3600",
        "--upload-max-graph-edges", "33554432",
        "--pack-max-blob-mib", "128",
    ),
}
# `fg export` takes the pack bounds of the same forge.
PRODUCTION_EXPORT_FLAGS = {
    "frankengit": ("--pack-max-expanded-mib", "16384"),
    SMOKE_REPOSITORY: ("--pack-max-expanded-mib", "16384"),
    "asupersync": ("--pack-max-expanded-mib", "16384", "--pack-max-blob-mib", "128"),
}


def serve_flags(repository: str) -> tuple[str, ...]:
    """The live forge's upload flags for a manifest repository; unknown ones refuse."""
    try:
        return PRODUCTION_SERVE_FLAGS[repository]
    except KeyError:
        raise LadderError(f"no production serve flags recorded for repository {repository!r}") from None


def export_flags(repository: str) -> tuple[str, ...]:
    try:
        return PRODUCTION_EXPORT_FLAGS[repository]
    except KeyError:
        raise LadderError(f"no production export flags recorded for repository {repository!r}") from None


def export_command_clock(repository: str) -> str:
    """The `fg --timeout-secs` clock the export stage runs under.

    `fg export` runs on the operator's command clock (frankengit-root-doctrine-x2mv.4.50),
    300 s unless `fg --timeout-secs` selects another. No forge runs `fg export`, so the
    ladder declares the clock its operator already grants a full served clone of the same
    closure: the repository's `--session-timeout-secs` (frankengit-oyq1).
    """
    flags = serve_flags(repository)
    return flags[flags.index("--session-timeout-secs") + 1]
IMPORT_MAX_EXPANDED_MIB = "16384"

MANIFEST_COLUMNS = (
    "rung", "repository", "pinned_commit", "objects", "expanded_bytes",
    "packed_bytes", "storage_method", "source",
)
STORAGE_METHODS = ("fg-import", "copied-storage-root")
RECORD_FIELDS = (
    "sha", "rung", "repo", "commit", "objects", "expanded_bytes", "packed_bytes",
    "stage", "transport", "elapsed_ms", "server_cpu_ms", "peak_rss_bytes",
    "bytes_out", "outcome", "refusal_cause", "fsck_result", "refs_equal",
    "objects_equal",
)

LIVE_REFUSAL_EXIT = 3


@dataclass(frozen=True)
class RepoIds:
    """The storage root's tenant, repository and the principal the ladder reads as."""
    tenant: str = TENANT
    repository: str = REPOSITORY
    principal: str = PRINCIPAL

    @classmethod
    def from_preparation(cls, record: dict) -> "RepoIds":
        return cls(record.get("tenant", TENANT), record.get("repository_id", REPOSITORY),
                   record.get("principal", PRINCIPAL))

    def validate(self) -> None:
        for name, value in (("tenant", self.tenant), ("repository", self.repository),
                            ("principal", self.principal)):
            if not re.fullmatch(r"[0-9a-f]{32}", value):
                raise LadderError(f"{name} id must be 32 lowercase hex characters")


class LadderError(Exception):
    """A harness precondition failed; nothing about fg is implied."""


class LiveTargetRefusal(LadderError):
    """A rung's storage root or listener is a configured live one."""


# --------------------------------------------------------------------------
# Classification (pure; unit-tested in test_clone_ladder.py)
# --------------------------------------------------------------------------

UPLOAD_CAUSE = re.compile(
    r"Smart HTTP upload (?:fetch|discovery) "
    r"(?:refused before response|ended after starting response): (?P<cause>[^\n]+)"
)
DISCONNECT = re.compile(
    r"early EOF|unexpected disconnect|remote end hung up unexpectedly|"
    r"RPC failed; curl (?:18|52|55|56)|transfer closed with outstanding read data|"
    r"Connection reset by peer|invalid index-pack output"
)
HTTP_STATUS = re.compile(r"returned error: (?P<status>[45]\d\d)|HTTP (?P<status2>[45]\d\d)")
PANIC = re.compile(r"panicked at|stack backtrace|RUST_BACKTRACE")


@dataclass
class Verdict:
    outcome: str  # pass | refusal | failure
    refusal_cause: str | None = None
    failure_kind: str | None = None

    def as_fields(self) -> dict:
        return {
            "outcome": self.outcome,
            "refusal_cause": self.refusal_cause,
            "failure_kind": self.failure_kind,
        }


def classify_clone(exit_code: int | None, timed_out: bool, client_stderr: str,
                   server_log: str, refs_equal: bool | None,
                   objects_equal: bool | None, fsck_clean: bool | None) -> Verdict:
    """Classify one stock-clone stage from its client and server transcripts."""
    if timed_out:
        return Verdict("failure", failure_kind="timeout")
    if exit_code == 0:
        if refs_equal and objects_equal and fsck_clean:
            return Verdict("pass")
        return Verdict("failure", failure_kind="verification_mismatch")
    logged = UPLOAD_CAUSE.search(server_log or "")
    if logged:
        return Verdict("refusal", refusal_cause=logged.group("cause").strip())
    if HTTP_STATUS.search(client_stderr or "") or "remote: " in (client_stderr or ""):
        return Verdict("failure", failure_kind="cause_unlogged")
    if DISCONNECT.search(client_stderr or ""):
        return Verdict("failure", failure_kind="disconnect")
    return Verdict("failure", failure_kind="client_error")


def classify_export(exit_code: int | None, timed_out: bool, stderr: str,
                    refs_equal: bool | None, objects_equal: bool | None,
                    fsck_clean: bool | None) -> Verdict:
    """Classify one `fg export` stage from its exit status and stderr."""
    if timed_out:
        return Verdict("failure", failure_kind="timeout")
    if exit_code == 0:
        if refs_equal and objects_equal and fsck_clean:
            return Verdict("pass")
        return Verdict("failure", failure_kind="verification_mismatch")
    text = stderr or ""
    if exit_code is not None and exit_code < 0:
        return Verdict("failure", failure_kind=f"signal_{-exit_code}")
    if PANIC.search(text) or exit_code == 101:
        return Verdict("failure", failure_kind="crash")
    typed = [line for line in text.splitlines() if line.startswith("fg: ")]
    if exit_code == 2 and typed:
        return Verdict("refusal", refusal_cause=typed[-1][len("fg: "):].strip())
    return Verdict("failure", failure_kind="cause_unlogged")


# --------------------------------------------------------------------------
# Manifest and live-target guard
# --------------------------------------------------------------------------

@dataclass
class Rung:
    rung: str
    repository: str
    pinned_commit: str
    objects: int
    expanded_bytes: int
    packed_bytes: int
    storage_method: str
    source: str


def load_manifest(path: Path) -> list[Rung]:
    rungs: list[Rung] = []
    header: list[str] | None = None
    for number, raw in enumerate(path.read_text().splitlines(), start=1):
        if not raw.strip() or raw.startswith("#"):
            continue
        cells = raw.split("\t")
        if header is None:
            header = cells
            if tuple(header) != MANIFEST_COLUMNS:
                raise LadderError(f"{path}:{number}: header must be {MANIFEST_COLUMNS}")
            continue
        if len(cells) != len(MANIFEST_COLUMNS):
            raise LadderError(f"{path}:{number}: expected {len(MANIFEST_COLUMNS)} cells")
        row = dict(zip(MANIFEST_COLUMNS, cells))
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", row["pinned_commit"]):
            raise LadderError(f"{path}:{number}: pinned_commit must be a full object id")
        if row["storage_method"] not in STORAGE_METHODS:
            raise LadderError(f"{path}:{number}: storage_method must be one of {STORAGE_METHODS}")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", row["rung"]):
            raise LadderError(f"{path}:{number}: invalid rung name")
        try:
            rung = Rung(row["rung"], row["repository"], row["pinned_commit"],
                        int(row["objects"]), int(row["expanded_bytes"]),
                        int(row["packed_bytes"]), row["storage_method"], row["source"])
        except ValueError as error:
            raise LadderError(f"{path}:{number}: {error}") from error
        if any(existing.rung == rung.rung for existing in rungs):
            raise LadderError(f"{path}:{number}: duplicate rung {rung.rung}")
        rungs.append(rung)
    if header is None or not rungs:
        raise LadderError(f"{path}: no rungs")
    return rungs


@dataclass
class LiveSet:
    storage_roots: list[Path] = field(default_factory=list)
    listeners: list[str] = field(default_factory=list)


def load_live(paths: list[Path]) -> LiveSet:
    """Read operator-declared live targets: `storage<TAB>/abs/path` or `listen<TAB>host:port`."""
    live = LiveSet()
    for path in paths:
        for number, raw in enumerate(path.read_text().splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            kind, _, value = line.partition("\t")
            value = value.strip()
            if kind == "storage" and value.startswith("/"):
                live.storage_roots.append(Path(os.path.realpath(value)))
            elif kind == "listen" and value:
                live.listeners.append(value)
            else:
                raise LadderError(f"{path}:{number}: expected 'storage<TAB>/abs' or 'listen<TAB>host:port'")
    return live


def check_not_live(storage_root: Path, listen: str, live: LiveSet) -> None:
    candidate = Path(os.path.realpath(storage_root))
    for root in live.storage_roots:
        if candidate == root or root in candidate.parents or candidate in root.parents:
            raise LiveTargetRefusal(
                f"refusing to start: ladder storage root {candidate} overlaps live storage root {root}")
    if listen in live.listeners:
        raise LiveTargetRefusal(f"refusing to start: ladder listener {listen} is a live listener")


# --------------------------------------------------------------------------
# Git helpers
# --------------------------------------------------------------------------

@dataclass
class GitClient:
    binary: str
    exec_path: str | None
    home: Path

    def env(self) -> dict:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "LC_ALL": "C",
        }
        # A relocated oracle install finds its helpers (git-remote-http) only
        # through GIT_EXEC_PATH, so a caller's own setting survives the clean
        # environment unless --git-exec-path names another.
        exec_path = self.exec_path or os.environ.get("GIT_EXEC_PATH")
        if exec_path:
            env["GIT_EXEC_PATH"] = exec_path
        return env

    def run(self, *args: str, input_text: str | None = None, check: bool = True,
            timeout: float | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([self.binary, *args], env=self.env(), input=input_text,
                              capture_output=True, text=True, check=check, timeout=timeout)

    def version(self) -> str:
        return self.run("--version").stdout.strip()


def object_set_digest(git: GitClient, git_dir: Path, tips: list[str]) -> tuple[int, str]:
    """Count and digest the reachable object set from `tips` (or --all when empty)."""
    args = ["--git-dir", str(git_dir), "rev-list", "--objects"]
    args += tips if tips else ["--all"]
    listing = git.run(*args).stdout
    ids = sorted({line.split(" ", 1)[0] for line in listing.splitlines() if line})
    digest = hashlib.sha256("\n".join(ids).encode()).hexdigest()
    return len(ids), digest


def refs_of(git: GitClient, git_dir: Path) -> dict[str, str]:
    out = git.run("--git-dir", str(git_dir), "for-each-ref",
                  "--format=%(refname) %(objectname)").stdout
    refs = {}
    for line in out.splitlines():
        name, _, oid = line.partition(" ")
        refs[name] = oid
    return refs


def fsck_strict(git: GitClient, git_dir: Path, timeout: float) -> tuple[bool, str]:
    try:
        done = git.run("--git-dir", str(git_dir), "fsck", "--strict", "--no-progress",
                       check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    if done.returncode == 0:
        return True, "clean"
    return False, f"exit {done.returncode}: {(done.stderr + done.stdout)[-400:]}"


def read_expected_refs(rung_dir: Path) -> dict[str, str]:
    refs = {}
    for line in (rung_dir / "expected-refs.tsv").read_text().splitlines():
        if line.strip():
            name, oid = line.split("\t")
            refs[name] = oid
    return refs


def pack_bytes(git_dir: Path) -> int:
    return sum(p.stat().st_size for p in (git_dir / "objects" / "pack").glob("*.pack"))


# --------------------------------------------------------------------------
# Process measurement
# --------------------------------------------------------------------------

CLK_TCK = os.sysconf("SC_CLK_TCK")


def proc_usage(pid: int) -> tuple[int | None, int | None]:
    """CPU milliseconds and peak RSS bytes of a live process, from /proc."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        fields = stat[stat.rindex(")") + 2:].split()
        cpu_ms = (int(fields[11]) + int(fields[12])) * 1000 // CLK_TCK
        hwm = None
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                hwm = int(line.split()[1]) * 1024
        return cpu_ms, hwm
    except (OSError, ValueError, IndexError):
        return None, None


def run_measured(argv: list[str], timeout: float, stderr_path: Path, stdout_path: Path,
                 grace: float = 30.0) -> tuple[int | None, bool, float, int, int]:
    """Run a child; return (exit, timed_out, elapsed_s, cpu_ms, peak_rss_bytes).

    On timeout the child gets SIGTERM, then SIGKILL after `grace` seconds; it is
    always reaped through wait4 so its CPU and peak RSS are still recorded.
    """
    start = time.monotonic()
    with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
        child = subprocess.Popen(argv, stdout=out, stderr=err)
    timed_out = False
    signalled_at = None
    while True:
        pid, status, usage = os.wait4(child.pid, os.WNOHANG)
        if pid:
            break
        now = time.monotonic()
        if signalled_at is None and now - start > timeout:
            timed_out = True
            child.send_signal(signal.SIGTERM)
            signalled_at = now
        elif signalled_at is not None and now - signalled_at > grace:
            child.kill()
            pid, status, usage = os.wait4(child.pid, 0)
            break
        time.sleep(0.2)
    child.returncode = os.waitstatus_to_exitcode(status)
    elapsed = time.monotonic() - start
    cpu_ms = int((usage.ru_utime + usage.ru_stime) * 1000)
    rss = usage.ru_maxrss * 1024
    return (None if timed_out else child.returncode), timed_out, elapsed, cpu_ms, rss


def _text(value) -> str:
    if value is None:
        return ""
    return value.decode(errors="replace") if isinstance(value, bytes) else value


# --------------------------------------------------------------------------
# Stages
# --------------------------------------------------------------------------

@dataclass
class Server:
    process: subprocess.Popen
    url: str
    token: str
    stop_file: Path
    stderr_path: Path


def start_server(fg: str, storage: Path, run_dir: Path, listen: str,
                 flags: tuple[str, ...], ids: RepoIds) -> Server:
    header = subprocess.run([fg, "serve-http", str(storage), ids.tenant, ids.repository, "127.0.0.1:0",
                             "--trusted-local", "--print-credentials-header"],
                            capture_output=True, text=True, check=True, timeout=120).stdout.strip()
    token = secrets.token_hex(32)
    credentials = run_dir / "credentials"
    credentials.write_text(f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {ids.principal} read\n")
    os.chmod(credentials, 0o600)
    stop_file = run_dir / "stop"
    stderr_path = run_dir / "serve.stderr"
    argv = [fg, "serve-http", str(storage), ids.tenant, ids.repository, listen, "--trusted-local",
            "--credentials-file", str(credentials), "--continuous", "--stop-file", str(stop_file),
            *flags]
    with stderr_path.open("w") as stderr_sink:  # the child keeps its own descriptor
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=stderr_sink,
                                   env={**os.environ, "FGIT_TRACE_UPLOAD_VISIBILITY": "1"})
    deadline = time.monotonic() + 180
    pending = b""
    while time.monotonic() < deadline:
        readable, _, _ = select.select([process.stdout], [], [], max(0.0, deadline - time.monotonic()))
        if not readable:
            break
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            break
        pending += chunk
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            try:
                ready = json.loads(line) if line.lstrip().startswith(b"{") else None
            except ValueError:
                ready = None
            if isinstance(ready, dict) and ready.get("type") == "smart_http_listening":
                drain_to(process.stdout, run_dir / "serve.stdout", pending)
                return Server(process, ready["url"], token, stop_file, stderr_path)
    process.kill()
    process.wait()
    raise LadderError("fg serve-http did not become ready: " + stderr_path.read_text()[-1500:])


def drain_to(stream, path: Path, already: bytes) -> None:
    """Copy the rest of a child's stdout to a file so the pipe can never fill."""
    def pump():
        with path.open("wb") as sink:
            sink.write(already)
            for block in iter(lambda: stream.read1(65536), b""):
                sink.write(block)
    threading.Thread(target=pump, daemon=True).start()


def stop_server(server: Server) -> int | None:
    server.stop_file.write_text("")
    try:
        return server.process.wait(timeout=300)
    except subprocess.TimeoutExpired:
        server.process.terminate()
        return server.process.wait(timeout=60)


def clone_stage(args, ids: RepoIds, rung_dir: Path, run_dir: Path, git: GitClient,
                expected_refs: dict, expected_objects: tuple[int, str], repository: str) -> dict:
    flags = serve_flags(repository)
    server = start_server(args.fg, rung_dir / "storage", run_dir, args.listen, flags, ids)
    remote = server.url.replace("://", f"://git:{server.token}@", 1)
    mirror = run_dir / "mirror.git"
    start = time.monotonic()
    timed_out = False
    try:
        done = git.run("clone", "--mirror", "--quiet", remote, str(mirror), check=False,
                       timeout=args.clone_timeout)
        exit_code, client_stderr = done.returncode, done.stderr
    except subprocess.TimeoutExpired as expired:
        # TimeoutExpired carries bytes even when the run used text=True.
        exit_code, client_stderr, timed_out = None, _text(expired.stderr), True
    elapsed = time.monotonic() - start
    server_cpu_ms, peak_rss = proc_usage(server.process.pid)
    serve_exit = stop_server(server)
    server_log = server.stderr_path.read_text(errors="replace")
    (run_dir / "client.stderr").write_text(client_stderr or "")
    refs_equal = objects_equal = fsck_clean = None
    fsck_result = None
    bytes_out = None
    if exit_code == 0:
        bytes_out = pack_bytes(mirror)
        got_refs = refs_of(git, mirror)
        refs_equal = got_refs == expected_refs
        objects_equal = object_set_digest(git, mirror, []) == expected_objects
        fsck_clean, fsck_result = fsck_strict(git, mirror, args.fsck_timeout)
    verdict = classify_clone(exit_code, timed_out, client_stderr, server_log,
                             refs_equal, objects_equal, fsck_clean)
    return {
        "stage": "clone",
        "transport": "smart-http-loopback",
        "elapsed_ms": int(elapsed * 1000),
        "server_cpu_ms": server_cpu_ms,
        "peak_rss_bytes": peak_rss,
        "bytes_out": bytes_out,
        "bytes_out_basis": "received pack bytes",
        "fsck_result": fsck_result,
        "refs_equal": refs_equal,
        "objects_equal": objects_equal,
        "client_exit": exit_code,
        "client_stderr_tail": (client_stderr or "")[-600:],
        "server_exit": serve_exit,
        "server_log_causes": [m.group(0) for m in UPLOAD_CAUSE.finditer(server_log)][-3:],
        "visibility_reads": visibility_reads(server_log),
        "serve_flags": list(flags),
        **verdict.as_fields(),
    }


def export_argv(fg: str, storage: Path, ids: RepoIds, pack: Path, repository: str) -> list[str]:
    """`fg --timeout-secs <clock> export ...`: the global clock precedes the subcommand."""
    return [fg, "--timeout-secs", export_command_clock(repository), "export", str(storage),
            ids.tenant, ids.repository, str(pack), *export_flags(repository)]


def export_stage(args, ids: RepoIds, rung_dir: Path, run_dir: Path, git: GitClient,
                 expected_refs: dict, expected_objects: tuple[int, str], repository: str) -> dict:
    pack = run_dir / "export.pack"
    flags = export_flags(repository)
    clock = export_command_clock(repository)
    argv = export_argv(args.fg, rung_dir / "storage", ids, pack, repository)
    exit_code, timed_out, elapsed, cpu_ms, rss = run_measured(
        argv, args.export_timeout, run_dir / "export.stderr", run_dir / "export.stdout")
    stderr = (run_dir / "export.stderr").read_text(errors="replace")
    refs_equal = objects_equal = fsck_clean = None
    fsck_result = None
    bytes_out = None
    if exit_code == 0 and pack.exists():
        bytes_out = pack.stat().st_size
        check = run_dir / "export-check.git"
        git.run("init", "--quiet", "--bare", str(check))
        with pack.open("rb") as source:
            subprocess.run([git.binary, "--git-dir", str(check), "index-pack", "--stdin"],
                           stdin=source, env=git.env(), capture_output=True, check=True,
                           timeout=args.fsck_timeout)
        missing = []
        for name, oid in expected_refs.items():
            done = git.run("--git-dir", str(check), "update-ref", name, oid, check=False)
            if done.returncode != 0:
                missing.append(name)
        refs_equal = not missing and refs_of(git, check) == expected_refs
        objects_equal = object_set_digest(git, check, []) == expected_objects
        fsck_clean, fsck_result = fsck_strict(git, check, args.fsck_timeout)
    verdict = classify_export(exit_code, timed_out, stderr, refs_equal, objects_equal, fsck_clean)
    return {
        "stage": "export",
        "transport": "fg-export",
        "elapsed_ms": int(elapsed * 1000),
        "server_cpu_ms": cpu_ms,
        "peak_rss_bytes": rss,
        "bytes_out": bytes_out,
        "bytes_out_basis": "exported pack bytes",
        "fsck_result": fsck_result,
        "refs_equal": refs_equal,
        "objects_equal": objects_equal,
        "export_exit": exit_code,
        "export_stderr_tail": stderr[-600:],
        "export_flags": list(flags),
        "export_command_clock_s": int(clock),
        **verdict.as_fields(),
    }


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def host_description(root: Path) -> str:
    try:
        mem = next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
                   if line.startswith("MemTotal:"))
        mem_gib = f"{int(mem) / 1048576:.0f} GiB RAM"
    except (OSError, StopIteration):
        mem_gib = "unknown RAM"
    fs = subprocess.run(["df", "--output=fstype", str(root)], capture_output=True, text=True,
                        timeout=60).stdout.split()
    return (f"{platform.system()} {platform.release()} {platform.machine()}, "
            f"{os.cpu_count()} CPUs, {mem_gib}, ladder root on {fs[-1] if fs else 'unknown'}")


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def command_run(args) -> int:
    rungs = load_manifest(Path(args.manifest))
    if args.rungs:
        wanted = args.rungs.split(",")
        unknown = set(wanted) - {r.rung for r in rungs}
        if unknown:
            raise LadderError(f"unknown rungs {sorted(unknown)}")
        rungs = [r for r in rungs if r.rung in wanted]
    if not args.live_config:
        raise LadderError("no --live-config: declare the host's live storage roots and listeners")
    live = load_live([Path(p) for p in args.live_config])
    root = Path(args.root)
    for rung in rungs:  # Guard every rung before any process starts.
        check_not_live(root / rung.rung / "storage", args.listen, live)
    stages = args.stages.split(",")
    git = GitClient(args.git, args.git_exec_path, Path(args.work) / "home")
    git.home.mkdir(parents=True, exist_ok=True)
    common = {
        "schema": SCHEMA,
        "sha": args.fg_sha,
        "fg_sha256": sha256_file(args.fg),
        "git_version": git.version(),
        "host": host_description(root),
        "run_id": args.run_id,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    all_pass = True
    for rung in rungs:
        rung_dir = root / rung.rung
        base = {**common, "rung": rung.rung, "repo": rung.repository, "commit": rung.pinned_commit,
                "objects": rung.objects, "expanded_bytes": rung.expanded_bytes,
                "packed_bytes": rung.packed_bytes, "storage_method": rung.storage_method}
        prepared = rung_dir / "prepare.json"
        if not (rung_dir / "storage").is_dir() or not prepared.is_file():
            for stage in stages:
                record = {**base, "stage": stage, "outcome": "failure",
                          "failure_kind": "rung_storage_missing", "refusal_cause": None}
                write_record(out, record)
            all_pass = False
            continue
        try:
            base["preparation"] = json.loads(prepared.read_text())
            ids = RepoIds.from_preparation(base["preparation"])
            ids.validate()
            expected_refs = read_expected_refs(rung_dir)
            source_dir = Path(base["preparation"]["source_git_dir"])
            tips = sorted(set(expected_refs.values()))
            expected_objects = object_set_digest(git, source_dir, tips)
        except (OSError, ValueError, KeyError, LadderError, subprocess.SubprocessError) as error:
            for stage in stages:
                write_record(out, {**base, "stage": stage, "outcome": "failure",
                                   "failure_kind": "expected_set_unavailable", "refusal_cause": None,
                                   "harness_error": str(error)[-600:]})
            all_pass = False
            continue
        base["expected_object_count"] = expected_objects[0]
        for stage in stages:
            run_dir = Path(args.work) / f"{rung.rung}-{stage}-{int(time.time())}"
            run_dir.mkdir(parents=True)
            runner = clone_stage if stage == "clone" else export_stage
            try:
                result = runner(args, ids, rung_dir, run_dir, git, expected_refs, expected_objects,
                                rung.repository)
            except (LadderError, subprocess.SubprocessError, OSError) as error:
                result = {"stage": stage, "outcome": "failure", "failure_kind": "harness_error",
                          "refusal_cause": None, "harness_error": str(error)[-600:]}
            record = {**base, **result, "artifacts": str(run_dir)}
            write_record(out, record)
            all_pass = all_pass and record["outcome"] == "pass"
            print(json.dumps({k: record.get(k) for k in ("rung", "stage", "outcome", "refusal_cause",
                                                          "failure_kind", "elapsed_ms")}), flush=True)
    return 0 if all_pass else 1


def write_record(out: Path, record: dict) -> None:
    for name in RECORD_FIELDS:
        record.setdefault(name, None)
    with out.open("a") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def command_prepare(args) -> int:
    rungs = {r.rung: r for r in load_manifest(Path(args.manifest))}
    if args.rung not in rungs:
        raise LadderError(f"unknown rung {args.rung}")
    rung = rungs[args.rung]
    live = load_live([Path(p) for p in args.live_config])
    rung_dir = Path(args.root) / rung.rung
    check_not_live(rung_dir / "storage", "", live)
    if (rung_dir / "storage").exists():
        raise LadderError(f"{rung_dir}/storage already exists; prepare never overwrites")
    rung_dir.mkdir(parents=True, exist_ok=True)
    ids = RepoIds(args.tenant, args.repository, args.principal)
    ids.validate()
    git = GitClient(args.git, args.git_exec_path, rung_dir / "home")
    git.home.mkdir(exist_ok=True)
    started = time.monotonic()
    record = {"rung": rung.rung, "method": rung.storage_method, "fg_sha256": sha256_file(args.fg),
              "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "tenant": ids.tenant, "repository_id": ids.repository, "principal": ids.principal}
    if rung.storage_method == "fg-import":
        source = rung_dir / "source.git"
        git.run("init", "--quiet", "--bare", str(source))
        # Exactly the pinned closure: no newer or unreachable objects reach fg import.
        # The tip goes into pack-objects' stdin BEFORE index-pack starts reading
        # its stdout; the reverse order deadlocks the pipeline.
        packer = subprocess.Popen([git.binary, "--git-dir", args.source_git, "pack-objects", "--revs",
                                   "--stdout", "--quiet"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, env=git.env())
        packer.stdin.write(f"{rung.pinned_commit}\n".encode())
        packer.stdin.close()
        indexer = subprocess.run([git.binary, "--git-dir", str(source), "index-pack", "--stdin"],
                                 stdin=packer.stdout, env=git.env(), capture_output=True)
        packer.stdout.close()
        if packer.wait() != 0 or indexer.returncode != 0:
            raise LadderError(f"exact-closure copy failed: {indexer.stderr[-400:]!r}")
        git.run("--git-dir", str(source), "update-ref", "refs/heads/main", rung.pinned_commit)
        git.run("--git-dir", str(source), "symbolic-ref", "HEAD", "refs/heads/main")
        count, _ = object_set_digest(git, source, [rung.pinned_commit])
        record.update({"source_git_dir": str(source), "source_repository": args.source_git,
                       "closure_objects": count, "closure_pack_bytes": pack_bytes(source)})
        storage = rung_dir / "storage"
        subprocess.run([args.fg, "init", str(storage), ids.tenant, ids.repository, "sha1", "--root-layout",
                        "authority-object-merkle-v2", "--initial-branch", "main"],
                       check=True, capture_output=True, text=True, timeout=600)
        imported = subprocess.run([args.fg, "import", str(storage), ids.tenant, ids.repository, ids.principal,
                                   f"clone-ladder-{rung.rung}", str(source), "--max-expanded-mib",
                                   IMPORT_MAX_EXPANDED_MIB, "--json"],
                                  capture_output=True, text=True)
        record.update({"import_exit": imported.returncode, "import_stdout_tail": imported.stdout[-800:],
                       "import_stderr_tail": imported.stderr[-800:]})
        if imported.returncode != 0:
            (rung_dir / "prepare-failed.json").write_text(json.dumps(record, indent=1))
            raise LadderError(f"fg import failed (exit {imported.returncode}); see {rung_dir}/prepare-failed.json")
        (rung_dir / "expected-refs.tsv").write_text(f"refs/heads/main\t{rung.pinned_commit}\n")
    else:
        if not args.copy_from:
            raise LadderError("copied-storage-root needs --copy-from <crash-consistent storage snapshot>")
        copy_from = Path(args.copy_from)
        # Reading a snapshot of a live root is the point; writing to it never happens.
        if "/.zfs/snapshot/" not in str(copy_from) and not args.allow_non_snapshot:
            raise LadderError("--copy-from must be inside a ZFS snapshot (crash-consistent); "
                              "pass --allow-non-snapshot only for a stopped, quiescent root")
        subprocess.run(["cp", "-a", "--reflink=auto", str(copy_from), str(rung_dir / "storage")],
                       check=True)
        record.update({"copied_from": str(copy_from), "source_git_dir": args.source_git,
                       "source_repository": args.source_git})
        attempts: list[dict] = []
        record["advertise_attempts"] = attempts
        refs = advertised_refs(args, rung_dir, git, ids, serve_flags(rung.repository), attempts)
        if refs.get("refs/heads/main") != rung.pinned_commit:
            raise LadderError(f"copied storage main {refs.get('refs/heads/main')} != pinned {rung.pinned_commit}")
        # The object-set oracle is the source repository; every advertised tip must be in it.
        absent = [name for name, oid in refs.items()
                  if git.run("--git-dir", args.source_git, "cat-file", "-e", oid, check=False).returncode]
        if absent:
            raise LadderError(f"advertised refs absent from {args.source_git}: {absent[:5]}")
        (rung_dir / "expected-refs.tsv").write_text(
            "".join(f"{name}\t{oid}\n" for name, oid in sorted(refs.items())))
        record["advertised_refs"] = len(refs)
    record["prepare_elapsed_s"] = round(time.monotonic() - started, 1)
    (rung_dir / "prepare.json").write_text(json.dumps(record, indent=1, sort_keys=True))
    print(json.dumps({"rung": rung.rung, "prepared": True, "elapsed_s": record["prepare_elapsed_s"]}))
    return 0


# The one refusal the advertise step retries: the first server started on a
# freshly copied root refused every listing with this cause at about 15 s, while
# a server started minutes later on the same root passed (frankengit-xz5l). Each
# retry therefore starts a new server after a pause. Prepare only collects the
# advertised refs; the lane's clone stage is still a single attempt, so its
# records keep that refusal visible.
COLD_PROOF_REFUSAL = "exhausted database runtime budget"
ADVERTISE_ATTEMPTS = 3
ADVERTISE_RETRY_PAUSE_S = 60.0


def visibility_reads(server_log: str) -> list[dict]:
    """Keep only the typed measurements. The transport verdict is independent."""
    counters = ("elapsed_us", "armed_us", "verified_bytes", "body_reads",
                "blob_headers", "credited_headers")
    reads = []
    for line in server_log.splitlines():
        if len(line) > 1024 or not line.startswith("{") or '"upload_visibility_reads"' not in line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if (row.get("type") == "upload_visibility_reads"
                and row.get("state") in ("complete", "refused", "session_deadline", "database_deadline")
                and all(type(row.get(key)) is int and row[key] >= 0 for key in counters)):
            reads.append({key: row[key] for key in ("state", *counters)})
    return reads


def advertised_refs(args, rung_dir: Path, git: GitClient, ids: RepoIds,
                    flags: tuple[str, ...], attempts: list[dict] | None = None,
                    pause=time.sleep) -> dict[str, str]:
    """The refs fg advertises for the rung; `attempts` receives one entry per ls-remote."""
    run_dir = rung_dir / "advertise"
    run_dir.mkdir(exist_ok=True)
    attempts = [] if attempts is None else attempts
    began = time.monotonic()
    while True:
        if attempts:
            pause(ADVERTISE_RETRY_PAUSE_S)
        attempt_dir = run_dir if not attempts else run_dir / f"retry-{len(attempts)}"
        attempt_dir.mkdir(exist_ok=True)
        server = start_server(args.fg, rung_dir / "storage", attempt_dir, "127.0.0.1:0", flags, ids)
        try:
            remote = server.url.replace("://", f"://git:{server.token}@", 1)
            started = time.monotonic()
            listed = git.run("ls-remote", "--refs", remote, timeout=600, check=False)
            elapsed_ms = int((time.monotonic() - started) * 1000)
        finally:
            stop_server(server)
        server_log = server.stderr_path.read_text(errors="replace")
        cold = COLD_PROOF_REFUSAL in server_log
        attempts.append({"exit": listed.returncode, "elapsed_ms": elapsed_ms,
                         "started_after_s": round(started - began, 1),
                         "visibility_reads": visibility_reads(server_log),
                         "refusal": "database_deadline" if cold else None})
        if listed.returncode == 0:
            listing = listed.stdout
            break
        if not cold or len(attempts) >= ADVERTISE_ATTEMPTS:
            raise LadderError(f"ls-remote of the prepared rung failed (exit {listed.returncode}); "
                              f"attempts {json.dumps(attempts)}; see {server.stderr_path}")
    refs = {}
    for line in listing.splitlines():
        oid, _, name = line.partition("\t")
        refs[name] = oid
    return refs


def closure_stats(git: GitClient, git_dir: str, commit: str) -> tuple[int, int, int]:
    """Objects, expanded bytes and upstream packed bytes of one commit's exact closure."""
    ids = [line.split(" ", 1)[0] for line in
           git.run("--git-dir", git_dir, "rev-list", "--objects", commit).stdout.splitlines()]
    sizes = git.run("--git-dir", git_dir, "cat-file", "--batch-check=%(objectsize)",
                    input_text="\n".join(ids) + "\n").stdout.split()
    packer = subprocess.run([git.binary, "--git-dir", git_dir, "pack-objects", "--revs", "--stdout",
                             "--quiet"], input=f"{commit}\n".encode(), capture_output=True,
                            env=git.env(), check=True)
    return len(ids), sum(int(size) for size in sizes), len(packer.stdout)


def command_describe(args) -> int:
    """Print one manifest row for a pinned commit (the manifest's stated method)."""
    git = GitClient(args.git, args.git_exec_path, Path(args.source_git).parent)
    commit = git.run("--git-dir", args.source_git, "rev-parse", "--verify",
                     f"{args.commit}^{{commit}}").stdout.strip()
    objects, expanded, packed = closure_stats(git, args.source_git, commit)
    print("\t".join([args.rung, args.repository, commit, str(objects), str(expanded), str(packed),
                     args.method, args.source]))
    return 0


def command_generate(args) -> int:
    """Deterministic synthetic history: `commits` versions of `files` files of `file_kib` KiB."""
    out = Path(args.out)
    git = GitClient(args.git, args.git_exec_path, out.parent)
    git.run("init", "--quiet", "--bare", "--initial-branch", "main", str(out))
    rng = random.Random(args.seed)
    bodies = [bytearray(rng.randbytes(args.file_kib * 1024)) for _ in range(args.files)]
    stream = subprocess.Popen([git.binary, "--git-dir", str(out), "fast-import", "--quiet"],
                              stdin=subprocess.PIPE, env=git.env())
    when = 1_700_000_000
    for number in range(args.commits):
        commands = []
        for index, body in enumerate(bodies):
            for _ in range(8):
                body[rng.randrange(len(body))] = rng.randrange(256)
            commands.append(b"M 100644 inline data/file-%03d.bin\ndata %d\n%s\n"
                            % (index, len(body), bytes(body)))
        message = b"ladder smoke commit %d\n" % number
        header = (b"commit refs/heads/main\ncommitter Ladder <ladder@example.invalid> %d +0000\n"
                  b"data %d\n%s" % (when + number, len(message), message))
        stream.stdin.write(header + b"".join(commands) + b"\n")
    stream.stdin.close()
    if stream.wait() != 0:
        raise LadderError("git fast-import failed")
    print(git.run("--git-dir", str(out), "rev-parse", "refs/heads/main").stdout.strip())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p, needs_fg=True):
        p.add_argument("--git", default="git")
        p.add_argument("--git-exec-path")
        if needs_fg:
            p.add_argument("--fg", required=True)
            p.add_argument("--manifest", required=True)
            p.add_argument("--root", required=True, help="ladder root holding <rung>/storage")
            p.add_argument("--live-config", action="append", default=[])

    run = sub.add_parser("run")
    common(run)
    run.add_argument("--fg-sha", required=True, help="source commit the fg binary was built from")
    run.add_argument("--out", required=True)
    run.add_argument("--work", required=True)
    run.add_argument("--rungs")
    run.add_argument("--stages", default="clone,export")
    run.add_argument("--listen", default="127.0.0.1:0")
    run.add_argument("--run-id", default=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    run.add_argument("--clone-timeout", type=float, default=7200)
    run.add_argument("--export-timeout", type=float, default=7200)
    run.add_argument("--fsck-timeout", type=float, default=7200)

    prepare = sub.add_parser("prepare")
    common(prepare)
    prepare.add_argument("--rung", required=True)
    prepare.add_argument("--source-git", required=True)
    prepare.add_argument("--copy-from")
    prepare.add_argument("--allow-non-snapshot", action="store_true")
    prepare.add_argument("--tenant", default=TENANT, help="the storage root's tenant id (copied roots)")
    prepare.add_argument("--repository", default=REPOSITORY, help="the storage root's repository id")
    prepare.add_argument("--principal", default=PRINCIPAL, help="principal the ladder imports and reads as")

    generate = sub.add_parser("generate")
    common(generate, needs_fg=False)
    generate.add_argument("--out", required=True)
    generate.add_argument("--commits", type=int, default=120)
    generate.add_argument("--files", type=int, default=3)
    generate.add_argument("--file-kib", type=int, default=1024)
    generate.add_argument("--seed", type=int, default=53)

    describe = sub.add_parser("describe")
    common(describe, needs_fg=False)
    describe.add_argument("--source-git", required=True)
    describe.add_argument("--commit", required=True)
    describe.add_argument("--rung", required=True)
    describe.add_argument("--repository", required=True)
    describe.add_argument("--method", choices=STORAGE_METHODS, default="fg-import")
    describe.add_argument("--source", default="-")

    args = parser.parse_args(argv)
    commands = {"run": command_run, "prepare": command_prepare, "generate": command_generate,
                "describe": command_describe}
    try:
        return commands[args.command](args)
    except LiveTargetRefusal as refusal:
        print(f"clone-ladder: {refusal}", file=sys.stderr)
        return LIVE_REFUSAL_EXIT
    except LadderError as error:
        print(f"clone-ladder: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
