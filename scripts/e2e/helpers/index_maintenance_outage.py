#!/usr/bin/env python3
"""Trouble with an index progress folder must not end the service (frankengit-90qpo).

Every case runs in SHA-1 and SHA-256, through `fg serve-http` and `fg mcp`:
  read-only         the progress folder of one index loses its write permission
  full-disk         the same folder lies on a small file system that is really full
  leftover          the service starts with the remains of a save that was cut off
  startup-refusals  trouble that waiting cannot repair is refused before readiness

The first two cases move the branch during the trouble, keep it up for
--hold-seconds, repair it and expect the index to catch up without a restart.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import queue
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

_SPEC = importlib.util.spec_from_file_location(
    "stale_wal_index", Path(__file__).resolve().with_name("stale_wal_index.py")
)
assert _SPEC is not None and _SPEC.loader is not None
base = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(base)

USER_AGENT = "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)"
PROFILES = ("lexical", "symbols")
# Room for the four small files of a progress folder and little more.
SMALL_FILE_SYSTEM = 64 * 1024
NOTICE = "maintenance of this index is interrupted"


class Refused(Exception):
    """The service ended before it was ready."""


class Case:
    """One store, its clients, its two progress folders and what was checked."""

    def __init__(self, args: argparse.Namespace, service: str, name: str, fmt: str) -> None:
        self.args, self.service, self.name, self.fmt = args, service, name, fmt
        self.root = args.work / f"{service}-{name}-{fmt}"
        self.root.mkdir(parents=True)
        self.store, self.home, self.seed, _, _ = base.init_and_seed(
            args.fg, args.git_oracle, self.root, fmt, "s"
        )
        self.folders = {name: self.root / name for name in PROFILES}
        for folder in self.folders.values():
            folder.mkdir(mode=0o700)
        done = base.run_cmd(
            [
                str(args.fg), "serve-http", str(self.store), base.TENANT_ID, base.REPO_ID,
                "127.0.0.1:0", "--trusted-local", "--print-credentials-header",
            ]
        )
        header = next(
            line for line in done.stdout.splitlines()
            if line.startswith("frankengit-http-credentials")
        )
        self.incarnation = header.split()[-1]
        digest = hashlib.sha256(base.BEARER_TOKEN.encode()).hexdigest()
        self.credentials = self.root / "credentials"
        self.credentials.write_text(
            f"{header}\n{digest} {base.PRINCIPAL_ID} read,receive\n", encoding="utf-8"
        )
        self.credentials.chmod(0o600)
        self.checks: list[dict[str, Any]] = []
        self.commits = 0
        self.started = 0

    def check(self, what: str, held: bool, detail: Any = "") -> None:
        self.checks.append({"check": what, "held": bool(held), "detail": str(detail)[-400:]})

    def git(self, *words: object) -> subprocess.CompletedProcess[str]:
        return base.run_cmd(
            [str(self.args.git_oracle), *map(str, words)],
            cwd=self.root, env=base.git_env(self.home, auth=True),
        )

    def push(self, url: str) -> tuple[str, str]:
        """Move main to a commit that declares a new word; return both."""
        self.commits += 1
        word = f"marker{self.commits}"
        (self.seed / f"{word}.rs").write_text(f"pub fn {word}() {{}}\n", encoding="utf-8")
        for words in (["add", "-A"], ["commit", "-q", "-m", word]):
            assert self.git("-C", self.seed, *words).returncode == 0
        done = self.git("-C", self.seed, "push", "-q", url, "HEAD:refs/heads/main")
        self.check(f"push of {word} is accepted", done.returncode == 0, done.stderr)
        return word, self.git("-C", self.seed, "rev-parse", "HEAD").stdout.strip()

    def reads(self, url: str, when: str, commit: str) -> None:
        clone = self.root / f"clone-{when}"
        done = self.git("clone", "-q", "--no-checkout", url, clone)
        head = self.git("-C", clone, "rev-parse", "HEAD").stdout.strip()
        self.check(f"clone {when} the trouble", done.returncode == 0 and head == commit, done.stderr)
        done = self.git("-C", clone, "fetch", "-q", "origin")
        self.check(f"fetch {when} the trouble", done.returncode == 0, done.stderr)

    def index_options(self, state: str, interval: str = "1") -> list[str]:
        return [
            "--index-profile", "both", "--index-format", self.fmt, "--index-state", state,
            "--index-state-dir", str(self.folders["lexical"]),
            "--index-symbol-state-dir", str(self.folders["symbols"]),
            "--index-ref", "refs/heads/main", "--index-interval-secs", interval,
        ]


class Process:
    """A child whose stdout lines are read as they come."""

    def __init__(self, case: Case, argv: list[str], small: Path | None) -> None:
        case.started += 1
        self.log = case.root / f"stderr-{case.started}.log"
        prefix = []
        if small is not None:
            prefix = [
                "bwrap", "--die-with-parent", "--dev-bind", "/", "/",
                "--perms", "0700", "--size", str(SMALL_FILE_SYSTEM), "--tmpfs", str(small),
            ]
        with self.log.open("wb") as log:
            self.child = subprocess.Popen(
                [*prefix, *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log
            )
        self.lines: queue.Queue[str | None] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.child.stdout:
            self.lines.put(line.decode("utf-8", "replace"))
        self.lines.put(None)

    def line(self, timeout: float = 60.0) -> dict[str, Any]:
        line = self.lines.get(timeout=timeout)
        if line is None:
            raise Refused(f"exit {self.child.wait(30)}: {self.said()}")
        return json.loads(line)

    def said(self) -> str:
        return self.log.read_text(encoding="utf-8", errors="replace")[-600:]

    def running(self) -> bool:
        return self.child.poll() is None

    def ended(self) -> int:
        try:
            return self.child.wait(60)
        except subprocess.TimeoutExpired:
            self.child.kill()
            return self.child.wait(30)


def found(body: dict[str, Any]) -> tuple[bool, str, str]:
    """An answer counts only if it contains the word that was asked for."""
    # The revalidated source mode wraps the indexed answer in a second object.
    answers = [body, *(value for value in body.values() if isinstance(value, dict))]
    numbers = [
        int(answer[key]) for answer in answers
        for key in ("returned_hits", "returned_matches") if key in answer
    ]
    return any(numbers), "", "" if any(numbers) else json.dumps(body)


class Http:
    """`fg serve-http` with both indexes; the symbol index gets the trouble."""

    troubled, healthy = "symbols", "lexical"

    def __init__(self, case: Case, state: str, small: Path | None = None, interval: str = "1") -> None:
        self.case = case
        self.stop_file = case.root / f"stop-{case.started}"
        self.process = Process(
            case,
            [
                str(case.args.fg), "serve-http", str(case.store), base.TENANT_ID, base.REPO_ID,
                "127.0.0.1:0", "--trusted-local", "--credentials-file", str(case.credentials),
                "--allow-receive", "--allow-source", "--continuous",
                "--stop-file", str(self.stop_file), "--metrics-address", "127.0.0.1:0",
                *case.index_options(state, interval),
            ],
            small,
        )
        ready = self.process.line()
        self.url, self.metrics_url = ready["url"], ready["metrics_url"]

    def query(self, profile: str, word: str, commit: str) -> tuple[bool, str, str]:
        route, extra = "search-index", {"term_hex": word.encode().hex()}
        if profile == "symbols":
            route, extra = "search-symbols-index", {"name_hex": word.encode().hex(), "match": "exact"}
        fields = {
            "object_format": self.case.fmt, "ref": "refs/heads/main",
            "expected_commit": commit, **extra,
        }
        request = urllib.request.Request(
            f"{self.url}/api/v1/source/{route}",
            data=urllib.parse.urlencode(fields).encode(),
            headers={"Authorization": f"Bearer {base.BEARER_TOKEN}", "User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                body = json.load(reply)
        except urllib.error.HTTPError as error:
            body = json.load(error)
            return False, str(body.get("code")), str(body.get("detail", ""))
        return found(body)

    def metric(self, name: str) -> int:
        request = urllib.request.Request(self.metrics_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=30) as reply:
            text = reply.read().decode()
        sample = f'frankengit_index_maintenance_{name}{{index="{self.troubled}"}} '
        return int(next(l for l in text.splitlines() if l.startswith(sample)).rsplit(" ", 1)[1])

    def stop(self) -> int:
        self.stop_file.write_text("stop\n", encoding="utf-8")
        return self.process.ended()


class Mcp:
    """`fg mcp` over stdio; its indexed search reads the lexical index."""

    troubled, healthy = "lexical", None

    def __init__(self, case: Case, state: str, small: Path | None = None, interval: str = "1") -> None:
        self.case, self.number = case, 0
        self.process = Process(
            case,
            [
                str(case.args.fg), "mcp", str(case.store), base.TENANT_ID, base.REPO_ID,
                "--trusted-local", "--allow-source", "--object-format", case.fmt,
                "--expected-incarnation", case.incarnation, "--max-messages", "100000",
                *case.index_options(state, interval),
            ],
            small,
        )
        client = {"name": "index-maintenance-outage", "version": "1"}
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client})
        self.send({"method": "notifications/initialized"})

    def send(self, message: dict[str, Any]) -> None:
        try:
            self.process.child.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            self.process.child.stdin.flush()
        except BrokenPipeError:
            pass  # The next read reports the exit status.

    def ask(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.number += 1
        self.send({"id": self.number, "method": method, "params": params})
        return self.process.line()["result"]

    def query(self, _profile: str, word: str, commit: str) -> tuple[bool, str, str]:
        reply = self.ask(
            "tools/call",
            {
                "name": "frankengit_source_search_index",
                "arguments": {
                    "reference": "refs/heads/main", "terms_hex": [word.encode().hex()],
                    "expected_commit": commit,
                },
            },
        )
        body = reply["structuredContent"]
        if reply.get("isError"):
            return False, str(body.get("code")), str(body.get("detail", ""))
        return found(body)

    def stop(self) -> int:
        self.process.child.stdin.close()
        return self.process.ended()


class Writer:
    """Where pushes go: the HTTP server itself, or a second one beside MCP."""

    def __init__(self, case: Case, service: Http | Mcp) -> None:
        self.own = None
        if isinstance(service, Http):
            self.url = service.url
            return
        self.stop_file = case.root / "stop-writer"
        self.own = Process(
            case,
            [
                str(case.args.fg), "serve-http", str(case.store), base.TENANT_ID, base.REPO_ID,
                "127.0.0.1:0", "--trusted-local", "--credentials-file", str(case.credentials),
                "--allow-receive", "--continuous", "--stop-file", str(self.stop_file),
            ],
            None,
        )
        self.url = self.own.line()["url"]

    def stop(self) -> None:
        if self.own is not None:
            self.stop_file.write_text("stop\n", encoding="utf-8")
            self.own.ended()


def caught_up(case: Case, service: Http | Mcp, profile: str, word: str, commit: str, what: str) -> None:
    begun, last = time.monotonic(), None
    while time.monotonic() - begun < case.args.patience and service.process.running():
        last = service.query(profile, word, commit)
        if last[0]:
            break
        time.sleep(0.25)
    case.check(what, last is not None and last[0], f"{time.monotonic() - begun:.1f} s, {last}")


def small_file_system(service: Http | Mcp, folder: Path, own: bool) -> Path:
    """The folder as the server sees it. Its own file system exists only for it."""
    inside = folder
    if own:
        outer = service.process.child.pid
        server = Path(f"/proc/{outer}/task/{outer}/children").read_text(encoding="ascii").split()[0]
        inside = Path(f"/proc/{server}/root{folder}")
    total = shutil.disk_usage(inside).total
    if total != SMALL_FILE_SYSTEM:
        raise RuntimeError(f"{inside} has {total} bytes; it is not the small file system")
    return inside


def fill(folder: Path) -> Path:
    """Use up the small file system. The file is ours and is new."""
    path = folder / "fill"
    with path.open("xb", buffering=0) as file:
        for size in (4096, 1):
            try:
                for _ in range(SMALL_FILE_SYSTEM):
                    file.write(b"\0" * size)
            except OSError as error:
                if error.errno != errno.ENOSPC:
                    raise
    return path


def outage(case: Case) -> None:
    kind = Http if case.service == "http" else Mcp
    folder = case.folders[kind.troubled]
    full = case.name == "full-disk"
    own = full and case.args.small_root is None
    if full and not own:
        folder = case.folders[kind.troubled] = case.args.small_root / f"{case.service}-{case.fmt}"
    service = kind(case, "init", folder if own else None)
    writer = Writer(case, service)
    try:
        word, commit = case.push(writer.url)
        caught_up(case, service, kind.troubled, word, commit, "the index is current before the trouble")
        if full:
            inside = small_file_system(service, folder, own)
            filler = fill(inside)
            case.check("the file system is really full", shutil.disk_usage(inside).free == 0)
        else:
            folder.chmod(0o500)
        begun = time.monotonic()
        word, commit = case.push(writer.url)
        refusal = (False, "", "")
        while time.monotonic() - begun < 30 and NOTICE not in refusal[2]:
            time.sleep(0.25)
            refusal = service.query(kind.troubled, word, commit)
        case.check(
            "the refusal says that maintenance is interrupted",
            not refusal[0] and "stale" in refusal[1] and NOTICE in refusal[2], refusal,
        )
        case.reads(writer.url, "during", commit)
        if kind.healthy:
            caught_up(case, service, kind.healthy, word, commit, "the other index goes on")
        if isinstance(service, Http):
            state = (service.metric("running"), service.metric("interruptions_total"))
            case.check("metrics show the interruption", state[0] == 0 and state[1] >= 1, state)
        time.sleep(max(0.0, case.args.hold_seconds - (time.monotonic() - begun)))
        held = time.monotonic() - begun
        case.check(f"the service runs after {held:.0f} s of trouble", service.process.running(), service.process.said())
        still = service.query(kind.troubled, word, commit)
        case.check("the index does not pretend to be current", not still[0], still)
        word, commit = case.push(writer.url)
        if full:
            filler.unlink()
        else:
            folder.chmod(0o700)
        caught_up(case, service, kind.troubled, word, commit, "the index catches up without a restart")
        if isinstance(service, Http):
            state = service.metric("running")
            case.check("metrics show the recovery", state == 1, state)
        case.check("the same process is running", service.process.running())
    finally:
        folder.chmod(0o700)
        code = service.stop()
        writer.stop()
    case.check("the service ends cleanly", code == 0, f"exit {code}: {service.process.said()}")


def leftover(case: Case) -> None:
    kind = Http if case.service == "http" else Mcp
    folder = case.folders[kind.troubled]
    service = kind(case, "init")
    writer = Writer(case, service)
    word, commit = case.push(writer.url)
    caught_up(case, service, kind.troubled, word, commit, "the index is current before the stop")
    case.check("the first service ends cleanly", service.stop() == 0)
    if isinstance(service, Mcp):
        # Only now, so that the next start has something to do and this stop
        # cannot cut off the publication of an index.
        word, commit = case.push(writer.url)
        writer.stop()
    saved = (folder / "checkpoint").read_bytes()
    for remains in (b"", saved[: len(saved) // 2]):
        unfinished = folder / "checkpoint.next"
        unfinished.write_bytes(remains)
        unfinished.chmod(0o600)
        try:
            service = kind(case, "resume")
        except Refused as error:
            case.check(f"start with {len(remains)} leftover bytes", False, error)
            return
        if isinstance(service, Http):
            word, commit = case.push(service.url)
        caught_up(
            case, service, kind.troubled, word, commit,
            f"start with {len(remains)} leftover bytes, then the index is current",
        )
        case.check("the service ends cleanly", service.stop() == 0, service.process.said())
        # Not before: a running service writes this file anew for every pass.
        case.check("the leftover is gone", not unfinished.exists())


def startup_refusals(case: Case) -> None:
    kind = Http if case.service == "http" else Mcp

    def start(what: str, state: str, expected: bool, interval: str = "1") -> None:
        try:
            service = kind(case, state, None, interval)
        except Refused as error:
            case.check(f"{what}: refused at startup", not expected, error)
            return
        case.check(f"{what}: starts", expected)
        case.check(f"{what}: ends cleanly", service.stop() == 0, service.process.said())

    # Profiles start in this order, so nothing is created before the refusal.
    folder = case.folders["lexical"]
    start("missing progress", "resume", False)
    start("a wrong option", "init", False, interval="0")
    folder.chmod(0o755)
    start("a folder that others can read", "init", False)
    folder.chmod(0o700)
    start("new progress in private folders", "init", True)
    start("init over existing progress", "init", False)
    case.folders = dict(zip(PROFILES, reversed(list(case.folders.values())), strict=True))
    start("the progress of the other index", "resume", False)
    case.folders = dict(zip(PROFILES, reversed(list(case.folders.values())), strict=True))
    start("the own progress", "resume", True)


CASES = {
    "read-only": outage, "full-disk": outage,
    "leftover": leftover, "startup-refusals": startup_refusals,
}


def one_case(args: argparse.Namespace, service: str, name: str, fmt: str) -> dict[str, Any]:
    begun = time.monotonic()
    row: dict[str, Any] = {"service": service, "case": name, "object_format": fmt}
    checks: list[dict[str, Any]] = []
    try:
        case = Case(args, service, name, fmt)
        checks = case.checks
        CASES[name](case)
    except Exception as error:  # noqa: BLE001 - every failure belongs in the receipt.
        checks.append({"check": "the case ran to its end", "held": False, "detail": repr(error)[-600:]})
    row["checks"] = checks
    row["ok"] = bool(checks) and all(check["held"] for check in checks)
    row["seconds"] = round(time.monotonic() - begun, 1)
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--hold-seconds", type=float, default=60.0)
    parser.add_argument("--patience", type=float, default=90.0, help="seconds for an index to catch up")
    parser.add_argument("--only", action="append", choices=sorted(CASES))
    parser.add_argument(
        "--small-root", type=Path,
        help="folder with a private file system of 64 KiB for each full-disk case, named "
        "<service>-<format>; without it bwrap makes them",
    )
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("file permissions do not bind root; run this as another user")
    args.fg = args.fg.resolve(strict=True)
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    jobs = [
        (service, name, fmt)
        for name in (args.only or CASES)
        for service in ("http", "mcp")
        for fmt in ("sha1", "sha256")
    ]
    rows = []
    with ThreadPoolExecutor(len(jobs)) as pool, args.ndjson.open("w", encoding="utf-8") as log:
        for done in as_completed([pool.submit(one_case, args, *job) for job in jobs]):
            row = done.result()
            rows.append(row)
            print(json.dumps(row, sort_keys=True), file=log, flush=True)
            verdict = "ok  " if row["ok"] else "FAIL"
            print(verdict, row["service"], row["case"], row["object_format"], row["seconds"], "s")
            for check in row["checks"]:
                if not check["held"]:
                    print(f"     {check['check']}: {check['detail']}", flush=True)
    summary = {
        "schema": "frankengit-index-maintenance-outage-v1",
        "cases": len(rows), "failed": sum(not row["ok"] for row in rows),
        "checks": sum(len(row["checks"]) for row in rows),
        "hold_seconds": args.hold_seconds, "ok": all(row["ok"] for row in rows),
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
