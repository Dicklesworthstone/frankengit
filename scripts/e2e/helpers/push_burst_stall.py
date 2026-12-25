#!/usr/bin/env python3
"""Eight people push to one server at the same time, round after round (frankengit-zr5py).

A connection of the storage engine could fall behind after the log of the
database had started again from its beginning. Every write through it was then
refused until its attempts were used up, and all pushes waited for up to a
minute. Each round starts a new store, lets every client push to its own branch
and watches the log. A round proves something only if the log really started
again at least three times while the clients were pushing.

Judge of a round: no slow push, no refused push, stock SQLite's integrity check
on the closed database, and every acknowledged commit in a mirror clone that a
fresh server hands out.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

_SPEC = importlib.util.spec_from_file_location(
    "two_writing_processes", Path(__file__).resolve().with_name("two_writing_processes.py")
)
assert _SPEC is not None and _SPEC.loader is not None
writers = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(writers)
base, git = writers.base, writers.git

CLIENTS = 8
# A server accepts 120 pushes of one principal and then answers HTTP 429.
MAX_PUSHES_OF_A_ROUND = 119
RESTARTS_WANTED = 3
SLOW_SECONDS = 10.0
PARALLEL_ROUNDS = 5


class LogWatch(threading.Thread):
    """Counts how often the log starts again, by the salts in its header."""

    def __init__(self, log: Path) -> None:
        super().__init__(daemon=True)
        self.log, self.restarts, self.done = log, 0, threading.Event()

    def salts(self) -> bytes:
        try:
            with self.log.open("rb") as file:
                return file.read(24)[16:]
        except FileNotFoundError:
            return b""

    def run(self) -> None:
        last = self.salts()
        while not self.done.wait(0.01):
            now = self.salts()
            if now and now != last:
                self.restarts += bool(last)
                last = now


def client(
    args: argparse.Namespace, home: Path, clone: Path, url: str, name: str, start: threading.Barrier,
    enough: threading.Event, said: list,
) -> None:
    start.wait()
    for number in range(1, MAX_PUSHES_OF_A_ROUND // CLIENTS + 1):
        if enough.is_set():
            return
        (clone / "file.txt").write_text(f"{name} {number}\n" * 64, encoding="utf-8")
        git(args.git_oracle, home, clone, "add", "-A")
        git(args.git_oracle, home, clone, "commit", "-q", "-m", f"{name} {number}")
        oid = git(args.git_oracle, home, clone, "rev-parse", "HEAD").stdout.strip()
        begun = time.monotonic()
        try:
            done = git(
                args.git_oracle, home, clone, "push", url, f"HEAD:refs/heads/{name}", auth=True
            )
            ok, text = done.returncode == 0, done.stderr.strip()[-300:]
        except subprocess.TimeoutExpired as error:
            ok, text = False, f"no answer within {error.timeout:.0f} s"
        said.append((ok, oid, time.monotonic() - begun, text))


def retry_attempts(log: Path) -> int | None:
    """What the server itself reports about its retried writes when it stops."""
    total = None
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith('{"type":"authority_retry_summary"'):
            total = (total or 0) + int(json.loads(line)["total_retry_attempts"])
    return total


def one_round(args: argparse.Namespace, fmt: str, number: int) -> dict[str, Any]:
    begun = time.monotonic()
    root = args.work / f"{fmt}-{number}"
    root.mkdir(parents=True)
    store, home, seed, creds, _tip = base.init_and_seed(args.fg, args.git_oracle, root, fmt, "s")
    clones = []
    for k in range(CLIENTS):
        clone = root / f"client-{k}"
        git(args.git_oracle, home, root, "clone", "-q", seed, clone)
        git(args.git_oracle, home, clone, "config", "user.name", "FrankenGit Test")
        git(args.git_oracle, home, clone, "config", "user.email", "test@frankengit.invalid")
        clones.append(clone)
    stopped = []
    server, stderr, url = base.start_server(
        args.fg, store, creds, root / "stop", root / "stderr.log"
    )
    watch, start, enough = (
        LogWatch(store / "authority.fsqlite-wal"), threading.Barrier(CLIENTS), threading.Event()
    )
    said: list[list] = [[] for _ in clones]
    try:
        watch.start()
        people = [
            threading.Thread(
                target=client, args=(args, home, clone, url, f"client-{k}", start, enough, said[k])
            )
            for k, clone in enumerate(clones)
        ]
        for person in people:
            person.start()
        while any(person.is_alive() for person in people):
            # One slow or refused push decides the round. Do not wait for more.
            bad = any(not ok or took >= SLOW_SECONDS for one in said for ok, _, took, _ in one)
            if bad or watch.restarts > RESTARTS_WANTED:
                enough.set()
            time.sleep(0.02)
    finally:
        watch.done.set()
        stopped.append(base.stop_server(server, stderr, root / "stop"))

    integrity = writers.stock_integrity(store, root / "stock-sqlite")
    server, stderr, url = base.start_server(
        args.fg, store, creds, root / "stop-end", root / "stderr-end.log"
    )
    try:
        mirror = root / "mirror"
        clone = git(args.git_oracle, home, root, "clone", "-q", "--mirror", url, mirror, auth=True)
        there = (
            set(git(args.git_oracle, home, mirror, "rev-list", "--all").stdout.split())
            if clone.returncode == 0
            else None
        )
    finally:
        stopped.append(base.stop_server(server, stderr, root / "stop-end"))

    pushes = [entry for one in said for entry in one]
    refused = [text for ok, _, _, text in pushes if not ok]
    times = sorted(took for _, _, took, _ in pushes)
    actual = {
        "slow_pushes": sum(took >= SLOW_SECONDS for took in times),
        "refused_pushes": len(refused),
        "refused_with_http_503": sum("503" in text for text in refused),
        "log_restarted_often_enough": watch.restarts >= RESTARTS_WANTED,
        "every_client_pushed": all(said),
        "stock_integrity": integrity[:600],
        "acknowledged_but_missing": None
        if there is None
        else sum(ok and oid not in there for ok, oid, _, _ in pushes),
        "server_exits": sorted(set(stopped)),
    }
    expected = {
        "slow_pushes": 0,
        "refused_pushes": 0,
        "refused_with_http_503": 0,
        "log_restarted_often_enough": True,
        "every_client_pushed": True,
        "stock_integrity": "ok",
        "acknowledged_but_missing": 0,
        "server_exits": [0],
    }
    return {
        "step": f"{fmt}-{number}",
        "git_sha": args.git_sha,
        "fg_digest": args.fg_digest,
        "object_format": fmt,
        "input": {"clients": CLIENTS, "slow_seconds": SLOW_SECONDS},
        "expected": expected,
        "actual": actual,
        "accepted": sum(ok for ok, *_ in pushes),
        "log_restarts": watch.restarts,
        "median_push_ms": round(times[len(times) // 2] * 1000) if times else None,
        "slowest_push_ms": round(times[-1] * 1000) if times else None,
        "total_retry_attempts": retry_attempts(root / "stderr.log"),
        "refusals": sorted(set(refused))[:5],
        "exit_code": 0 if actual == expected else 1,
        "elapsed_ms": round((time.monotonic() - begun) * 1000),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--fg-digest", required=True)
    parser.add_argument("--git-sha", required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=20, help="rounds per object format")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)

    plan = [(fmt, number) for number in range(1, args.rounds + 1) for fmt in ("sha1", "sha256")]
    with ThreadPoolExecutor(PARALLEL_ROUNDS) as pool:
        steps = list(pool.map(lambda job: one_round(args, *job), plan))
    with args.ndjson.open("w", encoding="utf-8") as log:
        for step in steps:
            log.write(json.dumps(step, sort_keys=True) + "\n")
    failed = [step for step in steps if step["exit_code"] != 0]
    attempts = [step["total_retry_attempts"] for step in steps]
    summary = {
        "rounds": len(steps),
        "failed": len(failed),
        "rounds_with_a_slow_push": sum(step["actual"]["slow_pushes"] > 0 for step in steps),
        "accepted": sum(step["accepted"] for step in steps),
        "log_restarts": sum(step["log_restarts"] for step in steps),
        "slowest_push_ms": max(step["slowest_push_ms"] or 0 for step in steps),
        "total_retry_attempts": None if None in attempts else sum(attempts),
    }
    args.summary.write_text(json.dumps(summary, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    for step in failed:
        print(
            f"{step['step']}: {json.dumps(step['actual'], sort_keys=True)}; slowest push "
            f"{step['slowest_push_ms']} ms; {step['total_retry_attempts']} retries",
            file=sys.stderr,
        )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
