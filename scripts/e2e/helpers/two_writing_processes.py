#!/usr/bin/env python3
"""Two processes write to one store at the same time (frankengit-fmpze).

Shapes, each in SHA-1 and SHA-256 and several rounds:
  two-servers           two `fg serve-http` on one store, each taking pushes
  server-and-commands   one `fg serve-http` taking pushes beside `fg branch create`

Judge: stock SQLite's integrity check (Python's sqlite3) on a copy of the closed
database, a mirror clone from a fresh server, and every acknowledged push and
branch in that clone. fsqlite's own check is not enough: it does not compare the
keys of a leaf with those of its parent, which is where this damage shows.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

_SPEC = importlib.util.spec_from_file_location(
    "stale_wal_index", Path(__file__).resolve().with_name("stale_wal_index.py")
)
assert _SPEC is not None and _SPEC.loader is not None
base = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(base)

SHAPES = ("two-servers", "server-and-commands")
PARALLEL_RUNS = 4
# What Git prints for a push whose refusal the server has stored as a decision.
DECIDED_AGAINST = "(admission refused)"


def git(
    git_bin: Path, home: Path, where: Path, *words: object, auth: bool = False
) -> subprocess.CompletedProcess[str]:
    return base.run_cmd(
        [str(git_bin), *map(str, words)], cwd=where, env=base.git_env(home, auth=auth)
    )


def push_until(
    git_bin: Path, home: Path, clone: Path, url: str, branch: str, until: float, said: list
) -> None:
    number = 0
    while time.monotonic() < until:
        number += 1
        (clone / "file.txt").write_text(f"{branch} {number}\n", encoding="utf-8")
        git(git_bin, home, clone, "add", "-A")
        git(git_bin, home, clone, "commit", "-q", "-m", f"{branch} {number}")
        oid = git(git_bin, home, clone, "rev-parse", "HEAD").stdout.strip()
        done = git(git_bin, home, clone, "push", url, f"HEAD:refs/heads/{branch}", auth=True)
        said.append((done.returncode == 0, oid, done.stderr.strip()[-300:]))


def create_branches_until(
    fg_bin: Path, store: Path, fmt: str, target: str, until: float, said: list
) -> None:
    number = 0
    while time.monotonic() < until:
        number += 1
        ref = f"refs/heads/command-{number}"
        done = base.run_cmd(
            [
                str(fg_bin), "branch", "create", str(store), base.TENANT_ID, base.REPO_ID,
                "--trusted-local", "--principal", base.PRINCIPAL_ID,
                "--idempotency-key", f"command-{number:08}",
                "--ref", ref, "--target", target, "--object-format", fmt,
            ]
        )
        said.append((done.returncode == 0, ref, (done.stderr + done.stdout).strip()[-300:]))


def stock_integrity(store: Path, copy: Path) -> str:
    copy.mkdir()
    for name in ("authority.fsqlite", "authority.fsqlite-wal"):
        if (store / name).exists():
            shutil.copy2(store / name, copy / name)
    try:
        connection = sqlite3.connect(copy / "authority.fsqlite")
        rows = connection.execute("PRAGMA integrity_check(5)").fetchall()
        connection.close()
    except sqlite3.Error as error:
        return f"stock SQLite refuses the file: {error}"
    return "; ".join(str(row[0]).replace("\n", " ") for row in rows)


def one_run(args: argparse.Namespace, shape: str, fmt: str, number: int) -> dict[str, Any]:
    begun = time.monotonic()
    root = args.work / f"{shape}-{fmt}-{number}"
    root.mkdir(parents=True)
    store, home, seed, creds, tip = base.init_and_seed(args.fg, args.git_oracle, root, fmt, "s")
    count = 2 if shape == "two-servers" else 1
    servers = [
        base.start_server(args.fg, store, creds, root / f"stop-{i}", root / f"stderr-{i}.log")
        for i in range(count)
    ]
    pushed: list[list] = [[] for _ in range(4)]
    created: list = []
    writers = []
    stopped = []
    try:
        clones = []
        for k in range(4 if count == 2 else 2):
            clone = root / f"client-{k}"
            git(args.git_oracle, home, root, "clone", "-q", seed, clone)
            git(args.git_oracle, home, clone, "config", "user.name", "FrankenGit Test")
            git(args.git_oracle, home, clone, "config", "user.email", "test@frankengit.invalid")
            clones.append(clone)
        until = time.monotonic() + args.seconds
        for k, clone in enumerate(clones):
            url = servers[k % count][2]
            writers.append(
                threading.Thread(
                    target=push_until,
                    args=(args.git_oracle, home, clone, url, f"client-{k}", until, pushed[k]),
                )
            )
        if shape == "server-and-commands":
            writers.append(
                threading.Thread(
                    target=create_branches_until, args=(args.fg, store, fmt, tip, until, created)
                )
            )
        for writer in writers:
            writer.start()
        for writer in writers:
            writer.join()
    finally:
        for i, (process, stderr, _) in enumerate(servers):
            stopped.append(base.stop_server(process, stderr, root / f"stop-{i}"))

    integrity = stock_integrity(store, root / "stock-sqlite")
    process, stderr, url = base.start_server(
        args.fg, store, creds, root / "stop-end", root / "stderr-end.log"
    )
    try:
        mirror = root / "mirror"
        clone = git(args.git_oracle, home, root, "clone", "-q", "--mirror", url, mirror, auth=True)
        commits: list[str] = []
        refs: list[str] = []
        fsck: int | None = None
        # A damaged store can refuse the clone. That is a result, not an error here.
        if clone.returncode == 0:
            commits = git(args.git_oracle, home, mirror, "rev-list", "--all").stdout.split()
            refs = git(
                args.git_oracle, home, mirror, "for-each-ref", "--format=%(refname)"
            ).stdout.split()
            fsck = git(args.git_oracle, home, mirror, "fsck", "--full", "--strict").returncode
    finally:
        stopped.append(base.stop_server(process, stderr, root / "stop-end"))

    pushes = [entry for client in pushed for entry in client]
    # Unknown, not zero and not all of them, when the store refuses the clone.
    lost: int | None = None
    if clone.returncode == 0:
        lost = sum(ok and oid not in commits for ok, oid, _ in pushes)
        lost += sum(ok and ref not in refs for ok, ref, _ in created)
    # Every writer must really have written, otherwise nothing was tested. A push
    # that lost the race against the other server is refused, and that decision
    # is a write as well. One server can lose every time (frankengit-2i710), so
    # the receipt shows what each writer got through.
    writers_said = [client for client in pushed if client] + ([created] if created else [])
    per_writer = [
        {
            "accepted": sum(ok for ok, *_ in said),
            "decided_against": sum(
                not ok and DECIDED_AGAINST in text for ok, _, text in said
            ),
        }
        for said in writers_said
    ]
    refusals = [text for ok, _, text in pushes + created if not ok]
    actual = {
        "stock_integrity": integrity[:600],
        "clone_exit": clone.returncode,
        "clone_error": clone.stderr.strip()[-300:] if clone.returncode else "",
        "fsck_exit": fsck,
        "acknowledged_but_missing": lost,
        "server_exits": sorted(set(stopped)),
        "every_writer_wrote": len(per_writer) == len(writers)
        and all(sum(writer.values()) > 0 for writer in per_writer),
    }
    expected = {
        "stock_integrity": "ok",
        "clone_exit": 0,
        "clone_error": "",
        "fsck_exit": 0,
        "acknowledged_but_missing": 0,
        "server_exits": [0],
        "every_writer_wrote": True,
    }
    return {
        "step": f"{shape}-{fmt}-{number}",
        "git_sha": args.git_sha,
        "fg_digest": args.fg_digest,
        "object_format": fmt,
        "input": {"shape": shape, "seconds": args.seconds, "writers": len(writers)},
        "expected": expected,
        "actual": actual,
        "per_writer": per_writer,
        "accepted": sum(ok for ok, *_ in pushes + created),
        "refused": len(refusals),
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
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seconds", type=float, default=10.0)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)

    plan = [
        (shape, fmt, number)
        for number in range(1, args.rounds + 1)
        for shape in SHAPES
        for fmt in ("sha1", "sha256")
    ]
    with ThreadPoolExecutor(PARALLEL_RUNS) as pool:
        steps = list(pool.map(lambda job: one_run(args, *job), plan))
    with args.ndjson.open("w", encoding="utf-8") as log:
        for step in steps:
            log.write(json.dumps(step, sort_keys=True) + "\n")
    failed = [step for step in steps if step["exit_code"] != 0]
    summary = {
        "steps": len(steps),
        "failed": len(failed),
        "accepted": sum(step["accepted"] for step in steps),
        "refused": sum(step["refused"] for step in steps),
    }
    args.summary.write_text(json.dumps(summary, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    for step in failed:
        print(f"{step['step']}: {json.dumps(step['actual'], sort_keys=True)}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
