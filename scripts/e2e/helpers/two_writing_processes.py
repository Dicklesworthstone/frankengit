#!/usr/bin/env python3
"""Two processes write to one store at the same time (frankengit-fmpze).

Shapes, each in SHA-1 and SHA-256 and several rounds:
  two-servers           two `fg serve-http` on one store, each taking pushes
  server-and-commands   one `fg serve-http` taking pushes beside `fg branch create`
                        and `fg tag create`
  server-and-changes    one `fg serve-http` taking pushes beside prepared changes:
                        `fg bundle fetch` and `sync-import`, `fg patch apply`
                        and `fg rebase apply`

Judge: stock SQLite's integrity check (Python's sqlite3) on a copy of the closed
database, a mirror clone from a fresh server, and every acknowledged push, branch
and tag in that clone. fsqlite's own check is not enough: it does not compare the
keys of a leaf with those of its parent, which is where this damage shows.

Every writer has refs of its own, so none is in another's way. A stored refusal
for a stale head would mean that a writer was refused for having lost the race
(frankengit-2i710, frankengit-dbez4); the same copy of the database shows those.
"""

from __future__ import annotations

import argparse
import collections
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

SHAPES = ("two-servers", "server-and-commands", "server-and-changes")
CHANGES = (
    "bundle fetch", "bundle fetch --file-backed --incremental", "bundle sync-import",
    "patch apply", "rebase apply",
)
PARALLEL_RUNS = 4
# A server takes 120 pushes a minute from one account and answers further ones with
# 429. Pushes are spaced so that the other writers have company until the end.
PUSHES_PER_SERVER = 114
# RefusalCode::AuthorityReceiptStale, as a stored refusal ends with it.
STALE_HEAD = "0x0106"


def git(
    git_bin: Path, home: Path, where: Path, *words: object, auth: bool = False
) -> subprocess.CompletedProcess[str]:
    return base.run_cmd(
        [str(git_bin), *map(str, words)], cwd=where, env=base.git_env(home, auth=auth)
    )


def push_until(
    git_bin: Path, home: Path, clone: Path, url: str, branch: str, until: float, pause: float, said: list
) -> None:
    number, begun = 0, time.monotonic()
    while (at := max(time.monotonic(), begun + number * pause)) < until:
        time.sleep(max(0.0, at - time.monotonic()))
        number += 1
        (clone / "file.txt").write_text(f"{branch} {number}\n", encoding="utf-8")
        git(git_bin, home, clone, "add", "-A")
        git(git_bin, home, clone, "commit", "-q", "-m", f"{branch} {number}")
        oid = git(git_bin, home, clone, "rev-parse", "HEAD").stdout.strip()
        done = git(git_bin, home, clone, "push", url, f"HEAD:refs/heads/{branch}", auth=True)
        said.append((done.returncode, oid, done.stderr.strip()[-300:]))


def create_refs_until(
    fg_bin: Path, store: Path, fmt: str, target: str, until: float, said: list
) -> None:
    number = 0
    while time.monotonic() < until:
        number += 1
        noun, folder = ("branch", "heads") if number % 2 else ("tag", "tags")
        ref = f"refs/{folder}/command-{number}"
        done = base.run_cmd(
            [
                str(fg_bin), noun, "create", str(store), base.TENANT_ID, base.REPO_ID,
                "--trusted-local", "--principal", base.PRINCIPAL_ID,
                "--idempotency-key", f"command-{number:08}",
                "--ref", ref, "--target", target, "--object-format", fmt,
            ]
        )
        said.append((done.returncode, ref, (done.stderr + done.stdout).strip()[-300:]))


class Changes:
    """Prepared changes that `fg` commands publish, each on branches of their own."""

    def __init__(self, args: argparse.Namespace, store: Path, home: Path, root: Path, seed: Path, fmt: str, tip: str) -> None:
        self.args, self.store, self.home, self.root, self.fmt = args, store, home, root, fmt
        self.said: dict[str, list] = {kind: [] for kind in CHANGES}
        # What each branch has to show in the end.
        self.tips: dict[str, str] = {}
        self.clone = root / "changes"
        self._git("clone", "-q", seed, self.clone, where=root)
        self._git("config", "user.name", "FrankenGit Test")
        self._git("config", "user.email", "test@frankengit.invalid")
        self._git("checkout", "-q", "-b", "cargo")
        (self.clone / "cargo.txt").write_text("cargo\n", encoding="utf-8")
        self._git("add", "-A")
        self._git("commit", "-q", "-m", "cargo")
        self.cargo = self._git("rev-parse", "HEAD")
        self._git("bundle", "create", "-q", root / "full.bundle", "refs/heads/cargo")
        self._git("bundle", "create", "-q", root / "thin.bundle", "refs/heads/cargo", f"^{tip}")
        # Two branches to move `topic` between, `topic` itself, and one to patch.
        self.onto = [self._branch(f"onto{k}", tip) for k in (0, 1)]
        self.upstream = tip
        self._branch("topic", tip)
        self._branch("patched", tip)

    def _git(self, *words: object, where: Path | None = None) -> str:
        done = git(self.args.git_oracle, self.home, where or self.clone, *words)
        if done.returncode:
            raise RuntimeError(f"git {words[0]}: {done.stderr.strip()[-300:]}")
        return done.stdout.strip()

    def _fg(self, *words: object) -> subprocess.CompletedProcess[str]:
        """`<noun> <verb>`, the store, and the rest of the command."""
        noun, verb, *rest = map(str, words)
        return base.run_cmd(
            [str(self.args.fg), noun, verb, str(self.store), base.TENANT_ID, base.REPO_ID, *rest, "--trusted-local"]
        )

    def _candidate(self, done: subprocess.CompletedProcess[str]) -> str:
        if done.returncode:
            raise RuntimeError(f"prepare: {done.stderr.strip()[-300:]}")
        return json.loads(done.stdout)["candidate_commit"].rsplit(":", 1)[-1]

    def _branch(self, name: str, tip: str) -> str:
        """A new branch with one commit of its own on top of `tip`."""
        ref = f"refs/heads/{name}"
        done = self._fg(
            "branch", "create", "--principal", base.PRINCIPAL_ID, "--idempotency-key", f"make-{name}",
            "--ref", ref, "--target", tip, "--object-format", self.fmt,
        )
        if done.returncode:
            raise RuntimeError(f"branch create: {done.stderr.strip()[-300:]}")
        self.tips[ref] = tip
        commit, done = self._patch(ref, name, f"first-{name}")
        if done.returncode:
            raise RuntimeError(f"patch apply: {done.stderr.strip()[-300:]}")
        self.tips[ref] = commit
        return commit

    def _patch(self, ref: str, file: str, key: str) -> tuple[str, subprocess.CompletedProcess[str]]:
        patch, bundle = self.root / f"{key}.patch", self.root / f"{key}.bundle"
        patch.write_text(
            f"diff --git a/{file} b/{file}\nnew file mode 100644\n--- /dev/null\n+++ b/{file}\n@@ -0,0 +1 @@\n+{key}\n",
            encoding="utf-8",
        )
        commit = self._candidate(self._fg(
            "patch", "prepare", ref, patch, bundle, "--profile", "exact-v1", "--workspace-id", "ab" * 16,
            "--expected-base", self.tips[ref], "--author", "T <t@frankengit.invalid>", "--timestamp", 1700000000, "--message", key,
        ))
        return commit, self._fg(
            "patch", "apply", ref, bundle, "--principal", base.PRINCIPAL_ID, "--idempotency-key", key,
            "--expected-base", self.tips[ref], "--expected-commit", commit,
        )

    def _rebase(self, key: str) -> tuple[str, subprocess.CompletedProcess[str], str]:
        ref, bundle = "refs/heads/topic", self.root / f"{key}.bundle"
        to = self.onto[1] if self.upstream == self.onto[0] else self.onto[0]
        where = ("--expected-source", self.tips[ref], "--expected-onto", to)
        commit = self._candidate(self._fg(
            "rebase", "prepare", ref, bundle, "--profile", "path-v1", "--onto-ref", f"refs/heads/onto{self.onto.index(to)}",
            *where, "--upstream", self.upstream, "--committer", "T <t@frankengit.invalid>", "--timestamp", 1700000000,
        ))
        return commit, self._fg(
            "rebase", "apply", ref, bundle, "--allow-rewrite", "--principal", base.PRINCIPAL_ID, "--idempotency-key", key,
            *where, "--expected-commit", commit,
        ), to

    def _one(self, kind: str, number: int) -> None:
        key = f"change-{number:06}"
        ref, commit, to = f"refs/heads/{key}", self.cargo, self.upstream
        who = ("--principal", base.PRINCIPAL_ID, "--idempotency-key", key, "--object-format", self.fmt)
        if kind == "bundle sync-import":
            # The bundle names the branch that it creates.
            self._git("branch", key, self.cargo)
            bundle = self.root / f"{key}.bundle"
            self._git("bundle", "create", "-q", bundle, ref, f"^{self.cargo}~1")
            done = self._fg("bundle", "sync-import", bundle, *who, "--allow-ref-updates", "--expect", f"{ref}=absent")
        elif kind.startswith("bundle fetch"):
            options = kind.split()[2:]
            bundle = self.root / ("thin.bundle" if options else "full.bundle")
            done = self._fg("bundle", "fetch", bundle, *who, *options, "--map", "refs/heads/cargo", ref, "absent")
        elif kind == "patch apply":
            ref = "refs/heads/patched"
            commit, done = self._patch(ref, key, key)
        else:
            ref = "refs/heads/topic"
            commit, done, to = self._rebase(key)
        self.said[kind].append((done.returncode, f"{kind} {ref} --idempotency-key {key}", (done.stderr + done.stdout).strip()[-600:]))
        if done.returncode == 0:
            self.tips[ref], self.upstream = commit, to

    def publish_until(self, until: float) -> None:
        """Every kind in turn, and each at least once."""
        number = 0
        while number < len(CHANGES) or time.monotonic() < until:
            kind = CHANGES[number % len(CHANGES)]
            number += 1
            try:
                self._one(kind, number)
            except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                self.said[kind].append((-1, f"{kind}, change {number}", f"{type(error).__name__}: {error}"))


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


def stored_refusals(copy: Path) -> dict[str, int]:
    """How often each refusal code is stored. An evidence record ends with its code."""
    try:
        connection = sqlite3.connect(copy / "authority.fsqlite")
        rows = connection.execute(
            "SELECT body_bytes FROM fgit_immutable_body"
            " WHERE instr(body_key, CAST('refusal-evidence' AS BLOB))"
        ).fetchall()
        connection.close()
    except sqlite3.Error as error:
        return {f"stock SQLite refuses the file: {error}": 1}
    return dict(collections.Counter(f"0x{body[-2:].hex()}" for (body,) in rows))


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
    changes = Changes(args, store, home, root, seed, fmt, tip) if shape == "server-and-changes" else None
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
        pause = args.seconds * len(clones) / count / PUSHES_PER_SERVER
        for k, clone in enumerate(clones):
            url = servers[k % count][2]
            writers.append(
                threading.Thread(
                    target=push_until,
                    args=(args.git_oracle, home, clone, url, f"client-{k}", until, pause, pushed[k]),
                )
            )
        if shape == "server-and-commands":
            writers.append(
                threading.Thread(
                    target=create_refs_until, args=(args.fg, store, fmt, tip, until, created)
                )
            )
        if changes:
            writers.append(threading.Thread(target=changes.publish_until, args=(until,)))
        for writer in writers:
            writer.start()
        for writer in writers:
            writer.join()
    finally:
        for i, (process, stderr, _) in enumerate(servers):
            stopped.append(base.stop_server(process, stderr, root / f"stop-{i}"))

    integrity = stock_integrity(store, root / "stock-sqlite")
    stored = stored_refusals(root / "stock-sqlite")
    process, stderr, url = base.start_server(
        args.fg, store, creds, root / "stop-end", root / "stderr-end.log"
    )
    try:
        mirror = root / "mirror"
        clone = git(args.git_oracle, home, root, "clone", "-q", "--mirror", url, mirror, auth=True)
        commits: list[str] = []
        refs: dict[str, str] = {}
        fsck: int | None = None
        # A damaged store can refuse the clone. That is a result, not an error here.
        if clone.returncode == 0:
            commits = git(args.git_oracle, home, mirror, "rev-list", "--all").stdout.split()
            listed = git(args.git_oracle, home, mirror, "for-each-ref", "--format=%(refname) %(objectname)")
            refs = dict(line.split() for line in listed.stdout.splitlines())
            fsck = git(args.git_oracle, home, mirror, "fsck", "--full", "--strict").returncode
    finally:
        stopped.append(base.stop_server(process, stderr, root / "stop-end"))

    pushes = [entry for client in pushed for entry in client]
    # Unknown, not zero and not all of them, when the store refuses the clone.
    lost: int | None = None
    if clone.returncode == 0:
        lost = sum(code == 0 and oid not in commits for code, oid, _ in pushes)
        lost += sum(code == 0 and ref not in refs for code, ref, _ in created)
        lost += sum(refs.get(ref) != oid for ref, oid in (changes.tips if changes else {}).items())
    # Every writer must have got something through: a server whose pushes are
    # all refused is as useless as one that is down.
    said_by = [(k % count, said) for k, said in enumerate(pushed) if said]
    if created:
        said_by.append(("command", created))
    if changes:
        said_by.extend(changes.said.items())
    per_writer = [
        {
            "through": through,
            "accepted": sum(code == 0 for code, *_ in said),
            "refused": sum(code != 0 for code, *_ in said),
        }
        for through, said in said_by
    ]
    requests = [
        {
            "through": through,
            "sent": what,
            "exit_code": code,
            "said": text if code else "",
        }
        for through, said in said_by
        for code, what, text in said
    ]
    actual = {
        "stock_integrity": integrity[:600],
        "clone_exit": clone.returncode,
        "clone_error": clone.stderr.strip()[-300:] if clone.returncode else "",
        "fsck_exit": fsck,
        "acknowledged_but_missing": lost,
        "server_exits": sorted(set(stopped)),
        "every_writer_got_through": len(per_writer) == len(writers) + (len(CHANGES) - 1 if changes else 0)
        and all(writer["accepted"] > 0 for writer in per_writer),
        "refused_for_a_stale_head": stored.get(STALE_HEAD, 0),
    }
    expected = {
        "stock_integrity": "ok",
        "clone_exit": 0,
        "clone_error": "",
        "fsck_exit": 0,
        "acknowledged_but_missing": 0,
        "server_exits": [0],
        "every_writer_got_through": True,
        "refused_for_a_stale_head": 0,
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
        "requests": requests,
        "stored_refusals": stored,
        "accepted": sum(writer["accepted"] for writer in per_writer),
        "refused": sum(writer["refused"] for writer in per_writer),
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
    parser.add_argument("--shape", choices=SHAPES, action="append", help="only this shape; can be given again")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)

    plan = [
        (shape, fmt, number)
        for number in range(1, args.rounds + 1)
        for shape in args.shape or SHAPES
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
