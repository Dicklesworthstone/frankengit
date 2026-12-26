#!/usr/bin/env python3
"""An account export takes whole repositories, and a limit that stops it is named (frankengit-d2czm).

Everything runs in SHA-1 and SHA-256 with the real fg.

  large      a repository of 150 MiB of source text is exported with default
             options: stock Git clones the bundle, fsck is clean, all refs are
             there, and both checks of `fg account verify-export` accept it.
             The peak memory of the export is measured.
  big file   a file of 40 MiB, more than the 32 MiB that a bundle export allows
  limits     stock Git counts the content, objects, links and refs of a small
             repository. The export needs exactly these numbers: one less is
             refused by name, with the option and its value
  time       a short `fg --timeout-secs` ends an export and says so; an export
             that takes longer than 15 s passes, because the process is stopped
             for 17 s in the middle
  older      only with --old-fg: a release from before the fix must fail on the
             large repository, the big file and the long pause, and write the
             very same bytes for the small repository
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import signal
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

TENANT, IDENTITY, REPOSITORY = "11" * 16, "22" * 16, "33" * 16
ADMIN, OWNER = "44" * 16, "55" * 16
MIB = 1 << 20
MEMORY_LIMIT_MIB = 128
OLD_TIME_LIMIT = 15
WORDS = (
    "let mut value result node store commit branch return match Some None Ok Err self fn pub "
    "struct impl for in if else while use crate super"
).split()


def source_text(seed: int) -> str:
    """One MiB that compresses like source code."""
    dice, lines, size = random.Random(seed), [], 0
    while size < MIB:
        line = "    " * dice.randrange(4) + " ".join(dice.choices(WORDS, k=dice.randrange(2, 9))) + f"_{dice.randrange(9999)};\n"
        lines.append(line)
        size += len(line)
    return "".join(lines)[:MIB]


BASE = source_text(1)


def variant(number: int) -> str:
    """Another MiB of the same kind, without making every byte again."""
    cut = BASE.index("\n", (number * 7919) % (MIB - 4096)) + 1
    return (f"// file {number}\n" + BASE[cut:] + BASE[:cut])[:MIB]


def shown(text: str) -> str:
    return re.sub(r"[0-9a-f]{32,}", "<id>", text.strip())[-600:]


class Format:
    def __init__(self, args: argparse.Namespace, name: str) -> None:
        self.args, self.name = args, name
        self.area = args.work / name
        self.area.mkdir(mode=0o700)
        self.rows: list[dict[str, Any]] = []
        self.env = {
            "HOME": str(self.area), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
            "TMPDIR": os.environ.get("TMPDIR", "/tmp"), "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@x.invalid", "GIT_AUTHOR_DATE": "1700000000 +0000",
            "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@x.invalid", "GIT_COMMITTER_DATE": "1700000000 +0000",
        }

    # -- running and recording ------------------------------------------------

    def run(self, *words: Any, fine: bool = True) -> subprocess.CompletedProcess[str]:
        done = subprocess.run([str(word) for word in words], capture_output=True, text=True, env=self.env, check=False)
        if fine and done.returncode:
            raise RuntimeError(f"{Path(str(words[0])).name} {words[1]}: exit {done.returncode}: {shown(done.stdout + done.stderr)}")
        return done

    def git(self, *words: Any, fine: bool = True) -> str:
        return self.run(self.args.git_oracle, *words, fine=fine).stdout

    def check(self, step: str, given: str, expected: Any, actual: Any, held: bool, code: int | None = None, took: float = 0.0) -> bool:
        self.rows.append({
            "step": step, "object_format": self.name, "input": given, "expected": expected, "actual": actual,
            "ok": held, "exit_code": code, "elapsed_ms": round(took * 1000),
            "fg_sha256": self.args.fg_sha256, "git_sha": self.args.git_sha,
        })
        return held

    # -- an account with one repository ---------------------------------------

    def account(self, name: str) -> Path:
        home = self.area / name
        home.mkdir(mode=0o700)
        for store in ("identity", "store"):
            (home / store).mkdir(mode=0o700)
        fg = self.args.fg
        self.run(fg, "init", home / "identity", TENANT, IDENTITY)
        self.run(fg, "init", home / "store", TENANT, REPOSITORY, self.name)
        rights = (home / "identity", TENANT, IDENTITY, "--trusted-local", "--principal", ADMIN, "--idempotency-key")
        self.run(fg, "account", "create", *rights, "a", "--number", 1, "--account-principal", OWNER, "--handle", "owner")
        self.run(fg, "account", "repo", "assign", *rights, "b", "--account", 1, "--repo-id", REPOSITORY, "--route", "/owner/code.git")
        made = self.run(fg, "account", "token", "create", *rights, "c", "--account", 1, "--number", 1, "--scopes", "read")
        token = home / "token"
        token.write_text(json.loads(made.stdout)["token"] + "\n")
        token.chmod(0o600)
        return home

    def working_copy(self, home: Path, branch: str) -> Path:
        work = home / f"git-{branch}"
        work.mkdir()
        self.git("init", "-q", "-b", branch, f"--object-format={self.name}", work)
        return work

    def commit(self, work: Path, message: str) -> None:
        self.git("-C", work, "add", ".")
        self.git("-C", work, "commit", "-q", "-m", message)

    def load(self, home: Path, work: Path, key: str) -> None:
        self.git("-C", work, "gc", "-q")
        self.run(self.args.fg, "import", home / "store", TENANT, REPOSITORY, OWNER, key, work / ".git")

    # -- the export -----------------------------------------------------------

    def export(self, home: Path, out: str, *options: Any, before: tuple[Any, ...] = (), fg: Path | None = None, pause: float = 0.0) -> dict[str, Any]:
        folder = home / out
        command = [
            fg or self.args.fg, *before, "account", "export", home / "identity", TENANT, IDENTITY, "--account", 1,
            "--token-file", home / "token", "--repo-storage-root", home / "store", "--out", folder, *options,
        ]
        begun = time.monotonic()
        child = subprocess.Popen([str(word) for word in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env)
        peak = [0]

        def watch() -> None:
            while child.poll() is None:
                try:
                    for line in Path(f"/proc/{child.pid}/status").read_text().splitlines():
                        if line.startswith("VmHWM:"):
                            peak[0] = max(peak[0], int(line.split()[1]))
                except (OSError, ValueError):
                    pass
                time.sleep(0.01)

        def stop_in_the_middle() -> None:
            # The Git part writes this file first. Its clock runs on while the
            # process is stopped.
            stage = folder / "repositories" / REPOSITORY / ".git.bundle.stage"
            while child.poll() is None and not stage.exists():
                time.sleep(0.001)
            if child.poll() is None:
                child.send_signal(signal.SIGSTOP)
                time.sleep(pause)
                child.send_signal(signal.SIGCONT)

        helpers = [threading.Thread(target=watch)] + ([threading.Thread(target=stop_in_the_middle)] if pause else [])
        for helper in helpers:
            helper.start()
        stdout, stderr = child.communicate()
        for helper in helpers:
            helper.join()
        said: dict[str, Any] = {}
        for line in (stdout + stderr).splitlines():
            if line.startswith("{"):
                said = json.loads(line)
        return {
            "exit": child.returncode, "said": said, "cause": said.get("refusal_cause"), "message": said.get("message", shown(stderr)),
            "took": time.monotonic() - begun, "peak_mib": peak[0] / 1024, "complete": (folder / "manifest.json").exists(), "folder": folder,
        }

    def passes(self, step: str, given: str, done: dict[str, Any]) -> bool:
        return self.check(
            step, given, "exit 0 and manifest.json", f"exit {done['exit']}, manifest {done['complete']}, {shown(done['message'] or '')}",
            done["exit"] == 0 and done["complete"], done["exit"], done["took"],
        )

    def refuses(self, step: str, given: str, done: dict[str, Any], cause: str, *parts: str) -> bool:
        message = done["message"] or ""
        return self.check(
            step, given, f"exit 2, {cause}, message with {list(parts)}, no manifest.json, no option of fg serve",
            f"exit {done['exit']}, {done['cause']}, manifest {done['complete']}: {shown(message)}",
            done["exit"] == 2 and done["cause"] == cause and not done["complete"] and "fg serve" not in message and all(part in message for part in parts),
            done["exit"], done["took"],
        )

    def stock_git_reads(self, step: str, home: Path, done: dict[str, Any], works: list[Path]) -> None:
        bundle = done["folder"] / "repositories" / REPOSITORY / "git.bundle"
        if not bundle.exists():
            self.check(step, "git.bundle", "a bundle", "none", False)
            return
        clone = home / f"clone-{done['folder'].name}.git"
        begun = time.monotonic()
        self.git("clone", "-q", "--mirror", bundle, clone)
        fsck = self.run(self.args.git_oracle, "-C", clone, "fsck", "--strict", fine=False)
        listing = ("for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/tags")
        want = sorted(line for work in works for line in self.git("-C", work, *listing).splitlines())
        have = sorted(self.git("-C", clone, *listing).splitlines())
        self.check(
            step, "git clone --mirror, git fsck --strict", f"exit 0 and {len(want)} refs with the same objects",
            f"exit {fsck.returncode}, {len(have)} refs, same: {want == have}",
            fsck.returncode == 0 and want == have and bool(want), fsck.returncode, time.monotonic() - begun,
        )

    def verify(self, step: str, done: dict[str, Any], *options: Any, before: tuple[Any, ...] = (), cause: str | None = None) -> None:
        begun = time.monotonic()
        got = self.run(self.args.fg, *before, "account", "verify-export", done["folder"], *options, fine=False)
        said = json.loads((got.stdout + got.stderr).splitlines()[-1]) if (got.stdout + got.stderr).strip().endswith("}") else {}
        if cause is None:
            held, expected = got.returncode == 0 and said.get("verified") is True, "exit 0 and verified"
        else:
            held = got.returncode == 2 and said.get("refusal_cause") == cause and "--timeout-secs" in said.get("message", "")
            expected = f"exit 2, {cause}, a message with --timeout-secs"
        self.check(step, " ".join(str(word) for word in (*before, *options) if not str(word).startswith("/")), expected,
                   f"exit {got.returncode}: {shown(got.stdout + got.stderr)}", held, got.returncode, time.monotonic() - begun)

    # -- the cases ------------------------------------------------------------

    def large(self) -> None:
        home = self.account("large")
        works, left, number = [], self.args.mib, 0
        while left:
            files = min(left, 64)
            work = self.working_copy(home, f"part{len(works)}")
            for _ in range(files):
                (work / f"file{number}.rs").write_text(variant(number))
                number += 1
            self.commit(work, "source text")
            self.git("-C", work, "tag", "-a", "-m", "a tag", f"v{len(works)}")
            self.load(home, work, f"import-{len(works)}")
            works.append(work)
            left -= files
        longer = ("--timeout-secs", self.args.large_seconds) if self.args.large_seconds else ()
        given = f"{self.args.mib} MiB of source text, {'fg --timeout-secs ' + str(self.args.large_seconds) if longer else 'default options'}"
        done = self.export(home, "export", before=longer)
        self.passes("large-export", given, done)
        self.check("large-memory", given, f"under {MEMORY_LIMIT_MIB} MiB", f"{done['peak_mib']:.1f} MiB", 0 < done["peak_mib"] < MEMORY_LIMIT_MIB)
        if done["exit"] == 0:
            self.stock_git_reads("large-stock-git", home, done, works)
            self.verify("large-verify-offline", done, "--offline-only")
            fresh = home / "fresh"
            fresh.mkdir(mode=0o700)
            self.verify("large-verify-import", done, "--fresh-storage-root", fresh, "--principal", OWNER, before=("--timeout-secs", self.args.large_seconds or 900))
            late = home / "late"
            late.mkdir(mode=0o700)
            self.verify("verify-time-limit", done, "--fresh-storage-root", late, "--principal", OWNER, before=("--timeout-secs", "0.2"), cause="deadline_exceeded")
        done = self.export(home, "short-time", before=("--timeout-secs", "1"))
        self.refuses("time-limit", "fg --timeout-secs 1", done, "deadline_exceeded", "the 1s that one repository may take", "--timeout-secs")
        self.check("time-limit-in-time", "fg --timeout-secs 1", "within 12 s", f"{done['took']:.1f} s", done["took"] < 12)
        if self.args.old_fg:
            done = self.export(home, "older", fg=self.args.old_fg)
            self.check("older-large", given, "the older release refuses it", f"exit {done['exit']}: {shown(done['message'])}", done["exit"] == 2, done["exit"], done["took"])

    def big_file(self) -> None:
        home = self.account("big-file")
        work = self.working_copy(home, "main")
        (work / "data.txt").write_text("".join(variant(n) for n in range(40)))
        self.commit(work, "one file of 40 MiB")
        bundle = home / "source.bundle"
        self.git("-C", work, "bundle", "create", "-q", bundle, "--branches")
        self.run(
            self.args.fg, "bundle", "import", home / "store", TENANT, REPOSITORY, bundle, "--file-backed", "--trusted-local",
            "--object-format", self.name, "--principal", OWNER, "--idempotency-key", "big", "--max-blob-mib", 64,
        )
        done = self.export(home, "export")
        self.passes("big-file-export", "one file of 40 MiB", done)
        if done["exit"] == 0:
            self.stock_git_reads("big-file-stock-git", home, done, [work])
        if self.args.old_fg:
            done = self.export(home, "older", fg=self.args.old_fg)
            self.check("older-big-file", "one file of 40 MiB", "the older release refuses it", f"exit {done['exit']}: {shown(done['message'])}", done["exit"] == 2, done["exit"], done["took"])

    def counted(self, work: Path) -> dict[str, int]:
        """What the export has to hold, counted by stock Git."""
        names = sorted(set(self.git("-C", work, "rev-list", "--all", "--objects", "--no-object-names").split()))
        content = links = 0
        for name in names:
            kind = self.git("-C", work, "cat-file", "-t", name).strip()
            content += int(self.git("-C", work, "cat-file", "-s", name))
            if kind == "tree":
                links += len(self.git("-C", work, "ls-tree", name).splitlines())
            elif kind == "commit":
                links += 1 + len(self.git("-C", work, "rev-parse", f"{name}^@").split())
            elif kind == "tag":
                links += 1
        refs = len(self.git("-C", work, "for-each-ref", "refs/heads", "refs/tags").splitlines())
        return {"content-bytes": content, "objects": len(names), "links": links, "refs": refs + 1}

    def limits(self) -> None:
        home = self.account("limits")
        work = self.working_copy(home, "main")
        for step in range(4):
            for folder in ("a", "b/c"):
                (work / folder).mkdir(parents=True, exist_ok=True)
                (work / folder / f"{step}.rs").write_text(variant(step)[: 20_000 + step])
            self.commit(work, f"step {step}")
        self.git("-C", work, "branch", "side", "HEAD~2")
        self.git("-C", work, "tag", "-a", "-m", "a tag", "v1", "HEAD~1")
        self.load(home, work, "import")
        plain = self.export(home, "plain")
        self.passes("small-export", "a small repository", plain)
        self.stock_git_reads("small-stock-git", home, plain, [work])
        bundle = plain["folder"] / "repositories" / REPOSITORY / "git.bundle"
        needs = self.counted(work) | {"bundle-bytes": bundle.stat().st_size}
        for what, need in needs.items():
            option, bound = f"--max-git-{what}", f"max_git_{what.replace('-', '_')}"
            done = self.export(home, f"below-{what}", option, need - 1)
            self.refuses(f"limit-{what}-below", f"{option} {need - 1}", done, f"bound_exceeded:{bound}", option, f"limit {need - 1}")
            done = self.export(home, f"exact-{what}", option, need)
            self.passes(f"limit-{what}-exact", f"{option} {need}, as stock Git counts", done)
            if done["exit"] == 0:
                same = (done["folder"] / "repositories" / REPOSITORY / "git.bundle").read_bytes() == bundle.read_bytes()
                self.check(f"limit-{what}-same-bundle", f"{option} {need}", "the same bytes as without the option", same, same)
        given = f"a small repository, the process stopped for {OLD_TIME_LIMIT + 2} s in the Git part"
        done = self.export(home, "paused", pause=OLD_TIME_LIMIT + 2)
        self.passes("longer-than-15-seconds", given, done)
        self.check("longer-than-15-seconds-was-long", given, f"over {OLD_TIME_LIMIT} s", f"{done['took']:.1f} s", done["took"] > OLD_TIME_LIMIT)
        if self.args.old_fg:
            done = self.export(home, "older-paused", fg=self.args.old_fg, pause=OLD_TIME_LIMIT + 2)
            self.check("older-paused", given, "the older release refuses it", f"exit {done['exit']}: {shown(done['message'])}", done["exit"] == 2, done["exit"], done["took"])
            done = self.export(home, "older-plain", fg=self.args.old_fg)
            trees = [
                {str(file.relative_to(folder)): hashlib.sha256(file.read_bytes()).hexdigest() for file in folder.rglob("*") if file.is_file()}
                for folder in (plain["folder"], done["folder"])
            ]
            self.check("older-same-bytes", "a small repository", f"the same {len(trees[0])} files", f"{len(trees[1])} files, same: {trees[0] == trees[1]}", trees[0] == trees[1] and len(trees[0]) > 5, done["exit"], done["took"])

    def judge(self) -> list[dict[str, Any]]:
        cases = {"limits": self.limits, "big-file": self.big_file, "large": self.large}
        for name, case in cases.items():
            if self.args.only and name not in self.args.only:
                continue
            try:
                case()
            except Exception as error:  # noqa: BLE001  # one broken case must not hide the others
                self.check(f"{name}-ran-to-its-end", name, "no error of the test itself", shown(repr(error)), False)
        return self.rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--old-fg", type=Path, help="a release from before the fix, for the control")
    parser.add_argument("--mib", type=int, default=150, help="size of the large repository, more than 128")
    parser.add_argument("--large-seconds", type=int, default=0, help="time for the large export, for a debug build that needs more than the default 300 s")
    parser.add_argument("--git-sha", default="unknown")
    parser.add_argument("--only", action="append", choices=("limits", "big-file", "large"))
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args()
    if args.mib <= 128:
        parser.error("--mib must be more than 128, the limit of the older releases")
    args.fg = args.fg.resolve(strict=True)
    args.old_fg = args.old_fg and args.old_fg.resolve(strict=True)
    args.fg_sha256 = hashlib.sha256(args.fg.read_bytes()).hexdigest()
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with ThreadPoolExecutor(2) as pool, args.ndjson.open("w", encoding="utf-8") as log:
        rows = [row for done in pool.map(lambda name: Format(args, name).judge(), ("sha1", "sha256")) for row in done]
        for row in rows:
            print(json.dumps(row, sort_keys=True), file=log)
            print("ok  " if row["ok"] else "FAIL", row["object_format"], row["step"], f"{row['elapsed_ms']} ms", "" if row["ok"] else f"expected {row['expected']}; got {row['actual']}", flush=True)
    summary = {
        "schema": "frankengit-account-export-limits-v1", "checks": len(rows), "failed": sum(not row["ok"] for row in rows),
        "large_mib": args.mib, "large_default_options": not args.large_seconds, "older_release": bool(args.old_fg), "ok": bool(rows) and all(row["ok"] for row in rows),
        "measured": {f"{row['object_format']} {row['step']}": row["actual"] for row in rows if row["step"] in ("large-memory", "longer-than-15-seconds-was-long")}
        | {f"{row['object_format']} {row['step']} ms": row["elapsed_ms"] for row in rows if row["step"] in ("large-export", "large-verify-import")},
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
