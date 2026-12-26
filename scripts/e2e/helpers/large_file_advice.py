#!/usr/bin/env python3
"""What `fg fsck`, `fg backup` and `fg scrub` say about a file above their size limit (frankengit-tz9jl).

A repository written by the pinned Git holds files of 5 MiB, exactly 32 MiB,
33 MiB and 50 MiB, in SHA-1 and SHA-256. The default limit is 32 MiB per file.

  at-limit   a second repository without the two largest files: every command
             succeeds without an option, although one file has exactly 32 MiB.
  advice     fsck and backup refuse. The message names an object above the limit,
             its size, the limit, and options. The same command with exactly these
             options succeeds; with a value that is one byte smaller it is refused.
  scrub      `fg scrub`, `fg scrub --all` and `fg scrub lfs` report no damage. They
             list exactly the two larger files as not checked and exit 5. With the
             proposed options they check everything and exit 0. A plain `fg scrub`
             checks one page of 64 MiB; when a page ends early, the helper goes on at
             its cursor, adds the pages up, and expects exit 4 ("more to check").
  limits     another limit gives other numbers in the text.
  damage     one damaged byte in a small file is still found: exit 3.

Every row of the NDJSON file has the command's options, its exit status, what it
said, the proposed options, and the exit status with them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

TENANT, REPOSITORY, PRINCIPAL = "11" * 16, "22" * 16, "33" * 16
MIB = 1 << 20
LIMIT = 32 * MIB
FILES = {"small.txt": 300, "five.bin": 5 * MIB, "exact.bin": 32 * MIB, "above.bin": 33 * MIB, "large.bin": 50 * MIB}
ABOVE = ("above.bin", "large.bin")
OBJECT = re.compile(r"object ([0-9a-f]{40,64}) has (\d+) bytes; the limit is (\d+)")
ADVICE = re.compile(r"run again with((?: --[a-z-]+ \d+)+)")


def content(name: str, size: int) -> bytes:
    """Bytes that do not compress, the same in every run."""
    block = b"".join(hashlib.sha512(f"{name} {number}".encode()).digest() for number in range(4096))
    return b"".join(number.to_bytes(4, "little") + block[4:] for number in range(size // len(block) + 1))[:size]


def shown(text: str) -> str:
    return re.sub(r"[0-9a-f]{32}(?![0-9a-f])", "<id>", " ".join(text.split()))[-900:]


def advice(text: str) -> dict[str, int]:
    """The options after "run again with", in any message or receipt."""
    found = ADVICE.search(text)
    words = found.group(1).split() if found else []
    return {flag: int(value) for flag, value in zip(words[::2], words[1::2])}


class Checks:
    def __init__(self, args: argparse.Namespace, name: str) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from oracle.git_capture import GitOracle  # noqa: PLC0415

        self.args, self.name = args, name
        self.oracle = GitOracle(f"large-file-advice-{name}")
        self.area = args.work / name
        self.area.mkdir(mode=0o700)
        (self.area / "lfs").mkdir(mode=0o700)
        self.rows: list[dict[str, Any]] = []
        self.archives = 0
        self.archive: Path | None = None

    # -- running and recording ------------------------------------------------

    def fg(self, *words: Any) -> tuple[int, str, str, int]:
        begun = time.monotonic()
        done = subprocess.run([self.args.fg, *map(str, words)], capture_output=True, text=True, check=False, timeout=600)
        return done.returncode, done.stdout, done.stderr, round((time.monotonic() - begun) * 1000)

    def check(self, step: str, given: str, expected: Any, actual: Any, **more: Any) -> None:
        row = {
            "step": step, "object_format": self.name, "input": given, "expected": expected, "actual": actual, "ok": expected == actual,
            "fg_sha256": self.args.fg_sha256, "git_sha": self.args.git_sha, **more,
        }
        self.rows.append(row)
        print(json.dumps(row), flush=True)

    def command(self, what: str, store: Path, options: dict[str, int], cursor: tuple[str, ...] = ()) -> tuple[int, str, str, int]:
        """One maintenance command with its size options."""
        words = {
            "fsck": ["fsck", store],
            "backup": ["backup", "export", store, self.area / f"archive-{self.archives}.fgb"],
            "scrub": ["scrub", store],
            "scrub-all": ["scrub", store],
            "scrub-lfs": ["scrub", "lfs", store],
        }[what]
        self.archives += what == "backup"
        more = {"scrub-all": ["--all"], "scrub-lfs": ["--lfs-root", self.area / "lfs"]}.get(what, [])
        return self.fg(
            *words, TENANT, REPOSITORY, "--trusted-local", "--object-format", self.name, *more,
            *(word for pair in options.items() for word in pair), *cursor,
        )

    def scrub(self, what: str, store: Path, options: dict[str, int]) -> dict[str, Any]:
        """One scrub to its end: every page of a plain `fg scrub`, or the single run of the others."""
        codes, lines, errors, took, cursor = [], [], "", 0, ()
        while True:
            code, out, said, spent = self.command(what, store, options, cursor)
            page = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
            codes, lines, errors, took = [*codes, code], lines + page, errors + said, took + spent
            after = page[-1].get("next_cursor") if what == "scrub" and page else None
            if not after:
                break
            cursor = ("--expected-head", after["snapshot_token"], "--resume-after", after["after"])
        # The last record of the other commands already counts the whole run.
        ends = lines if what == "scrub" else lines[-1:]
        texts = [end["not_checked_detail"] for end in ends if end.get("not_checked_detail")]
        proposed: dict[str, int] = {}
        for text in texts:
            for option, value in advice(text).items():
                proposed[option] = max(value, proposed.get(option, 0))
        return {
            "codes": codes, "took": took, "errors": errors, "text": " | ".join(texts), "proposed": proposed,
            "on_stderr": texts != [] and all(text in errors for text in texts),
            "findings": sum(end.get("finding_count", len(end.get("findings", []))) for end in ends),
            "not_checked": sum(end["objects_not_checked"] for end in ends),
            "verified": sum(end.get("objects_verified", end.get("native_objects_verified", 0)) for end in ends),
            "complete": any(end.get("healthy" if what == "scrub-lfs" else "complete") for end in ends),
            "listed": {row["oid"]: [row["payload_bytes"], row["limit_bytes"]] for line in lines for row in line.get("not_checked", [])},
        }

    # -- repositories ----------------------------------------------------------

    def repository(self, label: str, files: list[str]) -> Path:
        git, source = self.oracle.git, self.oracle.work / label
        git("init", "-q", "-b", "main", f"--object-format={self.name}", label)
        with (source / ".git" / "config").open("a") as config:
            config.write("[user]\n\tname = a\n\temail = a@example.invalid\n")
        for file in files:
            (source / file).write_bytes(content(file, FILES[file]))
        git("add", *files, cwd=label)
        git("commit", "-q", "-m", "files around the limit", cwd=label)
        git("bundle", "create", "all.bundle", "main", cwd=label)
        self.oids = {file: git("rev-parse", f"main:{file}", cwd=label).decode().strip() for file in files}
        listed = git("rev-list", "--objects", "--no-object-names", "main", cwd=label)
        sizes = git("cat-file", "--batch-check=%(objectsize)", cwd=label, input_bytes=listed).split()
        self.total_bytes, self.objects = sum(map(int, sizes)), len(sizes)
        store = self.area / label
        for words in (
            ["init", store, TENANT, REPOSITORY, self.name],
            ["bundle", "import", store, TENANT, REPOSITORY, source / "all.bundle", "--trusted-local", "--object-format", self.name, "--principal", PRINCIPAL,
             "--idempotency-key", label, "--file-backed", "--max-input-mib", 256, "--max-expanded-mib", 512, "--max-blob-mib", 64],
        ):
            code, _, errors, _ = self.fg(*words)
            if code:
                raise RuntimeError(f"fg {words[0]}: exit {code}: {shown(errors)}")
        return store

    # -- cases -------------------------------------------------------------------

    def at_limit(self) -> None:
        store = self.repository("at-limit", ["small.txt", "five.bin", "exact.bin"])
        for what in ("fsck", "backup", "scrub", "scrub-all", "scrub-lfs"):
            code, out, errors, took = self.command(what, store, {})
            self.check(f"at-limit-{what}", "no option; the largest file has exactly 32 MiB", 0, code, exit_code=code, elapsed_ms=took, said=shown(errors or out[-300:]))

    def refuses_and_advises(self, what: str, store: Path, given: dict[str, int], limit: int) -> None:
        code, _, errors, took = self.command(what, store, given)
        named = OBJECT.search(errors)
        oid, size, maximum = (named.group(1), int(named.group(2)), int(named.group(3))) if named else ("", 0, 0)
        file = next((file for file, known in self.oids.items() if known == oid), None)
        proposed = advice(errors)
        self.check(
            f"advice-{what}-{limit // MIB}", f"options {given or 'none'}", [2, True, True, limit, FILES["large.bin"], False],
            [code, bool(file) and FILES[file] == size, size > limit, maximum, proposed.get("--max-blob-bytes"), "receive" in errors],
            exit_code=code, elapsed_ms=took, said=shown(errors), proposed=proposed,
        )
        again, out, errors, took = self.command(what, store, {**given, **proposed})
        self.check(
            f"advice-{what}-{limit // MIB}-as-proposed", f"options {({**given, **proposed})}", 0, again,
            exit_code=again, elapsed_ms=took, said=shown(errors or out[-300:]),
        )
        if what == "backup" and again == 0:
            self.archive = self.area / f"archive-{self.archives - 1}.fgb"
        short = {**given, **proposed, "--max-blob-bytes": proposed.get("--max-blob-bytes", 1) - 1}
        code, _, errors, took = self.command(what, store, short)
        self.check(
            f"advice-{what}-{limit // MIB}-one-byte-less", f"options {short}", [2, self.oids["large.bin"]], [code, (OBJECT.search(errors) or [None, None])[1]],
            exit_code=code, elapsed_ms=took, said=shown(errors),
        )

    def archive_is_read(self) -> None:
        """`fg backup verify` meets one file after the other, and names each."""
        if self.archive is None:
            self.check("advice-backup-verify", "the archive", "an archive", None)
            return
        options: dict[str, int] = {}
        digest, codes, said = hashlib.sha256(self.archive.read_bytes()).hexdigest(), [], ""
        for _ in range(3):
            code, _, errors, _ = self.fg(
                "backup", "verify", self.archive, self.area / f"verify-{len(codes)}", "--trusted-local", "--expected-sha256", digest,
                "--verification-instance", 991 + len(codes), *(word for pair in options.items() for word in pair),
            )
            codes.append(code)
            said = said or shown(errors)
            if code == 0 or not advice(errors):
                break
            options.update(advice(errors))
        self.check("advice-backup-verify", "the archive, following each message", [0, True], [codes[-1], len(codes) > 1], exit_codes=codes, said=said, proposed=options)

    def total_limit(self, store: Path) -> None:
        given = {"--max-blob-bytes": 50 * MIB, "--max-bytes": 100 * MIB}
        code, _, errors, took = self.command("fsck", store, given)
        proposed = advice(errors)
        self.check(
            "advice-fsck-total", f"options {given}", [2, {"--max-bytes": self.total_bytes}], [code, proposed],
            exit_code=code, elapsed_ms=took, said=shown(errors), proposed=proposed,
        )
        again, _, errors, took = self.command("fsck", store, {**given, **proposed})
        self.check("advice-fsck-total-as-proposed", f"options {({**given, **proposed})}", 0, again, exit_code=again, elapsed_ms=took, said=shown(errors))

    def scrubs(self, what: str, store: Path, given: dict[str, int], above: tuple[str, ...], limit: int) -> None:
        seen = self.scrub(what, store, given)
        # Every page says for itself whether it left a file out.
        some = [4, 5] if len(seen["codes"]) > 1 else [5]
        self.check(
            f"{what}-{limit // MIB}", f"options {given or 'none'}",
            [some, 0, {self.oids[file]: [FILES[file], limit] for file in above}, len(above), False, FILES["large.bin"], True],
            [sorted({*seen["codes"], *some[:-1]}), seen["findings"], seen["listed"], seen["not_checked"], seen["complete"], seen["proposed"].get("--max-object-bytes"), seen["on_stderr"]],
            exit_codes=seen["codes"], elapsed_ms=seen["took"], said=shown(seen["text"]), proposed=seen["proposed"],
        )
        options = {**given, **seen["proposed"]}
        again = self.scrub(what, store, options)
        whole = [4] if len(again["codes"]) > 1 else [0]
        self.check(
            f"{what}-{limit // MIB}-as-proposed", f"options {options}", [whole, self.objects, 0, 0], [sorted(set(again["codes"])), again["verified"], again["not_checked"], again["findings"]],
            exit_codes=again["codes"], elapsed_ms=again["took"], said=shown(again["errors"]),
        )

    def damage(self, store: Path) -> None:
        oid = self.oids["small.txt"]
        bodies = [path for path in (store / "objects").rglob("*") if path.is_file() and oid in (path.name, path.parent.name + path.name)]
        if len(bodies) != 1:
            raise RuntimeError(f"{len(bodies)} stored files for the small object")
        whole = bodies[0].read_bytes()
        broken = bytearray(whole)
        broken[-1] ^= 1
        bodies[0].chmod(0o600)
        for what in ("scrub", "scrub-all"):
            bodies[0].write_bytes(broken)
            code, out, _, took = self.command(what, store, {})
            lines = [json.loads(line) for line in out.splitlines()]
            found = [row["oid"] for line in lines for row in line.get("findings", [])]
            self.check(
                f"damage-{what}", "one byte of small.txt changed, no option", [3, [oid], len(ABOVE)], [code, found, lines[-1].get("objects_not_checked")],
                exit_code=code, elapsed_ms=took, said=shown(lines[-1].get("not_checked_detail") or ""),
            )
            bodies[0].write_bytes(whole)
            code, _, _, took = self.command(what, store, {})
            self.check(f"damage-{what}-undone", "the byte restored, no option", 5, code, exit_code=code, elapsed_ms=took)

    def everything(self) -> list[dict[str, Any]]:
        try:
            self.at_limit()
            store = self.repository("sizes", list(FILES))
            for what in ("fsck", "backup"):
                self.refuses_and_advises(what, store, {}, LIMIT)
                self.refuses_and_advises(what, store, {"--max-blob-bytes": 40 * MIB}, 40 * MIB)
            self.archive_is_read()
            self.total_limit(store)
            for what in ("scrub", "scrub-all", "scrub-lfs"):
                self.scrubs(what, store, {}, ABOVE, LIMIT)
                self.scrubs(what, store, {"--max-object-bytes": 40 * MIB}, ("large.bin",), 40 * MIB)
            self.damage(store)
        except (RuntimeError, OSError, AttributeError, subprocess.SubprocessError, ValueError, KeyError, SystemExit) as error:
            self.check("ran", "all cases", "no error", shown(f"{type(error).__name__}: {error}"))
        return self.rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", type=Path, required=True, help="a new folder")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--ndjson", type=Path)
    parser.add_argument("--git-sha", default="unknown")
    args = parser.parse_args()
    os.umask(0o077)
    args.fg = str(Path(args.fg).resolve())
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, mode=0o700)
    args.fg_sha256 = hashlib.sha256(Path(args.fg).read_bytes()).hexdigest()
    rows = [row for name in ("sha1", "sha256") for row in Checks(args, name).everything()]
    failed = [row for row in rows if not row["ok"]]
    summary = {
        "schema": "frankengit.e2e.large_file_advice.v1", "bead": "frankengit-tz9jl", "git_sha": args.git_sha, "fg_sha256": args.fg_sha256,
        "checks": len(rows), "failed": [f"{row['object_format']} {row['step']}" for row in failed],
        "non_claims": ["Files above 50 MiB and other computers were not tried."],
    }
    if args.ndjson:
        args.ndjson.write_text("".join(json.dumps(row) + "\n" for row in rows))
    if args.summary:
        args.summary.write_text(json.dumps(summary, indent=2) + "\n")
    for row in failed:
        print(json.dumps(row), file=sys.stderr)
    print(json.dumps(summary))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
