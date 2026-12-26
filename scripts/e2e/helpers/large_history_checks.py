#!/usr/bin/env python3
"""A long history goes into fg by every way and is checked, backed up and recovered
without an option for its links (frankengit-p95tk, frankengit-48u0z).

A link is an entry of a tree, a parent or tree of a commit, or the target of a tag.
Every version of a folder repeats all its entries, so a history has many more links
than objects. fg follows 134,217,728 of them. The size options of the same commands
accept 1 TiB.

  ceilings   one small repository: each option accepts its largest value, and one
             more is refused.
  links      a generated repository with --links links (4,200,000 in SHA-1, a
             quarter of that in SHA-256). It goes in by `fg import`, by a push over
             HTTP and by `fg bundle import`. `fg fsck`, `fg scrub --all`, `fg backup
             export`, `verify` and `restore`, the streaming bundle export, an
             incremental export with its import, `fg bundle verify` and `fg bundle
             recover` accept it. Stock Git counts the same objects in the recovered
             repository.
  limits     exactly the bytes and links of that repository are enough for `fg
             fsck`. One less is refused, and the message names the option.
  history    the history of --history-revision in --history, in SHA-1 only: a push
             and `fg bundle import`, then the checks above that apply to one store,
             and the import of what fg exported. It needs disk space for about four
             times its uncompressed size.
  older      an older release (--old-fg) refuses in the places that this repaired.

Every row of the NDJSON file has the command, its options, the exit status, the time,
the most memory that fg allocated, and what it said.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

TENANT, REPOSITORY, PRINCIPAL = "11" * 16, "22" * 16, "33" * 16
TOKEN = "ab" * 32
FILES = 2000
MOST_LINKS = 1 << 27
MOST_MIB, MOST_BYTES = 1 << 20, 1 << 40
DAY = 86_400


def file_digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def shown(text: str) -> str:
    return re.sub(r"[0-9a-f]{32}(?![0-9a-f])", "<id>", " ".join(text.split()))[-900:]


def words(options: dict[str, int]) -> list[str]:
    return [str(word) for pair in options.items() for word in pair]


class Watched:
    """A process and the most anonymous memory that it was seen to hold."""

    def __init__(self, command: list[str], **options: Any) -> None:
        self.process = subprocess.Popen(command, **options)
        self.peak_kib = 0
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()

    def _watch(self) -> None:
        while self.process.poll() is None:
            try:
                status = Path(f"/proc/{self.process.pid}/status").read_text()
            except OSError:
                return
            found = re.search(r"^RssAnon:\s+(\d+) kB", status, re.M)
            self.peak_kib = max(self.peak_kib, int(found.group(1)) if found else 0)
            time.sleep(0.02)


class Source:
    """A bare repository with one branch, its bundle, and what stock Git counts in it."""

    def __init__(self, path: Path, bundle: Path, objects: int, content: int, links: int | None) -> None:
        self.path, self.bundle, self.objects, self.content, self.links = path, bundle, objects, content, links
        self.about = {"objects": objects, "content_bytes": content, "links": links, "bundle_bytes": bundle.stat().st_size}


class Checks:
    def __init__(self, args: argparse.Namespace, name: str) -> None:
        self.args, self.name = args, name
        self.area = args.work / name
        self.area.mkdir(mode=0o700)
        self.rows: list[dict[str, Any]] = []
        self.local = ["--trusted-local", "--object-format", name]
        self.env = {
            **{key: value for key, value in os.environ.items() if key.startswith(("GIT_EXEC_PATH", "GIT_TEMPLATE_DIR", "GIT_HTTP_USER_AGENT"))},
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.area), "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        }

    def check(self, step: str, given: str, expected: Any, actual: Any, **more: Any) -> None:
        row = {"step": step, "object_format": self.name, "input": given, "expected": expected, "actual": actual, "ok": expected == actual, "git_sha": self.args.git_sha, **more}
        self.rows.append(row)
        print(json.dumps(row), flush=True)

    # -- programs ----------------------------------------------------------------

    def fg(self, *command: Any, binary: str | None = None) -> dict[str, Any]:
        """Runs fg. `answer` is its last line of JSON, or nothing."""
        given = [binary or self.args.fg, *map(str, command)]
        begun = time.monotonic()
        with (self.area / "out.txt").open("wb") as out, (self.area / "err.txt").open("wb") as errors:
            child = Watched(given, stdout=out, stderr=errors, env=self.env)
            try:
                code = child.process.wait(self.args.seconds)
            except subprocess.TimeoutExpired:
                child.process.kill()
                code = child.process.wait(30)
        out_text = (self.area / "out.txt").read_text(errors="replace")
        said = (self.area / "err.txt").read_text(errors="replace") + out_text
        try:
            answer = json.loads(out_text.strip().rsplit("\n", 1)[-1])
        except ValueError:
            answer = {}
        shortened = " ".join(Path(word).name if word.startswith("/") else word for word in given)
        return {
            "command": re.sub(r"[0-9a-f]{32}(?![0-9a-f])", "<id>", shortened), "exit_code": code, "elapsed_ms": round((time.monotonic() - begun) * 1000),
            "peak_memory_kib": child.peak_kib, "said": shown(said) if code or not answer else "", "answer": answer,
        }

    def git(self, *command: Any, cwd: Path | None = None, **more: Any) -> bytes:
        done = subprocess.run(
            [self.args.git_oracle, "-c", "safe.directory=*", *map(str, command)], cwd=cwd or self.area, env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=self.args.seconds, check=False, **more,
        )
        if done.returncode:
            raise RuntimeError(f"git {command[0]}: exit {done.returncode}: {shown(done.stderr.decode(errors='replace'))}")
        return done.stdout

    def new_store(self, label: str, binary: str | None = None) -> Path:
        store = self.area / label
        done = self.fg("init", store, TENANT, REPOSITORY, self.name, binary=binary)
        if done["exit_code"]:
            raise RuntimeError(f"init {label}: {done['said']}")
        return store

    # -- repositories --------------------------------------------------------------

    def source(self, label: str, path: Path, links: int | None) -> Source:
        bundle = self.area / f"{label}.bundle"
        self.git("bundle", "create", "-q", bundle, "main", cwd=path)
        names = self.git("rev-list", "--objects", "--no-object-names", "main", cwd=path)
        sizes = self.git("cat-file", "--batch-check=%(objectsize)", cwd=path, input=names).split()
        return Source(path, bundle, len(sizes), sum(map(int, sizes)), links)

    def generated(self, label: str, files: int, commits: int) -> Source:
        """Every commit changes one of the files of one folder, so it adds one tree with all of them."""
        path = self.area / f"{label}.git"
        self.git("init", "-q", "--bare", "-b", "main", f"--object-format={self.name}", path)
        stream = []
        for commit in range(commits):
            stream.append(f"commit refs/heads/main\ncommitter a <a@example.invalid> {1700000000 + commit} +0000\ndata 2\nc\n")
            for file in range(files) if commit == 0 else [commit % files]:
                text = f"{commit} {file}\n"
                stream.append(f"M 100644 inline f{file:05}\ndata {len(text)}\n{text}\n")
        self.git("fast-import", "--quiet", cwd=path, input="".join(stream).encode())
        # Each tree's entries, each commit's tree, and each parent.
        return self.source(label, path, files * commits + commits + commits - 1)

    # -- the ways into fg ------------------------------------------------------------

    def by_bundle(self, label: str, bundle: Path, options: dict[str, int], binary: str | None = None) -> tuple[Path, dict[str, Any]]:
        store = self.new_store(label, binary)
        return store, self.fg(
            "bundle", "import", store, TENANT, REPOSITORY, bundle, *self.local, "--principal", PRINCIPAL, "--idempotency-key", label,
            "--file-backed", *words(options), binary=binary,
        )

    def by_import(self, label: str, source: Source, options: dict[str, int], binary: str | None = None) -> tuple[Path, dict[str, Any]]:
        store = self.new_store(label, binary)
        return store, self.fg("import", store, TENANT, REPOSITORY, PRINCIPAL, label, source.path, *words(options), binary=binary)

    def by_push(self, label: str, source: Source, options: dict[str, int], binary: str | None = None) -> tuple[Path, dict[str, Any]]:
        store = self.new_store(label, binary)
        token, stop, log = self.area / "token", self.area / f"{label}.stop", self.area / f"{label}.txt"
        token.write_text(TOKEN)
        token.chmod(0o600)
        command = [
            binary or self.args.fg, "serve-http", str(store), TENANT, REPOSITORY, "127.0.0.1:0", "--trusted-local", "--token-file", str(token),
            "--principal", PRINCIPAL, "--allow-receive", "--continuous", "--stop-file", str(stop),
            "--session-timeout-secs", "3600", "--processing-timeout-secs", "3600", *words(options),
        ]
        with log.open("wb") as errors:
            server = Watched(command, stdout=subprocess.PIPE, stderr=errors, text=True, env=self.env)
            try:
                assert server.process.stdout is not None
                ready = server.process.stdout.readline()
                if not ready.startswith("{"):
                    raise RuntimeError(f"fg serve-http did not start: {shown(log.read_text(errors='replace'))}")
                begun = time.monotonic()
                done = subprocess.run(
                    [self.args.git_oracle, "-c", f"http.extraHeader=Authorization: Bearer {TOKEN}", "push", json.loads(ready)["url"], "main"],
                    cwd=source.path, env=self.env, capture_output=True, text=True, timeout=self.args.seconds, check=False,
                )
                elapsed = round((time.monotonic() - begun) * 1000)
            finally:
                stop.write_text("stop\n")
                try:
                    code = server.process.wait(120)
                except subprocess.TimeoutExpired:
                    server.process.kill()
                    code = server.process.wait(30)
        return store, {
            "command": f"git push to fg serve-http {' '.join(words(options))}", "exit_code": done.returncode, "server_exit": code,
            "elapsed_ms": elapsed, "peak_memory_kib": server.peak_kib, "said": shown(done.stderr), "answer": {},
        }

    # -- the checks --------------------------------------------------------------------

    def accepted(self, step: str, given: str, done: dict[str, Any], source: Source, **fields: Any) -> bool:
        """A command succeeded and its answer has these values."""
        answer = done.pop("answer")
        self.check(step, given, [0, fields], [done["exit_code"], {key: answer.get(key) for key in fields}], repository=source.about, **done)
        return done["exit_code"] == 0

    def refused(self, step: str, given: str, done: dict[str, Any], text: str, **more: Any) -> None:
        """A command refused with a message that has this text, and never as damage."""
        done.pop("answer")
        said = done["said"]
        damage = [word for word in ("invalid native graph", "invalid repository", "corrupt") if word in said]
        self.check(step, given, [True, True, []], [done["exit_code"] != 0, text in said, damage], text_wanted=text, **more, **done)

    def read_back(self, label: str, store: Path, source: Source, wide: dict[str, int]) -> Path | None:
        """Everything that reads one whole store. Returns the bundle that fg wrote."""
        where = (store, TENANT, REPOSITORY)
        time_limit = {"--timeout-secs": self.args.seconds}
        many = {"--max-objects": 1_000_000}
        counted = {"objects_verified": source.objects, "payload_bytes_verified": source.content}
        exact = {"--max-bytes": source.content, "--max-blob-bytes": 64 << 20, **many, **time_limit}
        done = self.fg("fsck", *where, *self.local, *words(exact))
        links = source.links or done["answer"].get("local_edges_verified")
        self.accepted(f"{label}-fsck", "exactly the bytes of the history", done, source, **counted, local_edges_verified=links)
        for name, limit, need in (("bytes", "--max-bytes", source.content), ("links", "--max-edges", links)):
            if name == "links":
                self.accepted(f"{label}-fsck-exact-links", "exactly the links of the history", self.fg("fsck", *where, *self.local, *words({**exact, limit: need})), source, **counted)
            self.refused(f"{label}-fsck-one-less-{name}", f"{limit} is one too small", self.fg("fsck", *where, *self.local, *words({**exact, limit: need - 1})), limit)
        self.accepted(
            f"{label}-scrub", "every page", self.fg("scrub", *where, *self.local, "--all", "--max-sweep-bytes", source.content, *words(time_limit)), source,
            objects_checked=source.objects, payload_bytes_accounted=source.content, finding_count=0, complete=True,
        )

        archive = self.area / f"{label}.fgb"
        same = {"objects": source.objects, "payload_bytes": source.content, "local_edges": links}
        large = {"--max-archive-bytes": MOST_BYTES, "--max-blob-bytes": 64 << 20, **many, **time_limit}
        if self.accepted(f"{label}-backup", "no option for links", self.fg("backup", "export", *where[:1], archive, *where[1:], *self.local, *words(large)), source, **same):
            digest = ["--trusted-local", "--expected-sha256", file_digest(archive)]
            self.accepted(f"{label}-backup-verify", "no option for links", self.fg("backup", "verify", archive, self.area / f"{label}-verified", *digest, "--verification-instance", 7, *words(large)), source, **same)
            self.accepted(f"{label}-backup-restore", "no option for links", self.fg("backup", "restore", archive, self.area / f"{label}-restored", *digest, "--destination-instance", 8, *words(large)), source, objects=source.objects, payload_bytes=source.content)

        parent = self.git("rev-parse", "main~1", cwd=source.path).decode().strip()
        added = len(self.git("rev-list", "--objects", "--no-object-names", "main", f"^{parent}", cwd=source.path).split())
        self.accepted(
            f"{label}-sync-export", "the last commit alone; no option for links",
            self.fg(
                "bundle", "sync-export", *where, self.area / f"{label}-last.bundle", "--streaming", *self.local, "--ref", "refs/heads/main", "--prerequisite", parent,
                *words({"--max-expanded-mib": wide["--max-expanded-mib"], **many, **time_limit}),
            ),
            source, object_count=added,
        )

        written = self.area / f"{label}-written.bundle"
        export = {key: value for key, value in wide.items() if key != "--max-input-mib"}
        good = self.accepted(
            f"{label}-export", "no option for links", self.fg("bundle", "export", *where, written, "--streaming", *self.local, "--max-output-mib", MOST_MIB, *words(export)), source,
            object_count=source.objects, total_object_bytes=source.content,
        )
        return written if good else None

    def bundle_checked(self, label: str, source: Source, wide: dict[str, int]) -> None:
        """`fg bundle verify` and `recover` on the bundle of stock Git, and stock Git on the result."""
        scratch, bare = self.area / f"{label}-scratch", self.area / f"{label}-recovered.git"
        scratch.mkdir(mode=0o700)
        private = ("--file-backed", "--scratch-dir", scratch, *words(wide))
        counted = {"object_count": source.objects}
        more = {"payload_bytes": source.content, **({"local_edges": source.links} if source.links else {})}
        self.accepted(f"{label}-verify", "no option for links", self.fg("bundle", "verify", source.bundle, *private), source, **counted, **more)
        if self.accepted(f"{label}-recover", "no option for links", self.fg("bundle", "recover", source.bundle, bare, "--trusted-local", "--head-ref", "refs/heads/main", *private), source, **counted):
            seen = len(self.git("rev-list", "--objects", "--no-object-names", "main", cwd=bare).split())
            self.git("fsck", "--connectivity-only", cwd=bare)
            self.check(f"{label}-recovered", "stock Git counts and connects the recovered objects", source.objects, seen)

    # -- the parts -----------------------------------------------------------------------

    def ceilings(self) -> None:
        source = self.generated("small", 3, 4)
        store, done = self.by_bundle("small-store", source.bundle, {})
        self.accepted("small-import", "no option", done, source, outcome="committed")
        where, scratch = (store, TENANT, REPOSITORY), self.area / "small-scratch"
        scratch.mkdir(mode=0o700)
        private = ("--file-backed", "--scratch-dir", scratch)
        sizes = {"--max-input-mib": MOST_MIB, "--max-expanded-mib": MOST_MIB, "--max-blob-mib": MOST_MIB, "--max-objects": 1_000_000, "--timeout-secs": DAY}
        number = iter(range(1000))

        def new(kind: str) -> Path:
            return self.area / f"small-{next(number)}.{kind}"

        commands: list[tuple[str, Any, dict[str, int]]] = [
            ("fsck", lambda: ("fsck", *where, *self.local), {"--max-bytes": MOST_BYTES, "--max-blob-bytes": MOST_BYTES, "--max-edges": MOST_LINKS, "--timeout-secs": DAY}),
            ("scrub", lambda: ("scrub", *where, *self.local, "--all"), {"--max-bytes": MOST_BYTES, "--max-object-bytes": MOST_BYTES, "--max-sweep-bytes": MOST_BYTES, "--timeout-secs": DAY}),
            ("import", lambda: ("import", *where, PRINCIPAL, "again", source.path, "--map", "refs/heads/main", "refs/heads/again", "absent"), {"--max-expanded-mib": MOST_MIB}),
            ("bundle import", lambda: ("bundle", "import", *where, source.bundle, *self.local, "--principal", PRINCIPAL, "--idempotency-key", "small-store", "--file-backed"), {**sizes, "--max-edges": MOST_LINKS}),
            ("bundle verify", lambda: ("bundle", "verify", source.bundle, *private), sizes),
            ("bundle recover", lambda: ("bundle", "recover", source.bundle, new("git"), "--trusted-local", "--head-ref", "refs/heads/main", *private), sizes),
            ("bundle export", lambda: ("bundle", "export", *where, new("bundle"), "--streaming", *self.local),
             {"--max-output-mib": MOST_MIB, "--max-expanded-mib": MOST_MIB, "--max-blob-mib": MOST_MIB, "--max-objects": 1_000_000, "--max-edges": MOST_LINKS, "--timeout-secs": DAY}),
        ]
        for name, command, options in commands:
            for option, most in options.items():
                # A small page of `scrub` must still hold the largest object that it may read.
                both = {"--max-bytes": MOST_BYTES} if option == "--max-object-bytes" else {}
                for value, expected in ((most, 0), (most + 1, 2)):
                    done = self.fg(*command(), option, value, *words(both))
                    done.pop("answer")
                    self.check(f"ceiling {name} {option}", str(value), expected, done["exit_code"], **done)

    def links(self) -> None:
        """More links than any limit allowed before: 4,000,000 for the ways in, 1,000,000 for the others."""
        wanted = self.args.links if self.name == "sha1" else self.args.links // 4
        commits = -(-wanted // FILES)
        source = self.generated("links", FILES, commits)
        self.check("links-generated", f"{FILES} files, {commits} commits", True, source.links is not None and source.links > wanted, repository=source.about)
        # The content needs an option of its own above 128 MiB; the links and the work for deltas have none.
        size = {"--max-expanded-mib": 1024}
        wide = {"--max-input-mib": 1024, **size, "--timeout-secs": self.args.seconds}
        served = {"--receive-max-input-mib": 1024, "--receive-max-expanded-mib": 4096}
        store, done = self.by_bundle("links-bundle", source.bundle, wide)
        good = self.accepted("links-bundle-import", f"options {wide}", done, source, outcome="committed")
        other, done = self.by_import("links-import", source, {**size, "--timeout-secs": self.args.seconds})
        if self.accepted("links-import", f"options {size}", done, source) and not good:
            store, good = other, True
        _, done = self.by_push("links-push", source, served)
        self.accepted("links-push", f"server options {served}", done, source)
        if good:
            written = self.read_back("links", store, source, {**wide, "--max-objects": 1_000_000})
            self.incremental(source, wide)
            if written:
                _, done = self.by_bundle("links-again", written, wide)
                self.accepted("links-import-of-the-export", f"options {wide}", done, source, outcome="committed")
        self.bundle_checked("links", source, wide)
        assert source.links is not None
        _, done = self.by_bundle("links-one-less", source.bundle, {**wide, "--max-edges": source.links - 1})
        self.refused("links-bundle-import-one-less", "--max-edges is one too small", done, "--max-edges")
        if self.args.old_fg:
            self.older(source, wide, served)

    def incremental(self, source: Source, wide: dict[str, int]) -> None:
        """A store with all but the last commit receives the bundle of the last one."""
        parent, tip = self.git("rev-parse", "main~1", "main", cwd=source.path).decode().split()
        self.git("update-ref", "refs/heads/before", parent, cwd=source.path)
        most = self.area / "links-before.bundle"
        self.git("bundle", "create", "-q", most, "before", cwd=source.path)
        store, done = self.by_bundle("links-before", most, wide)
        self.accepted("links-before-import", f"options {wide}", done, source, outcome="committed")
        last = self.area / "links-after.bundle"
        self.git("branch", "-f", "after", tip, cwd=source.path)
        self.git("bundle", "create", "-q", last, "after", "^before", cwd=source.path)
        command = (
            "bundle", "sync-import", store, TENANT, REPOSITORY, last, *self.local, "--principal", PRINCIPAL, "--idempotency-key", "last", "--allow-ref-updates",
            "--expect", "refs/heads/after=absent", "--file-backed", *words(wide),
        )
        if source.content > 128 << 20:
            self.refused("links-sync-import-default", "no option for the content of the existing history", self.fg(*command), "--max-original-mib")
        done = self.fg(*command, "--max-original-mib", wide["--max-expanded-mib"])
        self.accepted("links-sync-import", "the last commit alone; no option for links", done, source, outcome="committed")

    def older(self, source: Source, wide: dict[str, int], served: dict[str, int]) -> None:
        old, step = self.args.old_fg, "older-release"
        wide = {**wide, "--timeout-secs": min(wide["--timeout-secs"], 3600)}

        def fails(name: str, done: dict[str, Any]) -> None:
            done.pop("answer")
            self.check(f"{step}-{name}", "an older release refuses", True, done["exit_code"] != 0, **done)

        assert source.links is not None
        fails("bundle-import", self.by_bundle("older-bundle", source.bundle, wide, old)[1])
        scratch = self.area / "older-scratch"
        scratch.mkdir(mode=0o700)
        private = ("--file-backed", "--scratch-dir", scratch, *words(wide))
        fails("verify", self.fg("bundle", "verify", source.bundle, *private, binary=old))
        fails("recover", self.fg("bundle", "recover", source.bundle, self.area / "older.git", "--trusted-local", "--head-ref", "refs/heads/main", *private, binary=old))
        store, done = self.by_import("older-import", source, {"--max-expanded-mib": 1024}, old)
        if source.links > 4_000_000:
            fails("import", done)
            fails("push", self.by_push("older-push", source, served, old)[1])
            return
        # Fewer links: this release takes them in, and then cannot check or back them up.
        self.accepted(f"{step}-import", "an older release accepts fewer than 4,000,000 links", done, source)
        where = (store, TENANT, REPOSITORY)
        fails("fsck", self.fg("fsck", *where, *self.local, binary=old))
        fails("backup", self.fg("backup", "export", store, self.area / "older.fgb", TENANT, REPOSITORY, *self.local, binary=old))
        fails("export", self.fg("bundle", "export", *where, self.area / "older.bundle", "--streaming", *self.local, "--max-expanded-mib", 1024, binary=old))

    def history(self) -> None:
        repository, revision = self.args.history, self.args.history_revision
        tip = self.git("rev-parse", f"{revision}^{{commit}}", cwd=repository).decode().strip()
        path = self.area / "history.git"
        self.git("init", "-q", "--bare", "-b", "main", path)
        self.git("fetch", "-q", "--no-tags", repository, f"{tip}:refs/heads/main", cwd=path)
        source = self.source("history", path, None)
        need = -(-source.content >> 20)
        self.check("history-found", revision, True, source.objects > 0, repository=source.about, tip=tip)
        wide = {"--max-input-mib": 4096, "--max-expanded-mib": need, "--max-blob-mib": 64, "--max-objects": 1_000_000, "--timeout-secs": self.args.seconds}
        served = {"--receive-max-input-mib": 1024, "--receive-max-expanded-mib": 65536, "--receive-max-blob-mib": 64}
        _, done = self.by_push("history-push", source, served)
        self.accepted("history-push", f"server options {served}", done, source)
        store, done = self.by_bundle("history-bundle", source.bundle, wide)
        if self.accepted("history-bundle-import", f"options {wide}", done, source, outcome="committed"):
            written = self.read_back("history", store, source, wide)
            if written:
                again, done = self.by_bundle("history-again", written, {**wide, "--max-input-mib": MOST_MIB})
                if self.accepted("history-import-of-the-export", "the bundle that fg wrote, into an empty store", done, source, outcome="committed"):
                    done = self.fg("fsck", again, TENANT, REPOSITORY, *self.local, *words({"--max-bytes": source.content, "--max-blob-bytes": 64 << 20, "--max-objects": 1_000_000, "--timeout-secs": self.args.seconds}))
                    self.accepted("history-again-fsck", "the second store", done, source, objects_verified=source.objects, payload_bytes_verified=source.content)
        _, done = self.by_bundle("history-one-less", source.bundle, {**wide, "--max-expanded-mib": need - 1})
        self.refused("history-bundle-import-one-less", "--max-expanded-mib is one too small", done, "--max-expanded-mib")
        self.bundle_checked("history", source, wide)

    def everything(self) -> list[dict[str, Any]]:
        parts = [("ceilings", self.ceilings), ("links", self.links)] if self.args.links else [("ceilings", self.ceilings)]
        if self.args.history and self.name == "sha1":
            parts.append(("history", self.history))
        for name, part in parts:
            try:
                part()
            except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
                self.check(f"{name}-ran", "all cases", "no error", shown(f"{type(error).__name__}: {error}"))
        return self.rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--work", type=Path, required=True, help="a new folder; needs about 4 GiB without --history")
    parser.add_argument("--old-fg", help="an older release, which must refuse")
    parser.add_argument("--links", type=int, default=4_200_000, help="links of the generated SHA-1 repository; 0 leaves both out")
    parser.add_argument("--history", type=Path, help="a repository whose history is large")
    parser.add_argument("--history-revision", default="HEAD")
    parser.add_argument("--formats", default="sha1,sha256")
    parser.add_argument("--seconds", type=int, default=7200, help="the most time for one command")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--ndjson", type=Path)
    parser.add_argument("--git-sha", default="unknown")
    args = parser.parse_args()
    os.umask(0o077)
    args.fg = str(Path(args.fg).resolve())
    args.old_fg = str(Path(args.old_fg).resolve()) if args.old_fg else None
    args.history = args.history.resolve() if args.history else None
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, mode=0o700)
    rows = [row for name in args.formats.split(",") for row in Checks(args, name).everything()]
    failed = [row for row in rows if not row["ok"]]
    summary = {
        "schema": "frankengit.e2e.large_history_checks.v1", "beads": ["frankengit-p95tk", "frankengit-48u0z"], "git_sha": args.git_sha,
        "fg_sha256": file_digest(Path(args.fg)), "old_fg_sha256": file_digest(Path(args.old_fg)) if args.old_fg else None,
        "history": {"revision": args.history_revision} if args.history else "not run",
        "checks": len(rows), "failed": [f"{row['object_format']} {row['step']}" for row in failed],
        "seconds_and_memory_mib": {
            f"{row['object_format']} {row['step']}": [round(row["elapsed_ms"] / 1000, 1), row["peak_memory_kib"] >> 10]
            for row in rows if row["step"].startswith(("links", "history")) and "elapsed_ms" in row
        },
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
