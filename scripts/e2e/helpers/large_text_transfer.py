#!/usr/bin/env python3
"""A size option admits every file of that size, whatever it holds (frankengit-j0cs5).

Two files, in SHA-1 and SHA-256: 90 MiB of base64 text, which takes about seven
decompression steps for each byte, and 600 MiB of random bytes, which Git stores
uncompressed. Each goes into fg by a push over HTTP and by `fg bundle import`.

  default      without options both ways refuse, and the message names an option.
  push         a server whose options allow the size accepts the push.
  import       `fg bundle import` accepts it with --max-blob-mib set to exactly the
               size of the file, and `fg bundle verify` accepts the same bundle.
  clone        stock Git clones both stores; the file has the same SHA-256.
  older        an older release (--old-fg) refuses both ways with the same options.

Every row of the NDJSON file has the file's size and kind, the options, the exit
status, what was said, the time, and the most memory that fg allocated.
"""

from __future__ import annotations

import argparse
import base64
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
MIB = 1 << 20
TEXT_MIB = 90
WIDE_SERVER = {
    "--receive-max-input-mib": 1024, "--receive-max-expanded-mib": 4096, "--receive-max-blob-mib": 1024,
    "--pack-max-expanded-mib": 4096, "--pack-max-blob-mib": 1024,
}


def write_content(path: Path, kind: str, size: int) -> str:
    """Random bytes, or their base64 text. Returns the SHA-256 of the file."""
    digest, left = hashlib.sha256(), size
    with path.open("wb") as file:
        while left:
            piece = os.urandom(3 * MIB // 4)
            piece = (base64.b64encode(piece) if kind == "base64" else piece)[:left]
            file.write(piece)
            digest.update(piece)
            left -= len(piece)
    return digest.hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def shown(text: str) -> str:
    return re.sub(r"[0-9a-f]{32}(?![0-9a-f])", "<id>", " ".join(text.split()))[-700:]


class Watched:
    """A process and the most anonymous memory that it was seen to hold."""

    def __init__(self, words: list[str], **options: Any) -> None:
        self.process = subprocess.Popen(words, **options)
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


class Checks:
    def __init__(self, args: argparse.Namespace, name: str) -> None:
        self.args, self.name = args, name
        self.area = args.work / name
        self.area.mkdir(mode=0o700)
        self.rows: list[dict[str, Any]] = []
        self.env = {
            **{key: value for key, value in os.environ.items() if key.startswith(("GIT_EXEC_PATH", "GIT_TEMPLATE_DIR", "GIT_HTTP_USER_AGENT"))},
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.area), "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.invalid", "GIT_AUTHOR_DATE": "1700000000 +0000",
            "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.invalid", "GIT_COMMITTER_DATE": "1700000000 +0000",
        }

    def check(self, step: str, given: str, expected: Any, actual: Any, **more: Any) -> None:
        row = {"step": step, "object_format": self.name, "input": given, "expected": expected, "actual": actual, "ok": expected == actual, "git_sha": self.args.git_sha, **more}
        self.rows.append(row)
        print(json.dumps(row), flush=True)

    def fg(self, binary: str, *words: Any) -> dict[str, Any]:
        begun = time.monotonic()
        with (self.area / "out.txt").open("wb") as out, (self.area / "err.txt").open("wb") as errors:
            child = Watched([binary, *map(str, words)], stdout=out, stderr=errors, env=self.env)
            code = child.process.wait(self.args.seconds)
        said = (self.area / "err.txt").read_text(errors="replace") + (self.area / "out.txt").read_text(errors="replace")
        return {"exit_code": code, "said": shown(said), "elapsed_ms": round((time.monotonic() - begun) * 1000), "peak_memory_kib": child.peak_kib}

    def git(self, *words: Any, cwd: Path | None = None, auth: bool = False) -> dict[str, Any]:
        begun = time.monotonic()
        header = ["-c", f"http.extraHeader=Authorization: Bearer {TOKEN}"] if auth else []
        done = subprocess.run(
            [self.args.git_oracle, *header, *map(str, words)], cwd=cwd or self.area, env=self.env, capture_output=True, timeout=self.args.seconds, check=False,
        )
        return {"exit_code": done.returncode, "said": shown((done.stdout + done.stderr).decode(errors="replace")), "elapsed_ms": round((time.monotonic() - begun) * 1000)}

    def must(self, done: dict[str, Any], what: str) -> None:
        if done["exit_code"] != 0:
            raise RuntimeError(f"{what}: exit {done['exit_code']}: {done['said']}")

    def new_store(self, binary: str, label: str) -> Path:
        store = self.area / label
        self.must(self.fg(binary, "init", store, TENANT, REPOSITORY, self.name), f"init {label}")
        return store

    # -- the two ways into fg, and the way out ----------------------------------

    def served(self, binary: str, store: Path, options: dict[str, int], client: Any) -> tuple[dict[str, Any], int, int]:
        """Runs `client(url)` beside a server. Its result, the server's exit status and memory."""
        token = self.area / "token"
        token.write_text(TOKEN)
        token.chmod(0o600)
        number = len(list(self.area.glob("stop-*")))
        stop = self.area / f"stop-{number}"
        with (self.area / f"server-{number}.txt").open("wb") as errors:
            server = Watched(
                [
                    binary, "serve-http", str(store), TENANT, REPOSITORY, "127.0.0.1:0", "--trusted-local", "--token-file", str(token),
                    "--principal", PRINCIPAL, "--allow-receive", "--continuous", "--stop-file", str(stop),
                    *(str(word) for pair in options.items() for word in pair),
                ],
                stdout=subprocess.PIPE, stderr=errors, text=True, env=self.env,
            )
            try:
                assert server.process.stdout is not None
                ready = server.process.stdout.readline()
                if not ready.startswith("{"):
                    raise RuntimeError(f"fg serve-http did not start: {shown((self.area / f'server-{number}.txt').read_text(errors='replace'))}")
                result = client(json.loads(ready)["url"])
            finally:
                stop.write_text("stop\n")
                try:
                    code = server.process.wait(60)
                except subprocess.TimeoutExpired:
                    server.process.kill()
                    code = server.process.wait(10)
        return result, code, server.peak_kib

    def push(self, binary: str, label: str, source: Path, options: dict[str, int]) -> tuple[Path, dict[str, Any]]:
        store = self.new_store(binary, label)
        done, code, peak = self.served(binary, store, options, lambda url: self.git("push", url, "main", cwd=source, auth=True))
        return store, {**done, "server_exit": code, "peak_memory_kib": peak}

    def imported(self, binary: str, label: str, bundle: Path, options: dict[str, int]) -> tuple[Path, dict[str, Any]]:
        store = self.new_store(binary, label)
        return store, self.fg(
            binary, "bundle", "import", store, TENANT, REPOSITORY, bundle, "--trusted-local", "--object-format", self.name, "--principal", PRINCIPAL,
            "--idempotency-key", label, "--file-backed", *(word for pair in options.items() for word in pair),
        )

    def cloned(self, step: str, store: Path, digest: str) -> None:
        clone = self.area / f"clone-{store.name}"
        done, _, peak = self.served(self.args.fg, store, WIDE_SERVER, lambda url: self.git("clone", "-q", "--no-checkout", url, clone, auth=True))
        same = None
        if done["exit_code"] == 0:
            self.git("checkout", "-q", "main", cwd=clone)
            same = file_digest(clone / "file") == digest
        self.check(step, "stock Git clones the store", [0, True], [done["exit_code"], same], **{**done, "peak_memory_kib": peak})

    # -- one file ----------------------------------------------------------------

    def file(self, kind: str, mib: int) -> None:
        label = f"{kind}-{mib}"
        source = self.area / f"source-{label}"
        self.must(self.git("init", "-q", "-b", "main", f"--object-format={self.name}", source), "git init")
        digest = write_content(source / "file", kind, mib * MIB)
        self.must(self.git("add", "file", cwd=source), "git add")
        self.must(self.git("commit", "-q", "-m", label, cwd=source), "git commit")
        bundle = self.area / f"{label}.bundle"
        self.must(self.git("bundle", "create", "-q", bundle, "main", cwd=source), "git bundle")
        about = {"kind": kind, "mib": mib, "packed_bytes": bundle.stat().st_size}
        exact = {"--max-blob-mib": mib, **({"--max-input-mib": 1024, "--max-expanded-mib": 1024} if mib > 120 else {})}

        _, done = self.push(self.args.fg, f"{label}-push-default", source, {})
        self.check(f"{label}-push-default", "no option", [True, True], [done["exit_code"] != 0, "--receive-max-" in done["said"]], **about, **done)
        _, done = self.imported(self.args.fg, f"{label}-import-default", bundle, {})
        self.check(
            f"{label}-import-default", "no option", [2, True, False],
            [done["exit_code"], bool(re.search(r"--max-(blob|input)-mib|byte limit", done["said"])), "ObjectSizeLimit" in done["said"]], **about, **done,
        )

        if self.args.old_fg:
            _, done = self.push(self.args.old_fg, f"{label}-push-older", source, WIDE_SERVER)
            self.check(f"{label}-push-older", f"older release, server options {WIDE_SERVER}", True, done["exit_code"] != 0, **about, **done)
            _, done = self.imported(self.args.old_fg, f"{label}-import-older", bundle, exact)
            self.check(f"{label}-import-older", f"older release, options {exact}", 2, done["exit_code"], **about, **done)

        store, done = self.push(self.args.fg, f"{label}-push", source, WIDE_SERVER)
        self.check(f"{label}-push", f"server options {WIDE_SERVER}", [0, 0], [done["exit_code"], done["server_exit"]], **about, **done)
        if done["exit_code"] == 0:
            self.cloned(f"{label}-push-clone", store, digest)
        store, done = self.imported(self.args.fg, f"{label}-import", bundle, exact)
        self.check(f"{label}-import", f"options {exact}", 0, done["exit_code"], **about, **done)
        if done["exit_code"] == 0:
            self.cloned(f"{label}-import-clone", store, digest)
        scratch = self.area / f"{label}-scratch"
        scratch.mkdir(mode=0o700)
        done = self.fg(self.args.fg, "bundle", "verify", bundle, "--file-backed", "--scratch-dir", scratch, *(word for pair in exact.items() for word in pair))
        self.check(f"{label}-verify", f"options {exact}", 0, done["exit_code"], **about, **done)

    def everything(self) -> list[dict[str, Any]]:
        files = [("base64", TEXT_MIB)] + ([("random", self.args.large_mib)] if self.args.large_mib else [])
        for kind, mib in files:
            try:
                self.file(kind, mib)
            except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
                self.check(f"{kind}-{mib}-ran", "all cases", "no error", shown(f"{type(error).__name__}: {error}"))
        return self.rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--work", type=Path, required=True, help="a new folder; needs about 9 GiB with the large file")
    parser.add_argument("--old-fg", help="an older release, which must refuse")
    parser.add_argument("--large-mib", type=int, default=600, help="size of the random file; 0 leaves it out")
    parser.add_argument("--seconds", type=int, default=600, help="the most time for one command")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--ndjson", type=Path)
    parser.add_argument("--git-sha", default="unknown")
    args = parser.parse_args()
    os.umask(0o077)
    args.fg = str(Path(args.fg).resolve())
    args.old_fg = str(Path(args.old_fg).resolve()) if args.old_fg else None
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, mode=0o700)
    rows = [row for name in ("sha1", "sha256") for row in Checks(args, name).everything()]
    failed = [row for row in rows if not row["ok"]]
    summary = {
        "schema": "frankengit.e2e.large_text_transfer.v1", "bead": "frankengit-j0cs5", "git_sha": args.git_sha, "fg_sha256": file_digest(Path(args.fg)),
        "old_fg_sha256": file_digest(Path(args.old_fg)) if args.old_fg else None, "large_mib": args.large_mib,
        "checks": len(rows), "failed": [f"{row['object_format']} {row['step']}" for row in failed],
        "push_ms_and_memory_kib": {f"{row['object_format']} {row['step']}": [row["elapsed_ms"], row["peak_memory_kib"]] for row in rows if row["step"].endswith("-push")},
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
