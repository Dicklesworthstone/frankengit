#!/usr/bin/env python3
"""Two fetches that succeeded with a wrong result, compared with stock Git's own server.

1. `git fetch --deepen=N` when the client has no reachable shallow boundary
   (frankengit-deepen-hides-history-kv3ag). It must change nothing.
2. Automatic tag following over protocol 0 and 1 when tag names extend each
   other, such as v1 and v1.0 (frankengit-peeled-tag-order-nmozk). The pinned
   Git runs this case as well, over git:// inside the repository's sandbox,
   whose closed list of commands offers no HTTP server.

Every case runs the same stock client commands against a real `fg` and against
stock `git http-backend` with the same history, then compares exit code, refs,
commit count, shallow list and object ids. Git 2.54.0 has fault 1 as a server,
so an older or equal Git is not a reference for it; those runs compare with the
same fetch without `--deepen` instead and say so in the log.

Each object format and each of the two parts runs in a lane of its own, in
parallel, with its own repositories and servers.
The log holds no credential and no repository id.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

TENANT, REPOSITORY, PRINCIPAL = "11" * 16, "22" * 16, "33" * 16
FIRST_FIXED_GIT = (2, 55)
PREFIXED = ["v1", "v1-rc1", "v1.0", "v1.0.1", "v2.0", "v2/x"]
UNRELATED = ["a1", "b1"]
MANY_TAGS = 2000
PROTOCOLS = ("0", "1", "2")


class StockHandler(http.server.BaseHTTPRequestHandler):
    """Stock Git's HTTP server, so both sides see the same client transport."""

    protocol_version = "HTTP/1.1"
    root = ""

    def log_message(self, *_: Any) -> None:
        pass

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))
        out = b""
        while size := int(self.rfile.readline().split(b";")[0], 16):
            out += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return out

    def _serve(self) -> None:
        body = self._body()
        path, _, query = self.path.partition("?")
        env = {
            "PATH": os.environ["PATH"],
            "HOME": self.root,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_PROJECT_ROOT": self.root,
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REQUEST_METHOD": self.command,
            "REMOTE_ADDR": "127.0.0.1",
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
            "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
        }
        run = subprocess.run(["git", "http-backend"], input=body, capture_output=True, env=env, check=False)
        head, _, payload = run.stdout.partition(b"\r\n\r\n")
        fields = [line.partition(": ")[::2] for line in head.decode("latin1").split("\r\n") if line]
        status = next((int(value.split()[0]) for name, value in fields if name.lower() == "status"), 200)
        self.send_response(status)
        for name, value in fields:
            if name.lower() != "status":
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _serve  # noqa: N815


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class Lane:
    """One part of the suite in one object format, with its own source history."""

    def __init__(self, fg: str, work: Path, object_format: str, part: str, git_version: tuple[int, ...], oracle: str, pin: str) -> None:
        self.fg, self.format, self.part, self.git_version = fg, object_format, part, git_version
        self.oracle, self.pin = oracle, pin
        self.work = work / f"{object_format}-{part}"
        self.work.mkdir(parents=True)
        self.records: list[dict[str, Any]] = []
        self.clients = 0
        token = secrets.token_hex(32)
        self.token_digest = hashlib.sha256(token.encode()).hexdigest()
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.work),
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {token}",
        }
        for role in ("AUTHOR", "COMMITTER"):
            self.env |= {f"GIT_{role}_NAME": "t", f"GIT_{role}_EMAIL": "t@example.invalid", f"GIT_{role}_DATE": "1700000000 +0000"}
        self.source = self.work / "source"

    def git(self, cwd: Path, *args: str, ok: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        run = subprocess.run(["git", "-C", str(cwd), *args], env=self.env, capture_output=True, text=True, input=stdin, timeout=120, check=False)
        if ok and run.returncode:
            raise RuntimeError(f"git {args[0]} failed: {run.stderr[-400:]}")
        return run

    # -- servers -----------------------------------------------------------------------------

    @contextlib.contextmanager
    def servers(self, name: str) -> Iterator[dict[str, str]]:
        """Fresh stock and fg repositories, both reached over HTTP under remote names."""
        stock_root = self.work / name / "stock"
        stock_root.mkdir(parents=True)
        self.git(stock_root, "init", "-q", "--bare", "-b", "main", f"--object-format={self.format}", "r.git")
        for key in ("http.receivepack", "uploadpack.allowReachableSHA1InWant"):
            self.git(stock_root / "r.git", "config", key, "true")
        handler = type("Handler", (StockHandler,), {"root": str(stock_root)})
        stock = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        stock.daemon_threads = True
        threading.Thread(target=stock.serve_forever, daemon=True).start()

        store = self.work / name / "node"
        scope = (str(store), TENANT, REPOSITORY)
        subprocess.run([self.fg, "init", *scope, self.format, "--initial-branch", "main"], check=True, capture_output=True)
        header = subprocess.run(
            [self.fg, "serve-http", *scope, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
            check=True, capture_output=True, text=True,
        ).stdout.split()
        credentials = self.work / name / "credentials"
        credentials.touch(0o600)
        credentials.write_text(f"frankengit-http-credentials-v1 {' '.join(header[1:4])}\n{self.token_digest} {PRINCIPAL} read,receive\n")
        port, stop, log = free_port(), self.work / name / "stop", self.work / name / "fg.log"
        with log.open("w") as sink:
            server = subprocess.Popen(
                [self.fg, "serve-http", *scope, f"127.0.0.1:{port}", "--trusted-local", "--credentials-file", str(credentials),
                 "--allow-receive", "--max-in-flight", "8", "--continuous", "--stop-file", str(stop), "--session-timeout-secs", "120"],
                stdout=sink, stderr=subprocess.STDOUT,
            )
        try:
            deadline = time.monotonic() + 40
            while "listening" not in log.read_text():
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"fg serve-http did not start: {log.read_text()[-400:]}")
                time.sleep(0.05)
            yield {"stock": f"http://127.0.0.1:{stock.server_address[1]}/r.git", "fg": f"http://127.0.0.1:{port}/{REPOSITORY}.git"}
        finally:
            stop.touch()
            try:
                server.wait(30)
            except subprocess.TimeoutExpired:
                server.terminate()
                server.wait(10)
            stock.shutdown()

    @contextlib.contextmanager
    def git_daemon(self, name: str) -> Iterator[str]:
        """The same fg store over git://, which SSH sessions share their code with."""
        port, log = free_port(), self.work / name / "daemon.log"
        with log.open("w") as sink:
            server = subprocess.Popen(
                [self.fg, "serve", str(self.work / name / "node"), TENANT, REPOSITORY, f"127.0.0.1:{port}", "--max-sessions", "200", "--max-in-flight", "2"],
                stdout=sink, stderr=subprocess.STDOUT,
            )
        try:
            deadline = time.monotonic() + 40
            while True:
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"fg serve did not start: {log.read_text()[-400:]}")
                time.sleep(0.05)
            yield f"git://127.0.0.1:{port}/{REPOSITORY}.git"
        finally:
            server.terminate()
            server.wait(30)

    # -- observations ------------------------------------------------------------------------

    def state(self, clone: Path) -> dict[str, Any]:
        marker = clone / ".git/shallow"
        objects = self.git(clone, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").stdout.split()
        return {
            "commits": int(self.git(clone, "rev-list", "--count", "origin/main").stdout),
            "shallow": sorted(marker.read_text().split()) if marker.exists() else [],
            "refs": self.git(clone, "for-each-ref", "--format=%(objectname) %(refname)").stdout.split("\n")[:-1],
            "objects": sorted(objects),
            "fsck": self.git(clone, "fsck", "--connectivity-only", "--no-dangling", ok=False).returncode,
        }

    def clone(self, url: str, *args: str) -> Path:
        self.clients += 1
        target = self.work / f"client-{self.clients}"
        self.git(self.work, "clone", "-q", *args, url, str(target))
        return target

    def record(self, case: str, protocol: str, transport: str, step: str, expected: Any, actual: Any, started: float, reference: str) -> None:
        def brief(value: Any) -> Any:
            if not isinstance(value, dict):
                return value
            return {key: len(item) if key in ("objects", "refs", "shallow") else item for key, item in value.items()}

        self.records.append({
            "object_format": self.format, "protocol": protocol, "transport": transport, "case": case, "command": step, "reference": reference,
            "expected": brief(expected), "actual": brief(actual), "result": "pass" if expected == actual else "fail",
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        })

    def fetch(self, clone: Path, protocol: str, *args: str) -> int:
        return self.git(clone, "-c", f"protocol.version={protocol}", "fetch", "-q", *args, ok=False).returncode

    # -- cases -------------------------------------------------------------------------------

    def run(self) -> None:
        self.git(self.work, "init", "-q", "-b", "main", f"--object-format={self.format}", str(self.source))
        for number in range(6):
            (self.source / "file").write_text(f"{number}\n")
            self.git(self.source, "add", "file")
            self.git(self.source, "commit", "-q", "-m", str(number))
        if self.part == "deepen":
            self.deepen()
        else:
            self.tags()

    def deepen(self) -> None:
        with self.servers("deepen") as urls:
            for url in urls.values():
                self.git(self.source, "push", "-q", url, "main")
            for protocol in PROTOCOLS:
                self.deepen_cases(urls, protocol, "http")
        with self.git_daemon("deepen") as url:
            for protocol in PROTOCOLS:
                self.deepen_cases({"stock": str(self.work / "deepen/stock/r.git"), "fg": url}, protocol, "git")

    def deepen_cases(self, urls: dict[str, str], protocol: str, transport: str) -> None:
        trusted = self.git_version >= FIRST_FIXED_GIT
        cases = {
            "complete clone": ["--deepen=1", "--deepen=3", "--deepen=1000"],
            "complete clone, two commits behind": ["--deepen=1"],
            "only an unknown shallow id": ["--deepen=1"],
            "twin: depth 1, deepened three times": ["--deepen=1"] * 3,
            "twin: depth 1, unshallow": ["--unshallow"],
            "twin: absolute depth": ["--depth=2"],
        }
        for case, steps in cases.items():
            no_boundary = not case.startswith("twin")
            clones = {side: self.clone(url if "://" in url else f"file://{url}", *(["--depth=1"] if "depth 1" in case else [])) for side, url in urls.items()}
            for clone in clones.values():
                if "behind" in case:
                    self.git(clone, "reset", "-q", "--hard", "HEAD~2")
                    self.git(clone, "update-ref", "refs/remotes/origin/main", "HEAD")
                    # Without this the client already owns the two commits it should receive.
                    self.git(clone, "reflog", "expire", "--expire=now", "--all")
                    self.git(clone, "gc", "-q", "--prune=now")
                if "unknown" in case:
                    tree = self.git(clone, "rev-parse", "HEAD^{tree}").stdout.strip()
                    foreign = self.git(clone, "commit-tree", "-m", "foreign", tree).stdout.strip()
                    self.git(clone, "update-ref", "refs/keep/foreign", foreign)
                    (clone / ".git/shallow").write_text(foreign + "\n")
            for step in steps:
                started = time.monotonic()
                # Git 2.54.0 and older are no reference here, see the module text.
                plain = no_boundary and not trusted
                expected = (self.fetch(clones["stock"], protocol, *([] if plain else [step]), "origin"), self.state(clones["stock"]))
                actual = (self.fetch(clones["fg"], protocol, step, "origin"), self.state(clones["fg"]))
                self.record(case, protocol, transport, step, dict(expected[1], exit=expected[0]), dict(actual[1], exit=actual[0]), started,
                            "stock server, same fetch without --deepen" if plain else "stock server")
                if no_boundary:
                    whole = {"commits": actual[1]["commits"], "exit": actual[0]}
                    self.record(case + ": history stays whole", protocol, transport, step, {"commits": 6, "exit": 0}, whole, started, "constant")

    def tags(self) -> None:
        for family, names in (("prefixed", PREFIXED), ("unrelated", UNRELATED)):
            with self.servers(f"tags-{family}") as urls:
                for url in urls.values():
                    self.git(self.source, "push", "-q", url, "main", "main~2:refs/heads/older")
                pinned = self.pinned_clones(f"tags-{family}")
                before = {(protocol, side): self.clone(url) for protocol in PROTOCOLS for side, url in urls.items()}
                for name in names:
                    self.git(self.source, "tag", "-a", "-m", name, name, "main~2" if name == "v1.0.1" else "main")
                for url in urls.values():
                    self.git(self.source, "push", "-q", url, *[f"refs/tags/{name}" for name in names])
                for protocol in PROTOCOLS:
                    self.tag_cases(f"{family} tag names", names, urls, protocol, {side: before[protocol, side] for side in urls})
                self.pinned_fetches(f"{family} tag names", f"tags-{family}", names, pinned)
                if family == "prefixed":
                    self.many_tags(urls)
                self.git(self.source, "tag", "-d", *names)

    def pinned_git(self, *args: str) -> subprocess.CompletedProcess[str]:
        command, *rest = args
        return subprocess.run([self.oracle, command, self.pin, *rest], capture_output=True, text=True, timeout=120, check=False)

    def pinned_clones(self, name: str) -> Path:
        """One clone per protocol by the pinned client, made before any tag exists."""
        made = self.pinned_git("create-run", f"fetch-edge-{self.format}-{name}")
        if made.returncode:
            raise RuntimeError(f"pinned Git is unavailable: {made.stderr[-400:]}")
        run = Path(made.stdout.strip())
        with self.git_daemon(name) as url:
            endpoint = url.split("/")[2]
            for protocol in PROTOCOLS:
                clone = self.pinned_git("clone-loopback", str(run), f"clone-{protocol}", endpoint, f"/{REPOSITORY}.git", f"client-{protocol}")
                if clone.returncode:
                    raise RuntimeError(f"pinned clone failed: {clone.stderr[-400:]}")
        return run

    def pinned_fetches(self, case: str, name: str, names: list[str], run: Path) -> None:
        with self.git_daemon(name) as url:
            endpoint = url.split("/")[2]
            for protocol in PROTOCOLS:
                started = time.monotonic()
                clone = run / "work" / f"client-{protocol}"
                code = self.pinned_git("fetch-loopback", str(run), f"fetch-{protocol}", endpoint, f"/{REPOSITORY}.git", f"client-{protocol}",
                                       f"v{protocol}", "refs/heads/*:refs/remotes/origin/*", "follow-tags").returncode
                tags = self.git(clone, "for-each-ref", "--format=%(refname:strip=2)", "refs/tags").stdout.split()
                self.record(case, protocol, "git", f"{self.pin}: fetch: tags that arrived", {"exit": 0, "tags": sorted(names)},
                            {"exit": code, "tags": sorted(tags)}, started, "constant")

    def tag_cases(self, case: str, names: list[str], urls: dict[str, str], protocol: str, clones: dict[str, Path]) -> None:
        version = ("-c", f"protocol.version={protocol}")
        started = time.monotonic()
        listing = {side: self.git(self.work, *version, "ls-remote", url).stdout for side, url in urls.items()}
        self.record(case, protocol, "http", "ls-remote, line by line", listing["stock"], listing["fg"], started, "stock server")
        started = time.monotonic()
        result = {side: dict(exit=self.fetch(clone, protocol, "origin"), **self.state(clone)) for side, clone in clones.items()}
        self.record(case, protocol, "http", "fetch", result["stock"], result["fg"], started, "stock server")
        received = sorted(ref.split("refs/tags/")[1] for ref in result["fg"]["refs"] if "refs/tags/" in ref)
        self.record(case, protocol, "http", "fetch: tags that arrived", sorted(names), received, started, "constant")
        for excluded in ("older", names[0], names[-1]):
            started = time.monotonic()
            result = {}
            for side, url in urls.items():
                self.clients += 1
                target = self.work / f"client-{self.clients}"
                run = self.git(self.work, *version, "clone", "-q", f"--shallow-exclude={excluded}", "--single-branch", url, str(target), ok=False)
                result[side] = dict(exit=run.returncode, **(self.state(target) if run.returncode == 0 else {}))
            self.record(case, protocol, "http", f"clone --shallow-exclude={excluded}", result["stock"], result["fg"], started, "stock server")

    def many_tags(self, urls: dict[str, str]) -> None:
        """A tag by name and the commit it points at, among 2,000 names that extend each other."""
        names = [f"r{number // 10}{'' if number % 10 == 0 else f'.{number % 10}'}" for number in range(MANY_TAGS)]
        commit = self.git(self.source, "rev-parse", "main~1").stdout.strip()
        lines = "".join(
            f"tag refs/tags/{name}\nfrom {commit}\ntagger t <t@example.invalid> 1700000000 +0000\ndata {len(name)}\n{name}\n".replace("tag refs/tags/", "tag ")
            for name in names
        )
        self.git(self.source, "fast-import", "--quiet", stdin=lines)
        for url in urls.values():
            self.git(self.source, "push", "-q", url, "refs/tags/r*:refs/tags/r*")
        for protocol in PROTOCOLS:
            for wanted in ("refs/tags/r7:refs/tags/r7", f"{commit}:refs/heads/peeled"):
                started = time.monotonic()
                result = {}
                for side, url in urls.items():
                    self.clients += 1
                    target = self.work / f"client-{self.clients}"
                    self.git(self.work, "init", "-q", f"--object-format={self.format}", str(target))
                    code = self.git(target, "-c", f"protocol.version={protocol}", "fetch", "-q", "--no-tags", url, wanted, ok=False).returncode
                    result[side] = {"exit": code, "refs": self.git(target, "for-each-ref", "--format=%(objectname) %(refname)").stdout.split("\n")[:-1]}
                step = "fetch a tag by name" if "r7" in wanted else "fetch the commit behind a tag by id"
                self.record(f"{MANY_TAGS} more tags", protocol, "http", step, result["stock"], result["fg"], started, "stock server")
        self.git(self.source, "tag", "-d", *names)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--ndjson", required=True, type=Path)
    parser.add_argument("--source-sha", default="unknown")
    parser.add_argument("--oracle", required=True, help="scripts/e2e/oracle/oracle.sh")
    parser.add_argument("--pin", default="git-2.54.0")
    args = parser.parse_args()
    text = subprocess.run(["git", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    version = tuple(int(part) for part in re.findall(r"\d+", text)[:2])
    with Path(args.fg).open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    lanes = [Lane(args.fg, args.work, object_format, part, version, args.oracle, args.pin) for object_format in ("sha1", "sha256") for part in ("deepen", "tags")]

    def guarded(lane: Lane) -> str | None:
        try:
            lane.run()
        except Exception as error:  # noqa: BLE001 - reported as a failed lane, never dropped
            return f"{lane.format} {lane.part}: {type(error).__name__}: {error}"
        return None

    with ThreadPoolExecutor(len(lanes)) as pool:
        broken = [problem for problem in pool.map(guarded, lanes) if problem]
    records = [dict(record, git=text, fg_sha256=digest, source_sha=args.source_sha) for lane in lanes for record in lane.records]
    args.ndjson.write_text("".join(json.dumps(record, sort_keys=True) + "\n" for record in records))
    failed = [record for record in records if record["result"] != "pass"]
    for record in failed:
        print(f"DIFFERENT {record['object_format']} protocol {record['protocol']} {record['transport']}: {record['case']}: {record['command']}\n"
              f"  expected {json.dumps(record['expected'])[:600]}\n  actual   {json.dumps(record['actual'])[:600]}")
    for problem in broken:
        print(f"LANE STOPPED {problem}")
    print(f"comparisons={len(records)} different={len(failed)} stopped_lanes={len(broken)}")
    return 1 if failed or broken else 0


if __name__ == "__main__":
    sys.exit(main())
