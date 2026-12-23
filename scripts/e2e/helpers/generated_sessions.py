#!/usr/bin/env python3
"""Random Git sessions against a real `fg` and against stock Git, side by side.

A session is a list of steps. A step is a name and three integers, and every
integer is read modulo what exists at that moment (branches, tags, commits,
files). Any step can therefore be removed and the rest still means something,
which is what makes shrinking work.

After each command that reaches a server, both sides must agree on: success or
failure, each pushed ref's status, `ls-remote --symref`, and after a clone or
fetch the refs, HEAD, the shallow list, every object id and `git fsck`. Reason
texts in parentheses are not compared. After a difference the reference takes
over fg's refs and the session goes on, so that a common difference cannot hide
a rare one.

After a `hide` step both servers have the same rules for hidden refs. Pushes go
to stock Git with those rules. Reads are compared with a stock repository that
does not have the hidden refs at all, because an answer to someone who may not
see a ref must be the answer of a server without it. In addition everything fg
sends is searched for the names and object ids that only hidden refs have.

Two kinds of step have no counterpart in the reference and are checked against
a rule instead: `race` (two clients push to one ref at the same moment) and
`cutpush` (the server is killed during a push).

Subcommands
  campaign  many generated sessions in shards, then the summary and, for every
            unexpected kind of difference, a shrunk session on one line
  regress   the sessions of generated_sessions_regressions.tsv
  replay    one session: replay <object format> <transport> '<json steps>'
  history   several clients and random kills; checks that every branch history
            is linearizable

Exit codes: 0 no unexpected difference, 1 a difference, 2 the harness itself
failed or reached its storage limit. The logs hold no credential and no
repository id.
"""

from __future__ import annotations

import argparse
import base64
import collections
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import dataclasses
import hashlib
import http.server
import itertools
import json
import math
import os
from pathlib import Path
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_edge_differential import FIRST_FIXED_GIT, StockHandler  # noqa: E402

TENANT, REPOSITORY, PRINCIPAL = "11" * 16, "22" * 16, "33" * 16
FORMATS = ("sha1", "sha256")
TIMED_OUT = 124
TRANSPORTS = ("http", "ssh", "git")
SIDES = ("stock", "fg")
START = 1_700_000_000
INTENDED = Path(__file__).with_name("generated_sessions_intended.tsv")
UNREACHED = "a commit that no ref reaches"
REGRESSIONS = Path(__file__).with_name("generated_sessions_regressions.tsv")
Step = tuple[str, int, int, int]

FILES = ["a.txt", "b.txt", "dir/a.txt", "dir/b.txt", "dir/sub/c.txt", "ü ñ.txt", "with space.md", "-dash", "dir.x", "dir-x/z",
         "UPPER.TXT", "upper.txt", 'q"uote.txt', "tab\there"]
BRANCHES = ["main", "dev", "feat/one", "feat/two", "feat", "release-1.0", "ünï", "a.b", "v1"]
TAGS = ["v1", "v1.0", "rel/2026", "t-1", "ünï-tag"]
OTHER_REFS = ["refs/changes/01/1/1", "refs/notes/commits", "refs/meta/config", "refs/for/x", "refs/pull/7/head", "refs/x/y", "refs/x/y/z"]
FILTERS = ["blob:none", "tree:0", "blob:limit=1k", "tree:1", "object:type=commit"]


class Difference(Exception):
    """The two sides disagree, or fg broke a rule."""

    def __init__(self, what: str, expected: Any, actual: Any) -> None:
        super().__init__(what)
        self.what, self.expected, self.actual = what, expected, actual

    def kind(self) -> str:
        """A name that is the same for the same fault in different sessions."""
        last = self.actual[-1] if isinstance(self.actual, (list, tuple)) and self.actual else self.actual
        text = re.sub(r"\s+", " ", str(sorted(last) if isinstance(last, dict) else last))
        codes = re.findall(r"HTTP \d+|\w+_\w+(?:_\w+)*|remote rejected|unexpected disconnect|not our ref|timed out|did not send|bad pack|refus\w+", text)
        return f"{self.what} | {', '.join(dict.fromkeys(codes)) or text[:110]}"


class HarnessError(Exception):
    pass


def masked(text: str) -> str:
    # The ssh program adds these lines, or not, depending on when it notices that the server hung up.
    text = re.sub(r"(?:Read from remote host|client_loop:|Connection (?:to|closed by|reset by)) [^\n]*\n?", "", text)
    text = re.sub(r"\b[0-9a-f]{7,64}\b", "<id>", text)
    return re.sub(r"127\.0\.0\.1:\d+", "<host>", text)


def hides(rules: list[str], name: str) -> bool:
    """Whether these transfer.hideRefs rules hide a ref. The last rule that matches decides."""
    for rule in reversed(rules):
        pattern = rule.removeprefix("!")
        if name == pattern or name.startswith(pattern + "/"):
            return pattern == rule
    return False


def shown(trace: bytes, error: str, names: set[str], ids: set[str]) -> list[str]:
    """What a server sent about hidden refs that the client had not sent first: ref names, object ids, shortened ids.

    `trace` is Git's own GIT_TRACE_PACKET log. It writes a byte that is not printable as an octal number.
    """
    sent, received = [], [line for line in error.split("\n") if line.startswith("remote:")]
    for line in trace.split(b"\n"):
        packet = re.search(rb"packet: +(\S+)([<>]) (.*)", line)
        # A stock server that runs on this machine writes its own packets into the same log.
        if packet and packet[1] not in (b"upload-pack", b"receive-pack"):
            raw = re.sub(rb"\\([0-7]{1,11})", lambda octal: bytes([int(octal[1], 8) & 255]), packet[3])
            (sent if packet[2] == b">" else received).append(raw.decode("utf-8", "replace"))
    asked, answer = "\n".join(sent), "\n".join(received)
    found = []
    for name in sorted(names):
        whole = re.compile(re.escape(name) + r"(?![^\s\0'\"^:,;)\]])")
        if whole.search(answer) and not whole.search(asked):
            found.append(name)
    for word in sorted(set(re.findall(r"(?<![0-9a-f])[0-9a-f]{7,64}(?![0-9a-f])", answer))):
        if word not in asked and any(oid.startswith(word) for oid in ids):
            found.append("the id of a hidden object")
    return list(dict.fromkeys(found))


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def git_version() -> tuple[str, tuple[int, ...]]:
    text = subprocess.run(["git", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    return text, tuple(int(part) for part in re.findall(r"\d+", text)[:2])


def open_port() -> int:
    """Below the ephemeral range, so that no client connection can take the port while a server is down."""
    for _ in range(200):
        port = 10_000 + secrets.randbelow(20_000)
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise HarnessError("no free port")


def wait_for(port: int, process: subprocess.Popen[Any], log: Path) -> None:
    deadline = time.monotonic() + 60
    while True:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        if process.poll() is not None:
            raise HarnessError(f"server exited with {process.returncode} before it listened: {masked(log.read_text(errors='replace')[-400:])}")
        if time.monotonic() > deadline:
            raise HarnessError("server did not listen within 60 s")
        time.sleep(0.02)


# -- servers -------------------------------------------------------------------------------


class FgServer:
    """One `fg` process on a store of its own. It can be killed and started again on the same port."""

    def __init__(self, fg: str, work: Path, object_format: str, transport: str, token: str) -> None:
        self.work, self.stop_file, self.log = work, work / "fg.stop", work / "fg.log"
        self.fg, self.object_format, self.policy_epoch = fg, object_format, 1
        self.port = open_port()
        self.node = work / "node"
        scope = self.scope = [str(self.node), TENANT, REPOSITORY]
        self._run([fg, "init", *scope, object_format, "--initial-branch", "main"])
        address = f"127.0.0.1:{self.port}"
        common = ["--continuous", "--stop-file", str(self.stop_file), "--max-in-flight", "8"]
        self.environment: dict[str, str] = {}
        if transport == "http":
            head = self._run([fg, "serve-http", *scope, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"]).split()
            row = f"{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read,receive"
            credentials = self._private("credentials", f"frankengit-http-credentials-v1 {' '.join(head[1:4])}\n{row}\n")
            self.command = [fg, "serve-http", *scope, address, "--trusted-local", "--credentials-file", credentials, "--allow-receive", *common]
            # Git sends its first request without the token and signs in after the 401, as it does for users.
            self.url = f"http://agent:{token}@{address}/{REPOSITORY}.git"
        elif transport == "git":
            self.command = [fg, "serve", *scope, address, "--receive-principal", PRINCIPAL, *common]
            self.url = f"git://{address}/{REPOSITORY}.git"
        else:
            key = work / "client-key"
            self._run(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "sessions", "-q", "-f", str(key)])
            public = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])[-32:].hex()
            deploy = self._private("deploy-keys", f"{public} {PRINCIPAL} read,write\n")
            host = self._private("host-key", secrets.token_hex(32))
            self.command = [fg, "serve-ssh", *scope, address, "--host-key-file", host, "--deploy-keys-file", deploy,
                            "--unowned-repositories", "--allow-receive", *common]
            self.url = f"ssh://git@127.0.0.1:{self.port}/{REPOSITORY}.git"
            # The reference runs the same two programs behind the same client code, without a network.
            wrapper = work / "ssh"
            wrapper.write_text(
                "#!/bin/sh\n"
                'for last; do :; done\n'
                'case " $* " in *"@stock.invalid "*) exec /bin/sh -c "$last";; esac\n'
                f"exec ssh -i {shlex.quote(str(key))} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                '-o BatchMode=yes -o LogLevel=ERROR "$@"\n')
            wrapper.chmod(0o700)
            self.environment = {"GIT_SSH": str(wrapper), "GIT_SSH_VARIANT": "ssh"}
        self.start()

    @staticmethod
    def _run(command: list[str]) -> str:
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        if done.returncode:
            raise HarnessError(f"{Path(command[0]).name} {command[1]} failed: {masked((done.stderr or done.stdout)[-400:])}")
        return done.stdout

    def _private(self, name: str, text: str) -> str:
        path = self.work / name
        path.touch(0o600)
        path.write_text(text)
        return str(path)

    def start(self) -> None:
        with self.log.open("a") as sink:
            self.process = subprocess.Popen(self.command, stdout=sink, stderr=subprocess.STDOUT)
        wait_for(self.port, self.process, self.log)

    def hide(self, rules: list[str]) -> None:
        """Replace the rules for hidden refs while the server runs. It must use them from the next connection on."""
        answer = json.loads(self._run([self.fg, "hidden-refs", "set", *self.scope, "--trusted-local", "--object-format", self.object_format,
                                       "--principal", PRINCIPAL, "--idempotency-key", f"hide-{self.policy_epoch}",
                                       "--expected-epoch", str(self.policy_epoch),
                                       *(part for rule in rules for part in ("--rule", rule)), *([] if rules else ["--clear"])]))
        if not answer["committed"]:
            raise HarnessError(f"fg refused the hide rules: {answer.get('refusal_code')}")
        self.policy_epoch = answer["committed_policy_epoch"]

    def kill(self) -> None:
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()

    def stop(self) -> str | None:
        """Ask for an orderly stop. Returns a problem or nothing."""
        alive = self.process.poll() is None
        self.stop_file.touch()
        try:
            code: int | str = self.process.wait(60)
        except subprocess.TimeoutExpired:
            self.kill()
            code = "none within 60 s"
        if alive and code == 0:
            return None
        return f"exit {code}, {'alive' if alive else 'gone'} before the stop: {masked(self.log.read_text(errors='replace')[-300:])}"


class StockServer:
    """Stock Git's own server for the same transport."""

    def __init__(self, work: Path, transport: str) -> None:
        self.process: subprocess.Popen[Any] | None = None
        self.http: http.server.ThreadingHTTPServer | None = None
        if transport == "http":
            handler = type("Handler", (StockHandler,), {"root": str(work)})
            self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            self.http.daemon_threads = True
            threading.Thread(target=self.http.serve_forever, daemon=True).start()
            self.url = f"http://127.0.0.1:{self.http.server_address[1]}/stock.git"
        elif transport == "git":
            port, log = open_port(), work / "stock.log"
            environment = {key: os.environ[key] for key in ("PATH", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR") if key in os.environ}
            with log.open("w") as sink:
                self.process = subprocess.Popen(
                    ["git", "daemon", "--export-all", "--enable=receive-pack", f"--base-path={work}", "--listen=127.0.0.1", f"--port={port}", "--reuseaddr"],
                    stdout=sink, stderr=subprocess.STDOUT, env=environment | {"HOME": str(work), "GIT_CONFIG_NOSYSTEM": "1"}, start_new_session=True)
            wait_for(port, self.process, log)
            self.url = f"git://127.0.0.1:{port}/stock.git"
        else:
            self.url = f"ssh://git@stock.invalid{work}/stock.git"

    def stop(self) -> None:
        if self.http:
            self.http.shutdown()
            self.http.server_close()
        if self.process:
            os.killpg(self.process.pid, signal.SIGTERM)
            self.process.wait(30)


# -- one session ---------------------------------------------------------------------------


class Session:
    """The source repository, both servers and the readers of one session."""

    def __init__(self, fg: str, work: Path, object_format: str, transport: str) -> None:
        self.work, self.format, self.transport = work, object_format, transport
        work.mkdir(parents=True, mode=0o700)
        self.reference_is_fixed = git_version()[1] >= FIRST_FIXED_GIT
        self.clock, self.copies = START, 0
        self.readers: dict[str, Path] | None = None
        self.step_log: dict[str, Any] = {}
        self.pool = ThreadPoolExecutor(2)
        token = secrets.token_hex(32)
        settings = {"gc.auto": "0", "maintenance.auto": "false", "advice.detachedHead": "false", "advice.objectNameWarning": "false", "core.quotepath": "false"}
        self.env = {key: os.environ[key] for key in ("PATH", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR") if key in os.environ}
        self.env |= {"HOME": str(work), "LC_ALL": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                     "GIT_TERMINAL_PROMPT": "0", "GIT_EDITOR": "true", "GIT_CONFIG_COUNT": str(len(settings))}
        for number, (key, value) in enumerate(settings.items()):
            self.env |= {f"GIT_CONFIG_KEY_{number}": key, f"GIT_CONFIG_VALUE_{number}": value}
        for role in ("AUTHOR", "COMMITTER"):
            self.env |= {f"GIT_{role}_NAME": "t", f"GIT_{role}_EMAIL": "t@example.invalid"}
        self.source = work / "source"
        self.rules: list[str] = []
        self.hidden_names: set[str] = set()
        self.hidden_ids: set[str] = set()
        self.traces, self.hidings = itertools.count(), itertools.count(1)
        self.reads = self.stock_repository("stock.git")
        self.git(work, "init", "-q", "-b", "main", f"--object-format={object_format}", "source")
        self.fg = FgServer(fg, work, object_format, transport, token)
        self.stock = StockServer(work, transport)
        self.env |= self.fg.environment
        self.url = {"stock": self.stock.url, "fg": self.fg.url}
        self.push_url = dict(self.url)
        self.add_remotes(self.source)

    def close(self) -> str | None:
        problem = self.fg.stop()
        self.stock.stop()
        self.pool.shutdown()
        return problem

    def stock_repository(self, name: str) -> Path:
        self.git(self.work, "init", "-q", "--bare", "-b", "main", f"--object-format={self.format}", name)
        # fg serves these without a setting: DIV-TA-001 and DIV-TA-002 in docs/GIT_COMPATIBILITY_MATRIX.md.
        for key in ("uploadpack.allowReachableSHA1InWant", "uploadpack.allowFilter", "http.receivepack"):
            self.git(self.work / name, "config", key, "true")
        return self.work / name

    def add_remotes(self, clone: Path) -> None:
        for side in SIDES:
            self.git(clone, "config", f"remote.{side}.url", self.url[side])
            self.git(clone, "config", f"remote.{side}.pushurl", self.push_url[side])

    # -- hidden refs -----------------------------------------------------------------------

    def hide(self, rules: list[str]) -> None:
        """Give both servers the same rules. From now on stock Git answers reads from a repository without the hidden refs."""
        stock = self.work / "stock.git"
        if self.rules:
            self.git(stock, "config", "--unset-all", "transfer.hideRefs")
        for rule in rules:
            self.git(stock, "config", "--add", "transfer.hideRefs", rule)
        self.fg.hide(rules)
        self.rules = rules
        # A new one each time, so that it never stores an object that only a hidden ref needs.
        self.reads = self.stock_repository(f"visible{next(self.hidings)}.git")
        if hides(rules, "refs/heads/main"):
            # Without this it would name the hidden branch, as the branch that HEAD will have. See docs/HIDDEN_REFS.md.
            self.git(self.reads, "config", "transfer.hideRefs", "HEAD")
        self.url["stock"] = self.push_url["stock"].removesuffix("stock.git") + self.reads.name
        self.add_remotes(self.source)
        if self.readers:
            self.git(self.readers["stock"], "config", "remote.o.url", self.url["stock"])

    def refresh(self) -> None:
        """Bring the repository for reads up to date, and note what is hidden now."""
        stock = self.work / "stock.git"
        if self.reads == stock:
            return
        # Stock Git applies the rules here: its server for `stock.git` does not offer the hidden refs.
        self.git(self.reads, "fetch", "-q", "--prune", "--no-tags", "--update-head-ok", str(stock), "+refs/*:refs/*")

        def difference(*command: str) -> set[str]:
            every, visible = (self.git(where, *command).split("\n")[:-1] for where in (stock, self.reads))
            return {line.split(" ")[0] for line in every} - {line.split(" ")[0] for line in visible}

        self.hidden_names = difference("for-each-ref", "--format=%(refname)")
        self.hidden_ids = difference("rev-list", "--objects", "--all") if self.hidden_names else set()

    # -- running Git -----------------------------------------------------------------------

    def ask(self, side: str, cwd: Path, *args: str) -> tuple[int, str, str]:
        """A command that reaches a server. The answer must not show a hidden ref."""
        if not self.hidden_names:
            return self.call(cwd, *args)
        trace = self.work / f"packets{next(self.traces)}-{side}"
        got = self.call(cwd, *args, more={"GIT_TRACE_PACKET": str(trace)})
        found = shown(trace.read_bytes(), got[2], self.hidden_names, self.hidden_ids) if trace.exists() else []
        if side == "stock":
            # Stock Git names a hidden ref that stands in the way of a new one. That shows that the search works.
            if found:
                self.step_log["stock_shows"] = found
        else:
            self.step_log["searched"] = self.step_log.get("searched", 0) + 1
            if found:
                raise Difference("an answer of fg shows a hidden ref", "nothing about it", found)
        return got

    def call(self, cwd: Path, *args: str, timeout: float = 120, more: dict[str, str] | None = None) -> tuple[int, str, str]:
        when = f"{self.clock} +0000"
        env = self.env | {"GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when} | (more or {})
        try:
            done = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, env=env, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return TIMED_OUT, "", "timed out"
        return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")

    def git(self, cwd: Path, *args: str) -> str:
        """A local command that must succeed. Each one is a second later than the one before."""
        self.clock += 1
        code, out, error = self.call(cwd, *args)
        if code:
            raise HarnessError(f"local git {args[0]} failed: {masked(error[-300:])}")
        return out

    def attempt(self, *args: str) -> bool:
        """A local command in the source that may fail, such as a merge with a conflict."""
        self.clock += 1
        return self.call(self.source, *args)[0] == 0

    def both(self, command: Callable[[str], Any]) -> dict[str, Any]:
        return dict(zip(SIDES, self.pool.map(command, SIDES)))

    # -- comparing -------------------------------------------------------------------------

    def note(self, group: str, command: Iterable[str], codes: dict[str, int], expected: Any, actual: Any) -> None:
        log = self.step_log
        log["class"] = group
        log.setdefault("commands", []).append(masked(" ".join(command)))
        for side, code in codes.items():
            log.setdefault("exit_codes", {}).setdefault(side, []).append(code)
        log["comparisons"] = log.get("comparisons", 0) + 1
        log["expected"], log["actual"] = expected, actual

    def state(self, what: str) -> None:
        self.refresh()

        def read(side: str) -> tuple[int, list[str], str]:
            code, out, error = self.ask(side, self.source, "ls-remote", "--symref", side)
            return code, sorted(out.split("\n")), masked(error[-300:]) if code else ""

        got = self.both(read)
        brief = {side: {"lines": len(value[1]) - 1, "sha256": digest(value[1])} for side, value in got.items()}
        self.note("list", ["ls-remote", "--symref"], {side: value[0] for side, value in got.items()}, brief["stock"], brief["fg"])
        if got["stock"] != got["fg"]:
            left, right = set(got["stock"][1]), set(got["fg"][1])
            raise Difference(f"{what}: the refs differ afterwards", [masked(line) for line in sorted(left - right)][:6],
                             [masked(line) for line in sorted(right - left)][:6] + [got["fg"][2]])

    def push(self, what: str, *args: str, cwd: Path | None = None, protocol: int = 2) -> None:
        """`@` in the arguments stands for the remote."""
        def send(side: str) -> tuple[int, list[list[str]], str]:
            code, out, error = self.ask(side, cwd or self.source, "-c", f"protocol.version={protocol}", "push", "--porcelain",
                                        *[side if arg == "@" else arg for arg in args])
            rows = [line.split("\t") for line in out.split("\n") if "\t" in line]
            for row in rows:
                target = row[1].rsplit(":", 1)[-1]
                if hides(self.rules, target):
                    # The client words the refusal of a hidden ref by the server's reason, which is not compared.
                    row[1:] = [target, "a hidden ref"]
            shown = sorted([row[0], masked(row[1]), masked(re.sub(r"\(.*", "", row[2]).strip()) if len(row) > 2 else ""] for row in rows)
            return code, shown, masked(" ; ".join(row[2] for row in rows if row[0] == "!" and len(row) > 2) + " | " + error)[-420:]

        got = self.both(send)
        self.note("push", ["push", f"v{protocol}", *args], {side: value[0] for side, value in got.items()}, got["stock"][1], got["fg"][1])
        if got["stock"][:2] != got["fg"][:2]:
            raise Difference(what, list(got["stock"]), list(got["fg"]))
        self.state(what)

    def snapshot(self, clone: Path) -> dict[str, Any]:
        folder = clone if (clone / "HEAD").exists() else clone / ".git"
        shallow = folder / "shallow"
        return {
            "refs": self.call(clone, "for-each-ref", "--format=%(objectname) %(refname)")[1].split("\n")[:-1],
            "head": (folder / "HEAD").read_text(),
            "shallow list": sorted(shallow.read_text().split()) if shallow.exists() else [],
            "objects": sorted(self.call(clone, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")[1].split("\n")[:-1]),
            "fsck": self.call(clone, "fsck", "--connectivity-only", "--no-dangling")[0],
        }

    def same(self, group: str, what: str, command: Iterable[str], codes: dict[str, int], clones: dict[str, Path]) -> None:
        got = self.both(lambda side: self.snapshot(clones[side]))
        brief = {side: {"refs": len(value["refs"]), "shallow": len(value["shallow list"]), "objects": len(value["objects"]),
                        "fsck": value["fsck"], "sha256": digest(value)} for side, value in got.items()}
        self.note(group, command, codes, brief["stock"], brief["fg"])
        for part, stock in got["stock"].items():
            fg = got["fg"][part]
            if stock == fg:
                continue
            left, right = (set(stock), set(fg)) if isinstance(stock, list) else ({str(stock)}, {str(fg)})
            unreached = set()
            if part == "shallow list" and left < right:
                unreached = right - left - set(self.git(self.reads, "rev-list", "--all").split())

            def kinds(items: set[str]) -> dict[str, int]:
                return dict(collections.Counter(
                    item.split(" ")[-1] if part == "objects" else UNREACHED if item in unreached else masked(item) for item in sorted(items)))

            raise Difference(f"{what}: {part}", kinds(left - right), kinds(right - left))

    def outcomes(self, group: str, what: str, command: list[str], got: dict[str, tuple[int, str, str]]) -> bool:
        """Compare success, refusal and a command that never ends. True when both sides succeeded."""
        codes = {side: value[0] for side, value in got.items()}
        if set(codes.values()) == {TIMED_OUT}:
            raise HarnessError(f"{what}: both sides timed out, so nothing was compared")
        if len({code if code in (0, TIMED_OUT) else 1 for code in codes.values()}) > 1:
            brief = {side: [code, (masked(got[side][2])[-420:] or "failed without a message") if code else "succeeded"] for side, code in codes.items()}
            self.note(group, command, codes, brief["stock"], brief["fg"])
            raise Difference(what, brief["stock"], brief["fg"])
        if codes["stock"]:
            self.note(group, command, codes, "refused", "refused")
        return codes["stock"] == 0

    def clone(self, what: str, *args: str, protocol: int = 2) -> dict[str, Path] | None:
        self.copies += 1
        clones = {side: self.work / f"clone{self.copies}-{side}" for side in SIDES}
        got = self.both(lambda side: self.ask(side, self.work, "-c", f"protocol.version={protocol}", "clone", "-q", "--no-checkout", "-o", "o",
                                               *args, self.url[side], str(clones[side])))
        command = ["clone", f"v{protocol}", *args]
        if not self.outcomes("clone", what, command, got):
            return None
        self.same("clone", what, command, {side: value[0] for side, value in got.items()}, clones)
        return clones

    def fetch(self, what: str, *args: str, protocol: int = 2) -> bool:
        """Fetch into the session's readers, which stay behind while the source moves on."""
        if not self.readers:
            self.readers = self.clone("clone for a reader")
            if not self.readers:
                return False
        readers = self.readers
        plain = not self.reference_is_fixed and any(arg.startswith("--deepen=") for arg in args) and self.deepen_changes_nothing()

        def run(side: str) -> tuple[int, str, str]:
            own = [arg for arg in args if not arg.startswith("--deepen=")] if plain and side == "stock" else args
            return self.ask(side, readers[side], "-c", f"protocol.version={protocol}", "fetch", "-q", *own)

        got = self.both(run)
        command = ["fetch", f"v{protocol}", *args]
        if self.outcomes("fetch", what, command, got):
            self.same("fetch", what, command, {side: value[0] for side, value in got.items()}, readers)
        return True

    def deepen_changes_nothing(self) -> bool:
        """Whether no branch of the server reaches a shallow boundary of the reader.

        As a server, Git 2.54.0 and older then cut the history short (fixed in 2.55.0). The option must change
        nothing, so the same fetch without it is the reference. Without a branch the client answers by itself.
        """
        assert self.readers
        stock = self.reads
        if not self.git(stock, "for-each-ref", "--count=1", "refs/heads"):
            return False
        marker = self.readers["stock"] / ".git/shallow"
        boundary = set(marker.read_text().split()) if marker.exists() else set()
        return not boundary or boundary.isdisjoint(self.git(stock, "rev-list", "--branches", "--tags").split())

    def resync(self) -> None:
        """After a difference: give the reference fg's refs and start with new readers."""
        self.readers = None
        stock = self.work / "stock.git"
        if self.rules:
            self.fg.hide([])
        wanted = {line.split("\t")[1] for line in self.git(self.source, "ls-remote", "--refs", "fg").split("\n") if "\t" in line}
        for name in set(self.git(stock, "for-each-ref", "--format=%(refname)").split("\n")[:-1]) - wanted:
            self.git(stock, "update-ref", "-d", name)
        if wanted:
            self.git(stock, "fetch", "-q", "--no-tags", "--update-head-ok", self.url["fg"], "+refs/*:refs/*")
        if self.rules:
            self.fg.hide(self.rules)
        self.refresh()

    # -- what exists now -------------------------------------------------------------------

    def heads(self) -> list[str]:
        return self.git(self.source, "for-each-ref", "--format=%(refname:lstrip=2)", "refs/heads").split("\n")[:-1]

    def tags(self) -> list[str]:
        return self.git(self.source, "for-each-ref", "--format=%(refname:lstrip=2)", "refs/tags").split("\n")[:-1]

    def commits(self) -> list[str]:
        return self.git(self.source, "rev-list", "--all").split()

    def current(self) -> str:
        return self.git(self.source, "symbolic-ref", "--short", "HEAD").strip()

    def born(self, clone: Path | None = None) -> bool:
        return self.call(clone or self.source, "rev-parse", "-q", "--verify", "HEAD")[0] == 0

    def write(self, name: str, data: bytes) -> None:
        path = self.source / name
        for parent in list(path.parents)[::-1]:
            if self.source in parent.parents and parent.exists() and not parent.is_dir():
                parent.unlink()
        if path.is_dir() and not path.is_symlink():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            path.unlink()
        path.write_bytes(data)

    def commit(self, message: str) -> None:
        self.git(self.source, "add", "-A")
        self.git(self.source, "commit", "-q", "--allow-empty", "-m", message)


# -- steps ---------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Kind:
    weight: int
    run: Callable[[Session, int, int, int], bool | None]
    needs_commit: bool


STEPS: dict[str, Kind] = {}


def step(weight: int, needs_commit: bool = True) -> Callable[[Callable[..., bool | None]], Callable[..., bool | None]]:
    """Register a step. It returns False when nothing it could act on exists."""
    def register(function: Callable[..., bool | None]) -> Callable[..., bool | None]:
        STEPS[function.__name__.removeprefix("do_").replace("_", "-")] = Kind(weight, function, needs_commit)
        return function
    return register


def pick(items: list[Any], number: int) -> Any:
    return items[number % len(items)]


def version(number: int) -> int:
    """Half of all commands use protocol 2, which is Git's default."""
    return (2, 0, 2, 1)[number % 4]


# Local steps. They reach a comparison through a later step.


@step(9, needs_commit=False)
def do_commit(s: Session, a: int, b: int, c: int) -> None:
    name = pick(FILES, a)
    path = s.source / name
    old = path.read_bytes() if path.is_file() else b""
    if b % 11 == 0:
        data = b""
    elif b % 7 == 0:
        data = random.Random(b).randbytes(b % 3000)
    elif b % 3:
        data = old + b"line %d\n" % b * (1 + c % 40)
    else:
        data = b"%d\r\n" % b
    s.write(name, data)
    s.commit(f"c{b}\n\nbody ü {c}")


@step(1, needs_commit=False)
def do_empty_commit(s: Session, a: int, b: int, c: int) -> None:
    s.git(s.source, "commit", "-q", "--allow-empty", "--allow-empty-message", "-m", "" if a % 2 else "e")


@step(1, needs_commit=False)
def do_big_file(s: Session, a: int, b: int, c: int) -> None:
    s.write(pick(FILES, a), random.Random(b).randbytes(300_000 + b % 900_000) if c % 2 else b"0123456789abcdef\n" * (60_000 + b % 90_000))
    s.commit("big")


@step(3)
def do_branch(s: Session, a: int, b: int, c: int) -> bool:
    name = pick(BRANCHES, a)
    if name in s.heads():
        return s.attempt("checkout", "-q", "-f", name, "--")
    return s.attempt("checkout", "-q", "-f", "-b", name, pick(s.commits(), b) if c % 3 == 0 else "HEAD")


@step(3)
def do_merge(s: Session, a: int, b: int, c: int) -> bool:
    others = [name for name in s.heads() if name != s.current()]
    if not others:
        return False
    more = [pick(others, a + 1)] if c % 5 == 0 and len(others) > 1 else []
    if s.attempt("merge", "-q", "--no-edit", "--allow-unrelated-histories", *(["--no-ff"] if b % 2 else []), "-X", "ours", pick(others, a), *more):
        return True
    s.git(s.source, "reset", "-q", "--hard", "HEAD")
    return False


@step(1)
def do_amend(s: Session, a: int, b: int, c: int) -> None:
    s.git(s.source, "commit", "-q", "--amend", "--allow-empty", "-m", f"amended {a}")


@step(1)
def do_orphan(s: Session, a: int, b: int, c: int) -> bool:
    name, before = pick(BRANCHES, a), s.current()
    if name in s.heads() or not s.attempt("checkout", "-q", "--orphan", name):
        return False
    if s.attempt("commit", "-q", "--allow-empty", "-m", "orphan"):
        return True
    # `feat` cannot exist next to `feat/one`.
    s.git(s.source, "symbolic-ref", "HEAD", f"refs/heads/{before}")
    s.git(s.source, "reset", "-q", "--hard", "HEAD")
    return False


def tracked(s: Session) -> list[str]:
    return [name for name in s.git(s.source, "ls-files", "-z").split("\0") if name]


@step(1)
def do_remove(s: Session, a: int, b: int, c: int) -> bool | None:
    if not tracked(s):
        return False
    s.git(s.source, "rm", "-q", "-f", "--", pick(tracked(s), a))
    s.git(s.source, "commit", "-q", "--allow-empty", "-m", "rm")
    return None


@step(1)
def do_rename(s: Session, a: int, b: int, c: int) -> bool | None:
    if not tracked(s):
        return False
    name = pick(tracked(s), a)
    s.git(s.source, "mv", "-k", "-f", "--", name, "moved-" + name.replace("/", "_"))
    s.git(s.source, "commit", "-q", "--allow-empty", "-m", "mv")
    return None


@step(1)
def do_file_mode(s: Session, a: int, b: int, c: int) -> bool | None:
    names = [name for name in tracked(s) if (s.source / name).is_file() and not (s.source / name).is_symlink()]
    if not names:
        return False
    (s.source / pick(names, a)).chmod(0o755 if b % 2 else 0o644)
    s.commit("mode")
    return None


@step(1)
def do_symlink(s: Session, a: int, b: int, c: int) -> None:
    link = s.source / "link"
    if link.is_symlink():
        link.unlink()
    link.symlink_to(pick(FILES, b))
    s.commit("link")


@step(1)
def do_gitlink(s: Session, a: int, b: int, c: int) -> None:
    s.git(s.source, "update-index", "--add", "--cacheinfo", f"160000,{pick(s.commits(), b)},submodule")
    s.git(s.source, "commit", "-q", "--allow-empty", "-m", "gitlink")


@step(3)
def do_tag(s: Session, a: int, b: int, c: int) -> bool:
    target = pick(s.commits(), b)
    if c % 5 == 0:
        target = s.git(s.source, "rev-parse", target + "^{tree}").strip()
    if c % 7 == 0 and s.tags():
        target = pick(s.tags(), b)
    return s.attempt("tag", "-f", *(["-a", "-m", "msg ü"] if c % 2 else []), pick(TAGS, a), target)


@step(1)
def do_note(s: Session, a: int, b: int, c: int) -> None:
    s.git(s.source, "notes", "add", "-f", "-m", f"note {b}", pick(s.commits(), a))


# Pushes.


@step(5)
def do_push(s: Session, a: int, b: int, c: int) -> None:
    s.push("push one branch", "@", s.current(), protocol=version(c))


@step(1)
def do_push_same(s: Session, a: int, b: int, c: int) -> None:
    s.push("push one branch", "@", s.current())
    s.push("push again with nothing new", "@", s.current(), protocol=version(c))


@step(1)
def do_push_all(s: Session, a: int, b: int, c: int) -> None:
    s.push("push --all", "--all", "@", protocol=version(c))


@step(1)
def do_push_tags(s: Session, a: int, b: int, c: int) -> bool | None:
    return s.push("push --tags", "--tags", "@", protocol=version(c)) if s.tags() else False


@step(1)
def do_push_delete(s: Session, a: int, b: int, c: int) -> bool | None:
    names = [name for name in s.heads() if name != "main"]
    return s.push("delete a branch", "@", "--delete", f"refs/heads/{pick(names, a)}", protocol=version(c)) if names else False


@step(2)
def do_push_delete_tag(s: Session, a: int, b: int, c: int) -> bool | None:
    return s.push("delete a tag", "@", "--delete", f"refs/tags/{pick(s.tags(), a)}", protocol=version(c)) if s.tags() else False


@step(1)
def do_push_force(s: Session, a: int, b: int, c: int) -> None:
    s.push("push --force", "--force", "@", f"refs/heads/{pick(s.heads(), a)}", protocol=version(c))


@step(1)
def do_push_lease(s: Session, a: int, b: int, c: int) -> None:
    name = f"refs/heads/{pick(s.heads(), a)}"
    s.push("push --force-with-lease", f"--force-with-lease={name}:{pick(s.commits(), b)}", "@", name, protocol=version(c))


@step(1)
def do_push_atomic(s: Session, a: int, b: int, c: int) -> None:
    names = [f"refs/heads/{name}" for name in s.heads()[:4]] + [f"refs/tags/{name}" for name in s.tags()[:2]]
    if not any(hides(s.rules, name) for name in names):
        s.push("push --atomic of several refs", "--atomic", "@", *names, protocol=version(c))
        return
    # Stock Git 2.56.1 refuses the hidden ref and still updates the others. Atomic means that nothing changes.
    what = "push --atomic of several refs, one hidden"
    code, out, _ = s.ask("fg", s.source, "-c", f"protocol.version={version(c)}", "push", "--porcelain", "--atomic", "fg", *names)
    flags = "".join(sorted({line[0] for line in out.split("\n") if "\t" in line}))
    s.note("push", ["push", f"v{version(c)}", "--atomic", "@", *names], {"fg": code}, "all refused", "all refused" if code and flags in ("!", "!=") else flags)
    if not code or flags not in ("!", "!="):
        raise Difference(what, "all refused", [f"exit {code}, flags {flags}"])
    s.state(what)


@step(1)
def do_push_other_namespace(s: Session, a: int, b: int, c: int) -> None:
    name = pick(OTHER_REFS, a)
    s.push(f"push to {name}", "@", f"+{pick(s.commits(), b)}:{name}", protocol=version(c))


@step(1)
def do_push_mirror(s: Session, a: int, b: int, c: int) -> None:
    s.push("push --mirror", "--mirror", "@", protocol=version(c))


@step(1)
def do_push_new_name(s: Session, a: int, b: int, c: int) -> None:
    s.push("push HEAD to a new branch name", "@", f"HEAD:refs/heads/n{a % 5}/x{b % 3}", protocol=version(c))


@step(1)
def do_push_one_tag(s: Session, a: int, b: int, c: int) -> bool | None:
    return s.push("push one tag", "@", f"+refs/tags/{pick(s.tags(), a)}", protocol=version(c)) if s.tags() else False


@step(2)
def do_push_follow_tags(s: Session, a: int, b: int, c: int) -> None:
    s.push("push --follow-tags", "--follow-tags", "@", s.current(), protocol=version(c))


@step(2)
def do_push_no_thin(s: Session, a: int, b: int, c: int) -> None:
    s.push("push --no-thin", "--no-thin", "--force", "@", s.current(), protocol=version(c))


@step(2)
def do_push_two_names(s: Session, a: int, b: int, c: int) -> None:
    s.push("push one commit to two names", "@", f"+HEAD:refs/heads/two/{a % 2}", f"+HEAD:refs/tags/two{b % 2}", protocol=version(c))


@step(3, needs_commit=False)
def do_hide(s: Session, a: int, b: int, c: int) -> bool | None:
    """Hide up to three refs or folders of refs that exist, perhaps with an exception, or show everything again."""
    # force_both must always be able to push to the last two.
    names = set(s.git(s.work / "stock.git", "for-each-ref", "--format=%(refname)").split("\n")[:-1]) - {"refs/heads/race", "refs/heads/cut"}
    folders = {"/".join(name.split("/")[:depth]) for name in names for depth in range(2, name.count("/") + 1)} - {"refs/heads"}
    choices = sorted(names | folders) or ["refs/heads/dev"]
    rules = [pick(choices, a + number) for number in range(c % 4)]
    if rules and b % 3 == 0:
        rules.append("!" + pick(choices, b // 3))
    rules = list(dict.fromkeys(rules))
    if rules == s.rules:
        return False
    s.hide(rules)
    s.state("refs were hidden or shown again")
    return None


@step(2)
def do_push_from_second_clone(s: Session, a: int, b: int, c: int) -> bool | None:
    s.copies += 1
    other = s.work / f"other{s.copies}"
    s.git(s.work, "clone", "-q", "-o", "o", str(s.reads), str(other))
    if not s.born(other):
        return False
    s.add_remotes(other)
    (other / f"other{a % 3}").write_text(str(b))
    s.git(other, "add", "-A")
    s.git(other, "commit", "-q", "-m", "other")
    return s.push("push from a second clone", "@", "HEAD", cwd=other, protocol=version(c))


@step(1)
def do_push_from_shallow_clone(s: Session, a: int, b: int, c: int) -> bool | None:
    clones = s.clone("clone --depth=1", "--depth=1")
    if not clones or not s.born(clones["stock"]):
        return False
    clone = clones["stock"]
    s.git(clone, "checkout", "-q", "-f")
    s.add_remotes(clone)
    s.git(clone, "commit", "-q", "--allow-empty", "-m", "from shallow")
    return s.push("push from a shallow clone", "@", f"HEAD:refs/heads/shallow{a % 3}", cwd=clone, protocol=version(c))


@step(2)
def do_push_from_partial_clone(s: Session, a: int, b: int, c: int) -> bool | None:
    clones = s.clone("clone --filter=blob:none", "--filter=blob:none")
    if not clones or not s.born(clones["fg"]):
        return False
    clone = clones["fg"]
    s.add_remotes(clone)
    code, _, error = s.ask("fg", clone, "checkout", "-q", "-f")
    if code:
        raise Difference("checkout in a partial clone", 0, masked(error[-300:]))
    (clone / "p").write_text(str(a))
    s.git(clone, "add", "p")
    s.git(clone, "commit", "-q", "-m", "partial")
    return s.push("push from a partial clone", "@", f"HEAD:refs/heads/partial{a % 3}", cwd=clone, protocol=version(c))


# Clones. They work on an empty repository too.


@step(3, needs_commit=False)
def do_clone(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone", *(["--bare"] if b % 3 == 0 else []), protocol=version(c))


@step(1, needs_commit=False)
def do_clone_depth(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --depth", f"--depth={1 + a % 4}", *(["--no-single-branch"] if b % 2 else []), protocol=version(c))


@step(1)
def do_clone_single_branch(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --single-branch", "--single-branch", "-b", pick(s.heads(), a), protocol=version(c))


@step(1)
def do_clone_depth_of_ref(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --depth of a branch or tag", f"--depth={1 + b % 3}", "-b", pick(s.heads() + s.tags(), a), protocol=version(c))


@step(1)
def do_clone_since(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --shallow-since", f"--shallow-since={START + a % max(1, s.clock - START)}", protocol=version(c))


@step(2)
def do_clone_exclude(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --shallow-exclude", f"--shallow-exclude={pick(s.heads() + s.tags(), a)}", protocol=version(c))


@step(1, needs_commit=False)
def do_clone_mirror(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --mirror", "--mirror", protocol=version(c))


@step(2, needs_commit=False)
def do_clone_filter(s: Session, a: int, b: int, c: int) -> None:
    s.clone(f"clone --filter={pick(FILTERS, a)}", f"--filter={pick(FILTERS, a)}", protocol=version(c))


@step(1, needs_commit=False)
def do_clone_checked(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone with transfer.fsckObjects", "-c", "transfer.fsckObjects=true", protocol=version(c))


@step(1, needs_commit=False)
def do_clone_reject_shallow(s: Session, a: int, b: int, c: int) -> None:
    s.clone("clone --reject-shallow", "--reject-shallow", protocol=version(c))


def checkout_partial(s: Session, clones: dict[str, Path]) -> None:
    got = s.both(lambda side: s.ask(side, clones[side], "checkout", "-q", "-f", "HEAD"))
    if s.outcomes("fetch", "checkout in a partial clone", ["checkout"], got):
        s.same("fetch", "checkout in a partial clone", ["checkout"], {side: value[0] for side, value in got.items()}, clones)


@step(1)
def do_partial_checkout(s: Session, a: int, b: int, c: int) -> bool | None:
    clones = s.clone("clone --filter=blob:none", "--filter=blob:none", protocol=version(c))
    return checkout_partial(s, clones) if clones and s.born(clones["stock"]) else False


@step(2)
def do_partial_fetch(s: Session, a: int, b: int, c: int) -> bool | None:
    clones = s.clone("clone --filter=blob:none", "--filter=blob:none")
    if not clones or not s.born(clones["stock"]):
        return False
    do_commit(s, b, c, a)
    s.push("push one branch", "@", s.current())
    got = s.both(lambda side: s.ask(side, clones[side], "-c", f"protocol.version={version(c)}", "fetch", "-q"))
    if s.outcomes("fetch", "fetch in a partial clone", ["fetch", f"v{version(c)}"], got):
        s.same("fetch", "fetch in a partial clone", ["fetch", f"v{version(c)}"], {side: value[0] for side, value in got.items()}, clones)
    return None


# Fetches into readers that stay behind.


@step(3, needs_commit=False)
def do_fetch(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_prune(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --prune --tags", "--prune", "--tags", "--force", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_depth(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --depth", f"--depth={1 + a % 4}", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_deepen(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --deepen", f"--deepen={1 + a % 3}", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_depth_then_deepen(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --deepen after --depth", "--depth=1") and s.fetch("fetch --deepen after --depth", f"--deepen={1 + a % 3}", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_unshallow(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --unshallow", "--unshallow", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_all_refs(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch of all refs", "o", "+refs/*:refs/all/*", protocol=version(c))


@step(1)
def do_fetch_one_id(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch(f"fetch of one commit id, protocol {version(c)}", "o", pick(s.commits(), a), protocol=version(c))


@step(2)
def do_fetch_one_id_depth(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch(f"fetch --depth of one commit id, protocol {version(c)}", f"--depth={1 + b % 3}", "o", pick(s.commits(), a), protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_negotiation_tip(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --negotiation-tip", "--negotiation-tip=HEAD", protocol=version(c)) if s.readers and s.born(s.readers["stock"]) else False


@step(1, needs_commit=False)
def do_fetch_tag_refspec(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch with a refspec for tags", "o", "+refs/tags/*:refs/tags/*", protocol=version(c))


@step(1)
def do_fetch_no_tags(s: Session, a: int, b: int, c: int) -> bool:
    return s.fetch("fetch --no-tags of one branch", "--no-tags", "o", f"+refs/heads/{pick(s.heads(), a)}:refs/remotes/o/one", protocol=version(c))


@step(1, needs_commit=False)
def do_fetch_again(s: Session, a: int, b: int, c: int) -> bool:
    # Without a branch to ask for, stock Git's client waits for a pack that its own server never sends.
    if not s.git(s.reads, "for-each-ref", "--count=1", "refs/heads"):
        return False
    return s.fetch("fetch --refetch", "--refetch", protocol=version(c))


@step(1, needs_commit=False)
def do_ls_remote(s: Session, a: int, b: int, c: int) -> None:
    args = [*(["--symref"] if b % 2 else []), "@", *([pick(["HEAD", "refs/heads/*", "v1*", "main"], a)] if a % 2 else [])]
    got = s.both(lambda side: s.ask(side, s.source, "-c", f"protocol.version={version(c)}", "ls-remote", *[side if arg == "@" else arg for arg in args]))
    seen = {side: [value[0], [masked(line) for line in value[1].split("\n")[:-1]]] for side, value in got.items()}
    s.note("list", ["ls-remote", f"v{version(c)}", *args], {side: value[0] for side, value in got.items()},
           {"lines": len(seen["stock"][1]), "sha256": digest(got["stock"][1])}, {"lines": len(seen["fg"][1]), "sha256": digest(got["fg"][1])})
    if got["stock"][:2] != got["fg"][:2]:
        raise Difference("ls-remote", seen["stock"], seen["fg"])


# Steps that the reference cannot show: kills and races. fg is held to a rule.


def force_both(s: Session, commit: str, name: str) -> None:
    """The outcome of a race or a cut depends on timing. The next step must not."""
    for side in SIDES:
        code, _, error = s.ask(side, s.source, "push", "-q", "--force", side, f"{commit}:{name}")
        if code:
            raise Difference(f"push --force of a race or cut branch to {side}", 0, [code, masked(error[-300:])])
    s.state("push --force of a race or cut branch")


def tip(s: Session, name: str) -> str:
    code, out, error = s.ask("fg", s.source, "ls-remote", "fg", name)
    if code:
        raise Difference("ls-remote after a race or a restart", 0, [code, masked(error[-300:])])
    return out.split("\t")[0]


def child(s: Session, parent: str, message: str) -> str:
    tree = s.git(s.source, "rev-parse", "HEAD^{tree}").strip()
    return s.git(s.source, "commit-tree", tree, "-p", parent, "-m", message).strip()


@step(1)
def do_restart(s: Session, a: int, b: int, c: int) -> None:
    s.fg.kill()
    s.fg.start()
    s.state("the server was killed and started again")
    s.step_log["class"] = "restart"


@step(2)
def do_cut_push(s: Session, a: int, b: int, c: int) -> None:
    """Kill the server up to 0.4 s after a push starts. The push is complete or absent, never acknowledged and lost."""
    name = "refs/heads/cut"
    old = s.git(s.source, "rev-parse", "HEAD").strip()
    force_both(s, old, name)
    new = child(s, old, f"cut {b}")
    timer = threading.Timer(a % 40 / 100, s.fg.kill)
    timer.start()
    code = s.ask("fg", s.source, "push", "-q", "fg", f"{new}:{name}")[0]
    timer.join()
    s.fg.start()
    now = tip(s, name)
    s.note("restart", ["push", "killed"], {}, "complete, or absent and not acknowledged", "allowed" if now == new or (now == old and code) else "broken")
    if now not in (old, new):
        raise Difference("a push that was cut off", "the old or the new commit", "neither the old nor the new commit")
    if code == 0 and now != new:
        raise Difference("a push that was cut off", "the acknowledged commit", "an acknowledged push was lost")
    force_both(s, new, name)


@step(2)
def do_race(s: Session, a: int, b: int, c: int) -> None:
    """Two clients push different commits to one branch at the same moment. One wins. The other is refused, and
    when it tries again it gets the same non-fast-forward answer as from stock Git."""
    name = "refs/heads/race"
    base = s.git(s.source, "rev-parse", "HEAD").strip()
    force_both(s, base, name)
    commits = [child(s, base, f"racer {number} {b}") for number in range(2)]
    gate = threading.Barrier(2)

    def racer(commit: str) -> tuple[int, str]:
        gate.wait()
        code, out, error = s.ask("fg", s.source, "-c", f"protocol.version={version(c)}", "push", "--porcelain", "fg", f"{commit}:{name}")
        rows = [line for line in out.split("\n") if line.count("\t") >= 2]
        return code, rows[0] if rows else error[-300:]

    results = list(s.pool.map(racer, commits))
    winners = [number for number, (code, _) in enumerate(results) if code == 0]
    loser = masked(results[1 - winners[0]][1]) if len(winners) == 1 else ""
    now = tip(s, name)
    s.note("race", ["push", "push"], {}, "one winner", f"{len(winners)} winner(s)")
    if len(winners) != 1:
        raise Difference("two clients push to one ref", "one winner", [f"{len(winners)} winners", masked(" / ".join(text for _, text in results))])
    if now != commits[winners[0]]:
        raise Difference("two clients push to one ref", "the winner's commit", "another commit")
    # Stock Git says "incorrect old value provided" here and fg "stale info": the branch moved after the client read it.
    # Without a real overlap the client itself refuses, with one of the other two reasons.
    answer = re.search(r"\((incorrect old value provided|stale info|fetch first|non-fast-forward)\)", loser)
    if not answer:
        raise Difference("two clients push to one ref: the loser's answer", "a refusal because the branch moved", loser)
    s.step_log["loser"] = answer[1]
    force_both(s, commits[winners[0]], name)
    s.push("the loser of a race pushes again", "@", f"{commits[1 - winners[0]]}:{name}", protocol=version(c))
    force_both(s, commits[0], name)


DECK = [name for name, kind in STEPS.items() for _ in range(kind.weight)]


def steps_of(seed: int, count: int) -> list[Step]:
    chance = random.Random(seed)
    return [(chance.choice(DECK), chance.randrange(10**6), chance.randrange(10**6), chance.randrange(10**6)) for _ in range(count)]


# -- running sessions ----------------------------------------------------------------------


@dataclasses.dataclass
class Result:
    object_format: str
    transport: str
    seed: int
    steps: list[Step]
    records: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    differences: list[tuple[int, str, Any, Any]] = dataclasses.field(default_factory=list)
    reached: collections.Counter[str] = dataclasses.field(default_factory=collections.Counter)
    broken: str | None = None
    seconds: float = 0.0
    bytes: int = 0


def run_session(fg: str, work: Path, object_format: str, transport: str, steps: list[Step], seed: int = -1) -> Result:
    result = Result(object_format, transport, seed, steps)
    began = time.monotonic()
    session = None
    waiting: set[str] = set()
    try:
        session = Session(fg, work, object_format, transport)
        for number, (name, a, b, c) in enumerate(steps):
            started = time.monotonic()
            session.step_log = {}
            kind = STEPS[name]
            outcome = "pass"
            try:
                done = kind.run(session, a, b, c) if not kind.needs_commit or session.born() else False
                if done is False and not session.step_log:
                    outcome = "nothing to act on"
            except Difference as found:
                outcome = "difference"
                result.differences.append((number, found.kind(), found.expected, found.actual))
                session.step_log |= {"kind": found.kind(), "expected": found.expected, "actual": found.actual}
            log = session.step_log
            if outcome == "pass" and not log:
                outcome = "local"
                waiting.add(name)
            if log.get("comparisons") or outcome == "difference":
                # A local step counts as tested once a later comparison covers its result.
                result.reached.update({name, *waiting})
                waiting.clear()
            result.records.append({"seed": seed, "object_format": object_format, "transport": transport, "step": number, "name": name,
                                   "numbers": [a, b, c], "class": log.get("class", "local"), "result": outcome, **log,
                                   "elapsed_ms": round((time.monotonic() - started) * 1000)})
            if outcome == "difference":
                session.resync()
    except Exception as problem:  # noqa: BLE001 - a broken harness has its own state and never passes
        result.broken = f"{type(problem).__name__}: {str(problem)[:400]}"
    if session:
        problem = session.close()
        if problem and not result.broken:
            result.differences.append((len(steps), "the server did not stop in order", "exit 0", problem))
    result.seconds = time.monotonic() - began
    result.bytes = sum(entry.stat().st_blocks * 512 for entry in work.rglob("*") if entry.is_file() and not entry.is_symlink())
    return result


@dataclasses.dataclass(frozen=True)
class Intended:
    name: str
    transport: str
    pattern: str
    document: str
    reason: str


def table(path: Path, columns: int) -> list[list[str]]:
    rows = [line.split("\t") for line in path.read_text().splitlines() if line and not line.startswith("#")]
    if any(len(row) != columns for row in rows):
        raise HarnessError(f"{path.name}: every row needs {columns} columns")
    return rows


def intended_list(path: Path) -> list[Intended]:
    return [Intended(*row) for row in table(path, 5)]


def judge(kind: str, transport: str, intended: list[Intended]) -> str | None:
    """The name of the intended difference that covers this kind, if there is one."""
    return next((rule.name for rule in intended if rule.transport in ("any", transport) and re.fullmatch(rule.pattern, kind)), None)


def shrink(steps: list[Step], still_fails: Callable[[list[list[Step]]], list[bool]], deadline: float = math.inf) -> tuple[list[Step], bool]:
    """Remove halves, then quarters, then single steps, as long as the same kind of difference remains.

    Returns the steps and whether it finished before the deadline (on the clock of time.monotonic).
    """
    size = max(1, len(steps) // 2)
    while True:
        if time.monotonic() >= deadline:
            return steps, False
        shorter = [part for part in (steps[:at] + steps[at + size:] for at in range(0, len(steps), size)) if part]
        hit = next((part for part, fails in zip(shorter, still_fails(shorter)) if fails), None)
        if hit is not None:
            steps, size = hit, min(size, max(1, len(hit) // 2))
        elif size == 1:
            return steps, True
        else:
            size = max(1, size // 2)


def replay_line(object_format: str, transport: str, steps: list[Step]) -> str:
    return f"generated_sessions.py replay {object_format} {transport} '{json.dumps(steps)}'"


class Campaign:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.work = args.work
        self.work.mkdir(parents=True, mode=0o700)
        self.intended = intended_list(args.intended)
        with Path(args.fg).open("rb") as binary:
            fg_digest = hashlib.file_digest(binary, "sha256").hexdigest()
        self.identity = {"source_sha": args.source_sha, "fg_sha256": fg_digest, "git": git_version()[0]}
        self.pool = ThreadPoolExecutor(args.workers)
        self.serial = 0
        self.bytes = 0

    def folder(self, label: str) -> Path:
        self.serial += 1
        return self.work / f"{self.serial:05d}-{label}"

    def submit(self, object_format: str, transport: str, steps: list[Step], seed: int = -1) -> Any:
        return self.pool.submit(run_session, self.args.fg, self.folder(f"{object_format}-{transport}"), object_format, transport, steps, seed)

    def write(self, results: Iterable[Result]) -> None:
        with self.args.ndjson.open("a") as log:
            for result in results:
                for record in result.records:
                    log.write(json.dumps(self.identity | record, sort_keys=True, ensure_ascii=False) + "\n")

    def explain(self, kind: str, result: Result, deadline: float) -> str:
        """Shrink the first session of a kind to one line, or as far as the time allows."""
        number = next(at for at, found, _, _ in result.differences if found == kind)

        def still_fails(candidates: list[list[Step]]) -> list[bool]:
            runs = [self.submit(result.object_format, result.transport, steps) for steps in candidates]
            return [any(found == kind for _, found, _, _ in run.result().differences) for run in runs]

        steps, finished = shrink(result.steps[: number + 1], still_fails, deadline)
        return ("" if finished else "(not fully shrunk, out of time) ") + replay_line(result.object_format, result.transport, steps)

    def report(self, results: list[Result]) -> int:
        """Print every difference and every broken session. Returns the exit code."""
        code = 0
        kinds: dict[tuple[str, str | None], list[Result]] = collections.defaultdict(list)
        for result in results:
            for kind in dict.fromkeys(found for _, found, _, _ in result.differences):
                kinds[kind, judge(kind, result.transport, self.intended)].append(result)
        for (kind, rule), found in sorted(kinds.items(), key=lambda item: -len(item[1])):
            print(f"{'INTENDED ' + rule if rule else 'DIFFERENT'}: {len(found)} session(s): {kind}")
            if not rule:
                code = 1
        unexpected = [(kind, found) for (kind, rule), found in kinds.items() if not rule]
        deadline = time.monotonic() + self.args.explain_seconds
        for kind, found in unexpected[: self.args.explain]:
            shortest = min(found, key=lambda result: next(at for at, name, _, _ in result.differences if name == kind))
            _, _, expected, actual = next(entry for entry in shortest.differences if entry[1] == kind)
            print(f"  {kind}\n    stock {json.dumps(expected, ensure_ascii=False)[:500]}\n    fg    {json.dumps(actual, ensure_ascii=False)[:500]}\n    {self.explain(kind, shortest, deadline)}")
        broken = [result for result in results if result.broken]
        for result in broken[:10]:
            print(f"HARNESS ERROR in seed {result.seed} ({result.object_format}, {result.transport}) after step {len(result.records)}: {result.broken}")
        self.kinds = kinds
        return 2 if broken else code

    # -- subcommands ---------------------------------------------------------------------

    def campaign(self) -> int:
        args = self.args
        plan = [(args.first_seed + number, FORMATS[number % 2], TRANSPORTS[number // 2 % 3]) for number in range(args.per_format * 2)]
        shards = [plan[at:at + args.shard] for at in range(0, len(plan), args.shard)]
        waiting, results, running = collections.deque(shards), [], {}
        slowest = 0.0
        limit = None
        while waiting or running:
            while waiting and len(running) < args.workers and not limit:
                shard = waiting.popleft()
                work = [(self.folder(f"seed{seed}"), object_format, transport, steps_of(seed, args.steps), seed) for seed, object_format, transport in shard]
                running[self.pool.submit(run_shard, args.fg, work)] = shard
            if not running:
                break
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in done:
                del running[future]
                seconds, finished = future.result()
                slowest = max(slowest, seconds)
                self.write(finished)
                self.bytes += sum(result.bytes for result in finished)
                results += finished
            free = shutil.disk_usage(self.work).free
            if self.bytes > args.cap_mib << 20 or free < 2 << 30:
                limit = limit or f"stopped after {len(results)} sessions: {self.bytes >> 20} MiB used of {args.cap_mib} MiB allowed, {free >> 20} MiB free"
        results.sort(key=lambda result: result.seed)
        code = self.report(results)
        code = max(code, self.repeat(plan, results))
        reached = sum((result.reached for result in results), collections.Counter())
        never = sorted(set(STEPS) - set(reached))
        sessions = len(results)
        once = sum(len(found) == 1 for found in self.kinds.values())
        unexpected = sum(rule is None for _, rule in self.kinds)
        pairs = collections.Counter((result.object_format, result.transport) for result in results)
        print(f"sessions={sessions} steps={sum(len(result.records) for result in results)} "
              f"comparisons={sum(record.get('comparisons', 0) for result in results for record in result.records)} "
              f"kinds_of_step={len(STEPS)} kinds_never_compared={len(never)} kinds_of_difference={len(self.kinds)} unexpected={unexpected} seen_once={once}")
        records = [record for result in results for record in result.records]
        print(f"answers searched for hidden refs: {sum(record.get('searched', 0) for record in records)}, "
              f"steps where stock Git itself shows a hidden ref: {sum('stock_shows' in record for record in records)}")
        print("sessions per object format and transport: " + ", ".join(f"{' '.join(pair)} {count}" for pair, count in sorted(pairs.items())))
        print(f"shards={len(shards)} slowest_shard_s={slowest:.0f} median_session_s={sorted(result.seconds for result in results)[sessions // 2]:.1f} stored_mib={self.bytes >> 20}")
        print(f"A kind of difference that shows in at least {3 / sessions:.2%} of such sessions would have been seen with 95% probability.")
        print(f"About {once / sessions:.2%} of further sessions would show a kind not seen yet (Good and Turing).")
        print("Both statements hold for the commands in this generator and for nothing else.")
        for name in never:
            print(f"NEVER COMPARED: {name}")
        if limit:
            print(f"STORAGE LIMIT: {limit}")
            return 2
        return max(code, 1 if never else 0)

    def repeat(self, plan: list[tuple[int, str, str]], results: list[Result]) -> int:
        """The same seed must give the same steps and the same result: one session per format and transport."""
        first = {result.seed: result for result in results}
        again = [(seed, self.submit(object_format, transport, steps_of(seed, self.args.steps), seed)) for seed, object_format, transport in plan[:6] if seed in first]

        def shape(result: Result) -> list[dict[str, Any]]:
            # Who wins a race, and with which of the two answers, is a matter of timing.
            return [{key: value for key, value in record.items() if key not in ("elapsed_ms", "loser")} for record in result.records]

        code = 0
        for seed, run in again:
            old, new = shape(first[seed]), shape(run.result())
            if old != new:
                at = next((number for number, (left, right) in enumerate(zip(old, new)) if left != right), min(len(old), len(new)))
                print(f"NOT REPEATABLE: seed {seed} differs from its first run at step {at}")
                code = 1
        print(f"repeated={len(again)} sessions, {'all' if not code else 'not all'} equal")
        return code

    def regress(self) -> int:
        """Known sessions. A row says which difference is allowed, if any; `control` removes the allowed list."""
        code = 0
        runs = []
        for name, bead, formats, transport, expected, steps in table(self.args.regressions, 6):
            for object_format in FORMATS if formats == "both" else formats.split(","):
                parsed = [tuple(entry) for entry in json.loads(steps)]
                runs.append((name, bead, expected, self.submit(object_format, transport, parsed)))
        seen = set()
        for name, bead, expected, run in runs:
            result = run.result()
            self.write([result])
            rules = {judge(kind, result.transport, self.intended) or f"unexpected: {kind}" for _, kind, _, _ in result.differences}
            wanted = set() if expected == "same" else {expected}
            compared = sum(result.reached.values())
            passed = rules == wanted and not result.broken and compared
            seen |= rules
            print(f"{'pass' if passed else 'FAIL'} {name} ({bead}) {result.object_format} {result.transport}: "
                  f"{result.broken or ', '.join(sorted(rules)) or 'no difference'}")
            code = max(code, 2 if result.broken else 0 if passed else 1)
        unused = sorted({rule.name for rule in self.intended} - seen)
        for name in unused:
            print(f"FAIL no session shows the intended difference {name}")
            code = max(code, 1)
        print(f"regressions={len(runs)} intended_shown={len(self.intended) - len(unused)} of {len(self.intended)}")
        return code

    def replay(self) -> int:
        steps = [tuple(entry) for entry in json.loads(self.args.steps_json)]
        result = self.submit(self.args.object_format, self.args.transport, steps).result()
        self.write([result])
        for record in result.records:
            print(json.dumps({key: record[key] for key in ("step", "name", "result", "commands", "expected", "actual") if key in record}, ensure_ascii=False)[:900])
        return self.report([result])


def run_shard(fg: str, work: list[tuple[Path, str, str, list[Step], int]]) -> tuple[float, list[Result]]:
    began = time.monotonic()
    results = [run_session(fg, *entry) for entry in work]
    return time.monotonic() - began, results


# -- several clients and random kills ------------------------------------------------------


def linearizable(operations: list[tuple[str, str, str | None, float, float]], start: str, cap: int = 400_000) -> tuple[bool | None, str]:
    """Wing and Gong's search with a memory of visited states (Lowe 2017), for one compare-and-swap register.

    An operation is (kind, expected or read value, new value, start, end). Kind `ok` took effect once between
    start and end, `read` saw the value at one such moment, `unknown` took effect once after its start or never.
    """
    needed = frozenset(at for at, entry in enumerate(operations) if entry[0] != "unknown")
    order = sorted(range(len(operations)), key=lambda at: operations[at][3])
    seen: set[tuple[frozenset[int], str]] = set()
    stack = [(frozenset[int](), start)]
    best = 0
    while stack:
        done, value = stack.pop()
        if needed <= done:
            return True, f"{len(seen)} states"
        if (done, value) in seen:
            continue
        seen.add((done, value))
        best = max(best, len(done))
        if len(seen) > cap:
            return None, f"undecided after {cap} states"
        horizon = min(operations[at][4] for at in needed if at not in done)
        for at in order:
            kind, expected, new, began, _ = operations[at]
            if began > horizon:
                break
            if at not in done and expected == value:
                stack.append((done | {at}, value if kind == "read" else str(new)))
    return False, f"at most {best} of {len(operations)} operations fit"


def history(args: argparse.Namespace, object_format: str) -> dict[str, Any]:
    """Clients push to three branches with --force-with-lease and read refs while the server is killed and restarted."""
    session = Session(args.fg, args.work / object_format, object_format, "http")
    names = ("a", "b", "c")
    zero = "0" * (40 if object_format == "sha1" else 64)
    session.write("f", b"x")
    session.commit("0")
    base, tree = (session.git(session.source, "rev-parse", what).strip() for what in ("HEAD", "HEAD^{tree}"))
    log: list[tuple[str, str, str, str | None, float, float]] = []
    lock = threading.Lock()
    state: dict[str, Any] = {"end": False, "problem": None, "kills": 0, "restart_s": [], "rejected": []}
    url = session.url["fg"]

    def read(clone: Path) -> dict[str, str] | None:
        began = time.monotonic()
        code, out, _ = session.call(clone, "ls-remote", url, "refs/heads/*")
        ended = time.monotonic()
        if code:
            return None
        got = {line.split("\t")[1].removeprefix("refs/heads/"): line.split("\t")[0] for line in out.split("\n") if "\t" in line}
        values = {name: got.get(name, zero) for name in names}
        with lock:
            log.extend(("read", name, value, None, began, ended) for name, value in values.items())
        return values

    def client(number: int) -> None:
        chance = random.Random(args.first_seed * 1000 + number)
        clone = session.work / f"client{number}"
        session.call(session.work, "clone", "-q", "--no-checkout", str(session.source), str(clone))
        known = dict.fromkeys(names, zero)
        turn = 0
        while not state["end"]:
            turn += 1
            if chance.random() < 0.3:
                known = read(clone) or known
                continue
            name = chance.choice(names)
            delete = known[name] != zero and chance.random() < 0.12
            new = zero if delete else session.call(clone, "commit-tree", tree, "-p", base, "-m", f"{number}-{turn}")[1].strip()
            lease = "" if known[name] == zero else known[name]
            began = time.monotonic()
            code, out, _ = session.call(clone, "push", "--porcelain", f"--force-with-lease=refs/heads/{name}:{lease}", url,
                                        f"{'' if delete else new}:refs/heads/{name}")
            ended = time.monotonic()
            row = next((line for line in out.split("\n") if "\t" in line), "")
            kind = "ok" if code == 0 and row else "stale" if row.startswith("!") and "stale info" in row else "rejected" if "remote rejected" in row else "unknown"
            with lock:
                log.append((kind, name, known[name], new, began, ended))
                if kind == "rejected":
                    state["rejected"].append(masked(row)[-200:])
            if kind == "ok":
                known[name] = new
            elif kind != "unknown" or chance.random() < 0.5:
                known = read(clone) or known

    def killer() -> None:
        chance = random.Random(args.first_seed)
        began = time.monotonic()
        try:
            while state["kills"] < args.kills or time.monotonic() - began < args.seconds:
                time.sleep(chance.uniform(0.6, 3.0))
                session.fg.kill()
                state["kills"] += 1
                down = time.monotonic()
                session.fg.start()
                state["restart_s"].append(round(time.monotonic() - down, 2))
        except Exception as problem:  # noqa: BLE001 - reported in the record below
            state["problem"] = f"{type(problem).__name__}: {problem}"
        time.sleep(1)
        state["end"] = True

    threads = [threading.Thread(target=client, args=(number,)) for number in range(args.clients)] + [threading.Thread(target=killer)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    final = read(session.source)
    mirror = session.work / "mirror"
    cloned = session.call(session.work, "clone", "-q", "--mirror", url, str(mirror))[0]
    checked = session.call(mirror, "fsck", "--full", "--strict")[0] if cloned == 0 else None
    stopped = session.close()
    record: dict[str, Any] = {
        "object_format": object_format, "clients": args.clients, "branches": len(names), "kills": state["kills"],
        "restart_s": [min(state["restart_s"]), max(state["restart_s"])] if state["restart_s"] else None,
        "operations": dict(collections.Counter(entry[0] for entry in log)), "rejected": dict(collections.Counter(state["rejected"])),
        "final_read": final is not None, "final_clone_exit": cloned, "fsck_exit": checked, "problem": state["problem"] or stopped, "histories": {},
    }
    good = not record["problem"] and final is not None and cloned == 0 and checked == 0 and state["kills"] >= args.kills
    for name in names:
        # A refused push had no effect: its answer says so, and the check would fail if it lied and had one.
        entries = [(kind, expected, new, began, ended if kind != "unknown" else float("inf"))
                   for kind, branch, expected, new, began, ended in log if branch == name and kind in ("ok", "read", "unknown")]
        started = time.monotonic()
        verdict, detail = linearizable(entries, zero)
        seconds = time.monotonic() - started
        # Prove the checker on this very log: forget one acknowledged push from the middle.
        pushes = [at for at, entry in enumerate(entries) if entry[0] == "ok"]
        planted = None
        if pushes:
            lost = pushes[len(pushes) // 2]
            planted = linearizable(entries[:lost] + entries[lost + 1:], zero)[0]
        record["histories"][name] = {"operations": len(entries), "linearizable": verdict, "detail": detail, "search_s": round(seconds, 2),
                                     "planted_loss_found": planted is False}
        good = good and verdict is True and planted is False
    record["result"] = "pass" if good else "fail"
    return record


def history_main(args: argparse.Namespace) -> int:
    args.work.mkdir(parents=True, mode=0o700)
    with Path(args.fg).open("rb") as binary:
        identity = {"source_sha": args.source_sha, "fg_sha256": hashlib.file_digest(binary, "sha256").hexdigest(), "git": git_version()[0], "seed": args.first_seed}
    with ThreadPoolExecutor(2) as pool:
        records = list(pool.map(lambda object_format: history(args, object_format), FORMATS))
    with args.ndjson.open("a") as log:
        for record in records:
            log.write(json.dumps(identity | record, sort_keys=True) + "\n")
            print(json.dumps(record))
    return 0 if all(record["result"] == "pass" for record in records) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True, type=Path, help="a folder that does not exist yet")
    parser.add_argument("--ndjson", required=True, type=Path)
    parser.add_argument("--source-sha", default="unknown")
    parser.add_argument("--intended", type=Path, default=INTENDED)
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--first-seed", type=int, default=1)
    parser.add_argument("--explain", type=int, default=10, help="shrink at most this many kinds of difference")
    parser.add_argument("--explain-seconds", type=float, default=180, help="stop shrinking after this time and print what is left")
    commands = parser.add_subparsers(dest="command", required=True)
    campaign = commands.add_parser("campaign")
    campaign.add_argument("--per-format", type=int, default=300)
    campaign.add_argument("--steps", type=int, default=35)
    campaign.add_argument("--shard", type=int, default=4, help="sessions per shard")
    campaign.add_argument("--cap-mib", type=int, default=8192)
    commands.add_parser("regress").add_argument("--regressions", type=Path, default=REGRESSIONS)
    replay = commands.add_parser("replay")
    replay.add_argument("object_format", choices=FORMATS)
    replay.add_argument("transport", choices=TRANSPORTS)
    replay.add_argument("steps_json")
    several = commands.add_parser("history")
    several.add_argument("--clients", type=int, default=5)
    several.add_argument("--kills", type=int, default=15)
    several.add_argument("--seconds", type=float, default=35)
    args = parser.parse_args()
    if args.command == "history":
        return history_main(args)
    return getattr(Campaign(args), args.command)()


if __name__ == "__main__":
    sys.exit(main())
