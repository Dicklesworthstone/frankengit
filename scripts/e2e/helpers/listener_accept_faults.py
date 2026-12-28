#!/usr/bin/env python3
"""Failing accept() calls in the running `fg serve-http` and `fg serve-ssh`
(frankengit-http-idle-connection-lockout-sd5kt, AC 4 and the control of AC 1).

For HTTP and SSH, SHA-1 and SHA-256, with stock Git as the client:
- strace lets every second accept4() of a thread fail with ECONNABORTED, then with
  EMFILE: ls-remote, clone and push keep working, and the server drains with exit 0.
- the descriptor limit of the running server is lowered until the kernel itself
  answers EMFILE: the server survives, and serves again when descriptors are free.
- one accept4() fails with EINVAL, which no waiting repairs: the server ends with an
  exit code and a message that names the failed accept.

With --old-fg, a release without the repair has to end after one ECONNABORTED and to
keep `git ls-remote` waiting behind 64 idle connections. If it doesn't, the checks
above prove nothing, and this program fails.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import re
import resource
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from http_idle_connection_lockout import (  # noqa: E402
    PRINCIPAL,
    REPO,
    TENANT,
    ServerHandle,
    exercise_git_ops,
    git_env,
    run_git,
    seed_repo,
    write_private,
)

HOST_KEY = "0123456789abcdef" * 4
MESSAGE = {"http": "accept Smart HTTP connection", "ssh": "cannot accept SSH connection"}


def traced(work: pathlib.Path, label: str, inject: str | None) -> tuple[list[str], pathlib.Path]:
    """A command prefix that records accept4() and, if asked, makes it fail. The traced program stays our own child."""
    log = work / f"accept-{label}.trace"
    prefix = ["strace", "-D", "-f", "-qq", "-o", str(log), "-e", "trace=accept4"]
    return [*prefix, *(["-e", f"inject=accept4:{inject}"] if inject else [])], log


def answers(log: pathlib.Path, error: str) -> tuple[int, int]:
    """(injected, from the kernel) accept4() calls that ended with this error."""
    lines = [line for line in log.read_text().splitlines() if f"= -1 {error} " in line]
    injected = sum("(INJECTED)" in line for line in lines)
    return injected, len(lines) - injected


class SshServer:
    """`fg serve-ssh` for one repository, with the parts of ServerHandle that the scenarios use."""

    def __init__(self, fg: str, storage: pathlib.Path, work: pathlib.Path, label: str, prefix: list[str]) -> None:
        key = work / f"client-{label}"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f", str(key)], check=True)
        public = base64.b64decode(key.with_suffix(".pub").read_text().split()[1])[-32:].hex()
        host_key, keys = work / f"host-{label}", work / f"keys-{label}"
        write_private(host_key, HOST_KEY)
        write_private(keys, f"{public} {PRINCIPAL} read,write\n")
        self.stop_file = work / f"stop-{label}"
        self.proc = subprocess.Popen(
            [*prefix, fg, "serve-ssh", str(storage), TENANT, REPO, "127.0.0.1:0", "--host-key-file", str(host_key),
             "--deploy-keys-file", str(keys), "--unowned-repositories", "--allow-receive", "--max-in-flight", "16",
             "--continuous", "--stop-file", str(self.stop_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        line = ""
        while "ssh_listening" not in line:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"serve-ssh ({label}) ended before it was ready: {self.proc.stderr.read()}")
        self.host, port = json.loads(line)["address"].rsplit(":", 1)
        self.port = int(port)
        self.url = f"ssh://git@{self.host}:{self.port}/{REPO}.git"
        self.command = (
            f"ssh -p {self.port} -i {key} -o ConnectTimeout=5 -o StrictHostKeyChecking=no "
            "-o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR"
        )

    def auth_headers(self) -> list[str]:
        os.environ["GIT_SSH_COMMAND"] = self.command
        return []

    stop = ServerHandle.stop


def serve(kind: str, fg: str, storage: pathlib.Path, work: pathlib.Path, label: str, prefix: list[str]):
    if kind == "ssh":
        return SshServer(fg, storage, work, label, prefix)
    return ServerHandle(fg, storage, work, label, prefix=prefix)


def finish(server) -> tuple[int, str]:
    """Exit code and standard error of a server that is asked to stop, if it still runs."""
    if server.proc.poll() is None:
        server.stop()
    server.proc.stdout.close()
    said = server.proc.stderr.read()
    server.proc.stderr.close()
    return server.proc.returncode, said


def repeated_error(kind, fg, git, storage, work, label, error) -> dict:
    prefix, log = traced(work, label, f"error={error}:when=2+2")
    server = serve(kind, fg, storage, work, label, prefix)
    try:
        timings = exercise_git_ops(git, server, work, label, max_secs=10.0)
        counted = server.scrape_metrics().get("frankengit_http_transient_accept_errors_total", 0) if kind == "http" else None
    finally:
        code, said = finish(server)
    injected, _ = answers(log, error)
    assert injected >= 3, f"{label}: only {injected} accept calls failed, so nothing was tested"
    assert code == 0, f"{label}: exit {code}: {said}"
    assert counted is None or counted > 0, f"{label}: the metrics count no failed accept"
    return {"case": f"{kind}_{error.lower()}", "injected": injected, "counted": counted, "timings": timings}


def descriptors_run_out(kind, fg, git, storage, work, label) -> dict:
    prefix, log = traced(work, label, None)
    server = serve(kind, fg, storage, work, label, prefix)
    idle: list[socket.socket] = []
    try:
        pid = server.proc.pid
        before = resource.prlimit(pid, resource.RLIMIT_NOFILE)
        highest = max(int(entry.name) for entry in pathlib.Path(f"/proc/{pid}/fd").iterdir())
        resource.prlimit(pid, resource.RLIMIT_NOFILE, (highest + 2, before[1]))
        idle += [socket.create_connection((server.host, server.port), timeout=5) for _ in range(12)]
        time.sleep(1.5)
        assert server.proc.poll() is None, f"{label}: the server ended when it had no descriptor left"
        for connection in idle:
            connection.close()
        resource.prlimit(pid, resource.RLIMIT_NOFILE, before)
        timings = exercise_git_ops(git, server, work, label, max_secs=10.0)
    finally:
        for connection in idle:
            connection.close()
        code, said = finish(server)
    _, real = answers(log, "EMFILE")
    assert real >= 3, f"{label}: the kernel refused only {real} accept calls, so nothing was tested"
    assert code == 0, f"{label}: exit {code}: {said}"
    return {"case": f"{kind}_no_descriptor_left", "refused_by_kernel": real, "limit": highest + 2, "timings": timings}


def permanent_error(kind, fg, storage, work, label, error="EINVAL", old=False) -> dict:
    prefix, log = traced(work, label, f"error={error}:when=20")
    server = serve(kind, fg, storage, work, label, prefix)
    try:
        server.proc.wait(timeout=20)
        by_itself = True
    except subprocess.TimeoutExpired:
        by_itself = False
    code, said = finish(server)
    injected, _ = answers(log, error)
    assert injected >= 1, f"{label}: no accept call failed, so nothing was tested"
    assert by_itself, f"{label}: the server kept running after {error}"
    assert code != 0 and MESSAGE[kind] in said, f"{label}: exit {code}: {said}"
    name = f"{kind}_{'old_release_ends_after_' if old else ''}{error.lower()}"
    return {"case": name, "exit": code, "message": said.strip().splitlines()[-1][:200]}


def old_release_waits(old_fg, git, storage, work, label) -> dict:
    server = ServerHandle(old_fg, storage, work, label)
    idle: list[socket.socket] = []
    try:
        idle += [socket.create_connection((server.host, server.port), timeout=5) for _ in range(64)]
        time.sleep(0.1)
        try:
            run_git(git, None, ["ls-remote", server.url], extra_headers=server.auth_headers(), timeout=8)
            waited = False
        except subprocess.TimeoutExpired:
            waited = True
    finally:
        for connection in idle:
            connection.close()
        finish(server)
    assert waited, f"{label}: the old release answered behind 64 idle connections, so AC 1 would prove nothing"
    return {"case": "http_old_release_locked_out", "waited_s": 8}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--old-fg")
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--work", required=True, type=pathlib.Path)
    parser.add_argument("--ndjson", required=True, type=pathlib.Path)
    args = parser.parse_args()
    for tool in ("strace", "ssh", "ssh-keygen"):
        if not shutil.which(tool):
            parser.error(f"{tool} is needed")
    assert not re.search(r"\s", str(args.work)), "GIT_SSH_COMMAND can't hold a folder with a space"
    git_env(dict(os.environ))

    count = 0
    for fmt in ("sha1", "sha256"):
        work = args.work / fmt
        work.mkdir(parents=True)
        storage = seed_repo(args.fg, args.git_oracle, work, fmt)
        steps = []
        for kind in ("http", "ssh"):
            common = (args.git_oracle, storage, work)
            steps += [
                lambda k=kind, c=common: repeated_error(k, args.fg, *c, f"{k}-aborted-{fmt}", "ECONNABORTED"),
                lambda k=kind, c=common: repeated_error(k, args.fg, *c, f"{k}-emfile-{fmt}", "EMFILE"),
                lambda k=kind, c=common: descriptors_run_out(k, args.fg, *c, f"{k}-limit-{fmt}"),
                lambda k=kind: permanent_error(k, args.fg, storage, work, f"{k}-einval-{fmt}"),
            ]
            if args.old_fg:
                steps.append(lambda k=kind: permanent_error(k, args.old_fg, storage, work, f"{k}-old-{fmt}", "ECONNABORTED", old=True))
        if args.old_fg:
            steps.append(lambda: old_release_waits(args.old_fg, args.git_oracle, storage, work, f"old-idle-{fmt}"))
        for step in steps:
            started = time.monotonic()
            record = {"format": fmt, **step(), "status": "pass"}
            record["seconds"] = round(time.monotonic() - started, 2)
            with args.ndjson.open("a", encoding="utf-8") as out:
                out.write(json.dumps(record, sort_keys=True) + "\n")
            print(json.dumps(record, sort_keys=True), file=sys.stderr)
            count += 1
    print(json.dumps({"status": "ok", "records": count}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
