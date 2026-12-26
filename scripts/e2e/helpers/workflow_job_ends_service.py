#!/usr/bin/env python3
"""One bad workflow job must not end the Git server (frankengit-tynhx).

Every case runs in SHA-1 and SHA-256 with a store, a run folder and an
`fg serve-http` of its own, and with a workflow that is the same for every
commit; only the scripts that it calls differ.

  ended by force   step-limit, run-limit, attempt-limit, output-limit,
                   output-limit-running, signal, leftover-process
  ended by a stop  stop-file, sigterm (of the server, during a job)
  killed           SIGKILL of the server during a job
  controls         ordinary-failure, success
  unseen-end       only with --unseen-end-fg: a build in which the runner cannot
                   see the forced end of a job
  older-build      only with --old-fg: an event that such a build left behind

Each job writes one line to a file outside its workspace, so a repeated script
shows. The scripts of a case are followed by a harmless commit in the same run
folder, whose green check must open the branch that the red one kept closed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import signal
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().with_name(f"{name}.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = _load("stale_wal_index")
outage = _load("index_maintenance_outage")

SCOPE = (base.TENANT_ID, base.REPO_ID)
OWNER = "44444444444444444444444444444444"
MAIN, RELEASE = "refs/heads/main", "refs/heads/release"
# Eight steps, so that a job can stay within the limit of each step and still
# run into the limit of the run or of the attempt.
WORKFLOW = (
    "name: job\non: push\njobs:\n  a:\n    runs-on: fgit-trusted-local\n    steps:\n"
    "      - run: . ./ci/first.sh\n" + "      - run: . ./ci/later.sh\n" * 7
    # It needs nothing from the first job, so only the way that one ends can stop it.
    + "  b:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: exit 0\n"
)
LONG = "sleep 45"
MANY_BYTES = "head -c 300000 /dev/zero | tr '\\0' x"
# name: first step, later steps, limits (step, run, attempt), conclusion of the check.
# The harmless commit that follows runs under the same limits, on a busy computer too.
JOBS: dict[str, tuple[str, str, tuple[int, int, int], str]] = {
    "step-limit": (LONG, "true", (10, 60, 90), "timed_out"),
    "run-limit": ("sleep 5", "sleep 5", (25, 25, 60), "timed_out"),
    "attempt-limit": ("sleep 5", "sleep 5", (25, 60, 25), "cancelled"),
    "output-limit": (MANY_BYTES, "true", (40, 60, 90), "failure"),
    "output-limit-running": (f"{MANY_BYTES}; {LONG}", "true", (40, 60, 90), "failure"),
    "signal": ("kill -SEGV $$", "true", (40, 60, 90), "failure"),
    "leftover-process": ("sleep 45 &\ntrue", "true", (40, 60, 90), "failure"),
    "stop-file": (LONG, "true", (60, 80, 90), "cancelled"),
    "sigterm": (LONG, "true", (60, 80, 90), "cancelled"),
    "ordinary-failure": ("exit 3", "true", (40, 60, 90), "failure"),
    "success": ("true", "true", (40, 60, 90), "success"),
    "killed": (LONG, "true", (60, 80, 90), ""),
    "unseen-end": (LONG, "true", (10, 60, 90), ""),
    "older-build": (LONG, "true", (10, 60, 90), ""),
}


def alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state.rsplit(") ", 1)[1][0] not in "ZX"


class Case:
    def __init__(self, args: argparse.Namespace, name: str, fmt: str) -> None:
        self.args, self.name, self.fmt = args, name, fmt
        self.root = args.work / f"{name}-{fmt}"
        self.root.mkdir(parents=True)
        self.first, self.later, self.limits, self.conclusion = JOBS[name]
        self.home, self.work, self.store, self.runs = (
            self.root / part for part in ("home", "source", "store", "runs")
        )
        for folder in (self.home, self.work):
            folder.mkdir()
        self.runs.mkdir(mode=0o700)
        self.effects, self.pids = self.root / "effects", self.root / "pids"
        self.checks: list[dict[str, Any]] = []
        self.started = self.commands = self.pulls = 0
        self.expected: list[str] = []
        self.git("init", "-q", "--initial-branch=main", f"--object-format={fmt}")
        (self.work / "readme").write_text("release\n", encoding="utf-8")
        self.base = self.commit("release")
        self.git("branch", "release")
        self.bad = self.commit_job(name, self.first, self.later)
        self.fg("init", *SCOPE, fmt)
        self.fg("import", *SCOPE, OWNER, "seed", str(self.work))
        header = self.fg(
            "serve-http", *SCOPE, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"
        ).stdout.strip()
        self.incarnation = header.split()[-1]
        digest = outage.hashlib.sha256(base.BEARER_TOKEN.encode()).hexdigest()
        self.credentials = self.root / "credentials"
        self.credentials.write_text(f"{header}\n{digest} {OWNER} read,receive\n", encoding="utf-8")
        self.credentials.chmod(0o600)

    def check(self, what: str, held: bool, detail: Any = "") -> bool:
        self.checks.append({"check": what, "held": bool(held), "detail": str(detail)[-600:]})
        return bool(held)

    def git(self, *words: object, fails: bool = False) -> Any:
        done = base.run_cmd(
            [str(self.args.git_oracle), *map(str, words)],
            cwd=self.work, env=base.git_env(self.home, auth=True),
        )
        assert fails or done.returncode == 0, (words, done.stderr)
        return done

    def fg(self, command: str, *words: object, code: int | None = 0, binary: Path | None = None) -> Any:
        """One local command; `serve` words such as `workflow events` come joined by a space."""
        head = command.split(" ")
        done = base.run_cmd([str(binary or self.args.fg), *head, str(self.store), *map(str, words)], cwd=self.root)
        assert code is None or done.returncode == code, (command, words, done.returncode, done.stdout, done.stderr)
        return done

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def commit_job(self, mark: str, first: str, later: str) -> str:
        folder = self.work / "ci"
        folder.mkdir(exist_ok=True)
        (folder / "job.yml").write_text(WORKFLOW, encoding="utf-8")
        (folder / "first.sh").write_text(
            f"echo $$ >> '{self.pids}'\necho {mark} >> '{self.effects}'\n{first}\n", encoding="utf-8"
        )
        (folder / "later.sh").write_text(f"{later}\n", encoding="utf-8")
        return self.commit(mark)

    def executed(self) -> list[str]:
        return self.effects.read_text(encoding="ascii").splitlines() if self.effects.exists() else []

    def open_pull(self, tip: str) -> int:
        self.pulls += 1
        self.fg(
            "pr open", *SCOPE, self.pulls, "--trusted-local", "--principal", OWNER,
            "--idempotency-key", f"open-{self.pulls}", "--expected-version", "0",
            "--source-ref", MAIN, "--target-ref", RELEASE, "--expected-source", tip,
            "--expected-target", self.base, "--title", f"Job {self.pulls}", "--body", "checks",
            "--object-format", self.fmt,
        )
        return self.pulls

    def reported(self, pull: int) -> list[dict[str, Any]]:
        done = self.fg("pr checks", *SCOPE, pull, "--trusted-local", "--object-format", self.fmt)
        page = json.loads(done.stdout)
        assert page["complete"] and page["source_current"], page
        return page["checks"]

    def merge(self, pull: int, tip: str) -> tuple[bool, str]:
        done = self.fg(
            "pr fast-forward", *SCOPE, pull, "--trusted-local", "--principal", OWNER,
            "--idempotency-key", f"merge-{pull}", "--expected-version", "1", "--source-ref", MAIN,
            "--expected-source", tip, "--target-ref", RELEASE, "--expected-target", self.base,
            "--object-format", self.fmt, code=None,
        )
        if done.returncode == 0:
            self.base = tip
        return done.returncode == 0, done.stdout + done.stderr

    def require_check(self, graph: str) -> None:
        self.fg(
            "protection set", *SCOPE, "--trusted-local", "--principal", OWNER, "--admin", OWNER,
            "--idempotency-key", "require", "--expected-version", "0", "--expected-epoch", "1",
            "--object-format", self.fmt, "--require-check", f"{RELEASE}:{MAIN}:{OWNER}:{graph}:a",
        )

    def events(self, *words: str, code: int | None) -> dict[str, Any]:
        action = "settle" if words else "list"
        done = self.fg(
            f"workflow events {action}", *SCOPE, "--trusted-local", "--run-parent", self.runs,
            "--object-format", self.fmt, *words, code=code,
        )
        return json.loads(done.stdout)

    def wait(self, what: str, done: Callable[[], bool], server: Server | None) -> bool:
        begun = time.monotonic()
        while not (held := done()) and time.monotonic() - begun < self.args.patience:
            if server is not None and not server.process.running():
                break
            time.sleep(0.05)
        said = "" if server is None else server.process.said()
        return self.check(what, held, f"{time.monotonic() - begun:.1f} s; {said}")


class Server:
    """`fg serve-http` with the workflow part, publishing its checks."""

    def __init__(self, case: Case, binary: Path) -> None:
        self.case = case
        self.stop_file = case.root / f"stop-{case.started}"
        step, run, attempt = case.limits
        self.process = outage.Process(
            case,
            [
                str(binary), "serve-http", str(case.store), *SCOPE, "127.0.0.1:0", "--trusted-local",
                "--credentials-file", str(case.credentials), "--allow-receive", "--continuous",
                "--stop-file", str(self.stop_file), "--expected-incarnation", case.incarnation,
                "--metrics-address", "127.0.0.1:0", "--workflow-trusted-local",
                "--workflow-format", case.fmt, "--workflow-ref", MAIN, "--workflow-dir", "ci",
                "--workflow-input", "ci", "--workflow-run-parent", str(case.runs),
                "--workflow-interval-ms", "100", "--workflow-attempt-timeout-secs", str(attempt),
                "--workflow-step-timeout-secs", str(step), "--workflow-run-timeout-secs", str(run),
                "--workflow-publish-checks", "--workflow-principal", OWNER,
            ],
            None,
        )
        ready = self.process.line()
        self.url, self.metrics_url = ready["url"], ready["metrics_url"]

    def answers(self, when: str) -> None:
        done = self.case.git("ls-remote", self.url, MAIN, fails=True)
        self.case.check(f"Git answers {when}", MAIN in done.stdout, done.stderr + self.process.said())

    def push(self) -> None:
        done = self.case.git("push", "-q", self.url, f"HEAD:{MAIN}", fails=True)
        self.case.check("a push is accepted", done.returncode == 0, done.stderr)

    def metric(self, name: str) -> int:
        request = urllib.request.Request(self.metrics_url, headers={"User-Agent": outage.USER_AGENT})
        with urllib.request.urlopen(request, timeout=30) as reply:
            text = reply.read().decode()
        sample = f"frankengit_workflow_service_{name} "
        return int(next(l for l in text.splitlines() if l.startswith(sample)).rsplit(" ", 1)[1])

    def stop(self, *, by_signal: bool = False) -> dict[str, Any]:
        """Stop the server and return what its workflow part said at the end."""
        self.case.check("the server runs until it is stopped", self.process.running(), self.process.said())
        if by_signal:
            self.process.child.send_signal(signal.SIGTERM)
        else:
            self.stop_file.write_text("stop\n", encoding="utf-8")
        code = self.process.ended()
        rows = []
        while (line := self.process.lines.get(timeout=30)) is not None:
            rows.append(json.loads(line))
        drained = [row for row in rows if row.get("type") == "workflow_service_drained"]
        self.case.check("the stop is orderly", code in (0, 1) and len(drained) == 1, (code, self.process.said()))
        return drained[0] if drained else {}


def red_check(case: Case, server: Server, pull: int) -> None:
    """The one check of the commit names how its job ended, and keeps the branch closed."""
    if not case.wait("both jobs get a check", lambda: len(case.reported(pull)) == 2, server):
        return
    found = {check["job"]: check["conclusion"] for check in case.reported(pull)}
    case.check(f"the check says {case.conclusion}", found.get("a") == case.conclusion, found)
    # The other job starts only if the first one ended by itself. A job that
    # printed too much may do that before the server gets to it.
    kept = bool(kept_folders(case))
    case.check("the folder of a job ended by force is kept, and no other",
               kept == (case.name not in ("ordinary-failure", "success"))
               or case.name == "output-limit", case.runs)
    case.check("the other job runs only after an orderly end",
               found.get("b") == ("cancelled" if kept else "success"), found)
    case.require_check(case.reported(pull)[0]["graph_root"])
    merged, said = case.merge(pull, case.bad)
    if case.conclusion == "success":
        case.check("the green check opens the branch", merged, said)
    else:
        case.check(
            "the required check stays unmet",
            not merged and "ProtectedRefTransitionDenied" in said, said,
        )


def healthy(case: Case, server: Server) -> None:
    """A harmless commit after it, in the same run folder and without a restart."""
    tip = case.commit_job("harmless", "true", "true")
    server.push()
    pull = case.open_pull(tip)
    if case.wait("the next commit gets its checks", lambda: len(case.reported(pull)) == 2, server):
        found = case.reported(pull)
        case.check("the next commit is green", [c["conclusion"] for c in found] == ["success"] * 2, found)
        if case.conclusion not in ("", "success"):
            merged, said = case.merge(pull, tip)
            case.check("the green check opens the branch", merged, said)
    case.expected.append("harmless")
    case.check("every job ran once", case.executed() == case.expected, case.executed())
    case.check("the workflow part runs", server.metric("running") == 1, server.process.said())


def kept_folders(case: Case) -> list[Path]:
    return sorted(case.runs.glob("watch-*/event-*/dispatch-*/workflow-*/job-*"))


def after_restart(case: Case) -> None:
    folders = kept_folders(case)
    server = Server(case, case.args.fg)
    server.answers("after a restart")
    time.sleep(1.5)
    case.check("a restart repeats no job", case.executed() == case.expected, case.executed())
    case.check("a restart keeps the folders", kept_folders(case) == folders, folders)
    told = server.stop()
    case.check("the restart has nothing to settle", told.get("dispatched") == 0
               and told.get("requires_reconciliation") is False and told.get("service_failed") is False, told)


def ended_job(case: Case) -> None:
    """A job that ends by itself, by a limit, by a signal, or with the server."""
    pull = case.open_pull(case.bad)
    server = Server(case, case.args.fg)
    server.answers("at the start")
    case.expected = [case.name]
    case.wait("the job starts", lambda: bool(case.executed()), server)
    server.answers("while the job runs or right after it")
    if case.name in ("stop-file", "sigterm"):
        told = server.stop(by_signal=case.name == "sigterm")
        case.check("the stopped job is settled", told.get("requires_reconciliation") is False
                   and told.get("non_green") is True and told.get("service_failed") is False, told)
        case.check("the stop ended the job", not any(map(alive, map(int, case.pids.read_text().split()))))
        server = Server(case, case.args.fg)
        server.answers("after the stop")
    red_check(case, server, pull)
    server.answers("after the job")
    listed = case.events(code=0)
    case.check("no event is without a result", listed["unfinished"] == [] and listed["settled"] == 1, listed)
    healthy(case, server)
    # An attempt that is out of time has none left to publish the check either.
    # The workflow part then starts again by itself and does that.
    case.check("the workflow part was not interrupted",
               server.metric("interruptions_total") <= (case.name == "attempt-limit"), server.process.said())
    server.answers("at the end")
    server.stop()
    after_restart(case)


def unfinished_event(case: Case) -> None:
    """An event whose job nobody saw end: Git goes on, and an operator settles it."""
    case.expected = [case.name]
    pull = case.open_pull(case.bad)
    binary = {"unseen-end": case.args.unseen_end_fg, "older-build": case.args.old_fg}.get(case.name)
    server = Server(case, binary or case.args.fg)
    case.wait("the job starts", lambda: bool(case.executed()), server)
    if case.name == "killed":
        server.process.child.kill()
        server.process.ended()
    elif case.name == "older-build":
        # Such a build ends its whole server here; that is the defect.
        case.check("the older build ended its server", server.process.ended() not in (0, 1), server.process.said())
    if case.name != "unseen-end":
        server = Server(case, case.args.fg)
    server.answers("with an event that has no result")
    case.wait("the metrics show the interruption", lambda: server.metric("running") == 0
              and server.metric("interruptions_total") > 0, server)
    case.check("stderr names the way out", "fg workflow events list" in server.process.said(), server.process.said())
    listed = case.events(code=1)
    states = [event["state"] for event in listed["unfinished"]]
    if not case.check("one event is listed as blocked", states == ["blocked"] and listed["blocked"] == 1, listed):
        server.stop()
        return
    event = listed["unfinished"][0]
    case.check("no check was published", case.reported(pull) == [], pull)
    time.sleep(1.5)
    case.check("the job is not repeated", case.executed() == case.expected, case.executed())
    server.answers("while the event is blocked")
    # What the documentation asks of an operator: end what still runs first.
    for pid in map(int, case.pids.read_text().split()):
        if alive(pid):
            os.killpg(pid, signal.SIGKILL)
    folders = kept_folders(case)
    settled = case.events("--event", event["event_id"], "--not-successful", code=0)
    case.check("the event is settled as not successful", settled["result"] == "not_successful"
               and settled["scripts_started"] is False and settled["files_removed"] is False, settled)
    case.check("a second settlement is refused",
               case.fg("workflow events settle", *SCOPE, "--trusted-local", "--run-parent", case.runs,
                       "--object-format", case.fmt, "--event", event["event_id"], "--not-successful",
                       code=None).returncode == 2)
    case.wait("the workflow part goes on by itself", lambda: server.metric("running") == 1, server)
    time.sleep(1.0)
    case.check("the settled commit is not green",
               all(check["conclusion"] != "success" for check in case.reported(pull)), case.reported(pull))
    case.check("the folder of the job is kept", bool(folders) and kept_folders(case) == folders, folders)
    healthy(case, server)
    listed = case.events(code=0)
    case.check("no event is without a result", listed["unfinished"] == [] and listed["settled"] == 2, listed)
    server.stop()
    after_restart(case)


def one_case(args: argparse.Namespace, name: str, fmt: str) -> dict[str, Any]:
    begun, case = time.monotonic(), None
    checks: list[dict[str, Any]] = []
    try:
        case = Case(args, name, fmt)
        checks = case.checks
        (unfinished_event if name in ("killed", "unseen-end", "older-build") else ended_job)(case)
    except Exception as error:  # noqa: BLE001 - a row must say why a case broke off
        checks.append({"check": "the case is complete", "held": False, "detail": repr(error)[-900:]})
    finally:
        if case is not None and case.pids.exists():
            for pid in map(int, case.pids.read_text().split()):
                if alive(pid) and os.getpgid(pid) == pid:
                    os.killpg(pid, signal.SIGKILL)
    return {
        "case": name, "object_format": fmt, "seconds": round(time.monotonic() - begun, 1),
        "ok": bool(checks) and all(check["held"] for check in checks), "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--unseen-end-fg", type=Path)
    parser.add_argument("--old-fg", type=Path)
    parser.add_argument("--patience", type=float, default=90.0, help="seconds for one expected change")
    parser.add_argument("--at-once", type=int, default=8)
    parser.add_argument("--only", action="append", choices=sorted(JOBS))
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args()
    args.fg = args.fg.resolve(strict=True)
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    left_out = {"unseen-end": args.unseen_end_fg, "older-build": args.old_fg}
    names = args.only or [name for name in JOBS if left_out.get(name, args.fg)]
    rows = []
    with ThreadPoolExecutor(args.at_once) as pool, args.ndjson.open("w", encoding="utf-8") as log:
        jobs = [pool.submit(one_case, args, name, fmt) for name in names for fmt in ("sha1", "sha256")]
        for done in as_completed(jobs):
            row = done.result()
            rows.append(row)
            print(json.dumps(row, sort_keys=True), file=log, flush=True)
            print("ok  " if row["ok"] else "FAIL", row["case"], row["object_format"], row["seconds"], "s")
            for check in row["checks"]:
                if not check["held"]:
                    print(f"     {check['check']}: {check['detail']}", flush=True)
    summary = {
        "schema": "frankengit-workflow-job-ends-service-v1",
        "cases": len(rows), "failed": sum(not row["ok"] for row in rows),
        "checks": sum(len(row["checks"]) for row in rows),
        "not_run": sorted(set(JOBS) - set(names)), "ok": all(row["ok"] for row in rows),
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
