#!/usr/bin/env python3
"""A local job gets the time it was given, and the limit that ends it is named (frankengit-lv8ri).

Every case runs in SHA-1 and SHA-256 with a store and run folder of its own.

  longer than 300 s   a workflow and a workspace command whose own limit allows
                      it finish, without the global `fg --timeout-secs`
  cut off             by the limit of a step, of the run, of a workspace command
                      or batch, and by the global limit: exit code, no result
                      that says success, and an error that names the limit, its
                      value and its option
  not cut off         an ordinary failure names no limit; a global limit that is
                      longer than the job's own one does not lengthen that one
  stopped             SIGINT and SIGTERM still end a job within seconds
  older release       only with --old-fg: the two long jobs are killed after
                      300 s there, so the long cases can tell the difference
"""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

TENANT, REPOSITORY, PRINCIPAL = "11" * 16, "22" * 16, "33" * 16
MAIN = "refs/heads/main"
# Far more than any limit of the short cases, so that only a limit can end it.
SLEEP = "sleep 60"
GLOBAL_OPTION = "before the command name"
RUN_LIMIT, STEP_LIMIT = "--workflow-run-timeout-secs", "--workflow-step-timeout-secs"

# name: (command, global options, options of the command, script, what must be true)
#   exit      exit code
#   names     for a workflow (limit, seconds) of the event on stderr, or None
#   says      parts of the error text of a workspace command
#   silent    parts that the error text must not contain
#   at_least, at_most  seconds that the command may take
CASES: dict[str, tuple[str, list[str], list[str], str, dict[str, Any]]] = {
    "workflow-global-limit": (
        "workflow", ["--timeout-secs", "2.5"], [], SLEEP,
        {"exit": 1, "names": ("command", "2.5"), "says": ["fg --timeout-secs 2.5", GLOBAL_OPTION, "limit of 600 s", RUN_LIMIT], "at_least": 2.4, "at_most": 20},
    ),
    "workflow-run-limit": (
        "workflow", [], [STEP_LIMIT, "3", RUN_LIMIT, "3"], "sleep 2",
        {"exit": 1, "names": ("run", "3"), "says": [RUN_LIMIT], "at_least": 2.9, "at_most": 20},
    ),
    "workflow-step-limit": (
        "workflow", [], [STEP_LIMIT, "2"], SLEEP,
        {"exit": 1, "names": ("step", "2"), "says": ["step 1 of job build", STEP_LIMIT], "at_least": 1.9, "at_most": 20},
    ),
    "workflow-longer-global-limit": (
        "workflow", ["--timeout-secs", "900"], [STEP_LIMIT, "2", RUN_LIMIT, "2"], SLEEP,
        {"exit": 1, "names": ("run", "2"), "says": [RUN_LIMIT], "silent": [GLOBAL_OPTION], "at_least": 1.9, "at_most": 20},
    ),
    "workflow-ordinary-failure": ("workflow", [], [], "exit 3", {"exit": 1, "names": None, "at_most": 20}),
    "workflow-success": ("workflow", [], [], "true", {"exit": 0, "names": None, "at_most": 20}),
    "dispatch-global-limit": (
        "dispatch", ["--timeout-secs", "2"], [], SLEEP,
        {"exit": 1, "names": ("command", "2"), "says": ["fg --timeout-secs 2", RUN_LIMIT], "at_least": 1.9, "at_most": 20},
    ),
    "workspace-global-limit": (
        "workspace", ["--timeout-secs", "2.5"], ["--timeout-secs", "1800"], SLEEP,
        {"exit": 2, "says": ["fg --timeout-secs 2.5", GLOBAL_OPTION, "limit of 1800 s", "after `workspace run`"], "at_least": 2.4, "at_most": 20},
    ),
    "workspace-own-limit": (
        "workspace", [], ["--timeout-secs", "2"], SLEEP,
        {"exit": 2, "says": ["reached its time limit of 2 s", "after `workspace run`"], "silent": [GLOBAL_OPTION], "at_least": 1.9, "at_most": 20},
    ),
    "workspace-longer-global-limit": (
        "workspace", ["--timeout-secs", "900"], ["--timeout-secs", "2"], SLEEP,
        {"exit": 2, "says": ["reached its time limit of 2 s"], "silent": [GLOBAL_OPTION], "at_least": 1.9, "at_most": 20},
    ),
    "workspace-ordinary-failure": ("workspace", [], [], "exit 3", {"exit": 2, "silent": ["time limit"], "at_most": 20}),
    "workspace-success": ("workspace", [], [], "true", {"exit": 0, "silent": ["time limit"], "at_most": 20}),
    "batch-own-limit": (
        "batch", [], ["--timeout-secs", "2"], SLEEP,
        {"exit": 2, "says": ["reached its time limit of 2 s", "after `workspace run-batch`"], "at_least": 1.9, "at_most": 20},
    ),
    "batch-global-limit": (
        "batch", ["--timeout-secs", "2"], [], SLEEP,
        {"exit": 2, "says": ["fg --timeout-secs 2", GLOBAL_OPTION], "at_least": 1.9, "at_most": 20},
    ),
    "workflow-sigint": ("workflow", [], [STEP_LIMIT, "3600", RUN_LIMIT, "3600"], SLEEP, {"exit": 1, "names": None, "signal": signal.SIGINT, "at_most": 25}),
    "workflow-sigterm": ("workflow", [], [STEP_LIMIT, "3600", RUN_LIMIT, "3600"], SLEEP, {"exit": 1, "names": None, "signal": signal.SIGTERM, "at_most": 25}),
    "workspace-sigint": ("workspace", [], ["--timeout-secs", "3600"], SLEEP, {"exit": 2, "silent": ["time limit"], "signal": signal.SIGINT, "at_most": 25}),
    "workspace-sigterm": ("workspace", [], ["--timeout-secs", "3600"], SLEEP, {"exit": 2, "silent": ["time limit"], "signal": signal.SIGTERM, "at_most": 25}),
}


def long_cases(seconds: int, old: bool) -> dict[str, tuple[str, list[str], list[str], str, dict[str, Any]]]:
    """Jobs that need longer than 300 s, with an own limit of more than that."""
    script = f"sleep {seconds}"
    limits = {"workflow": [STEP_LIMIT, "1200", RUN_LIMIT, "1800"], "workspace": ["--timeout-secs", "1800"]}
    if old:
        return {
            f"older-release-{kind}": (kind, [], own, script, {"exit": 1 if kind == "workflow" else 2, "old": True, "at_least": 299, "at_most": seconds - 5})
            for kind, own in limits.items()
        }
    return {
        f"long-{kind}": (kind, [], own, script, {"exit": 0, "names": None, "silent": ["time limit"], "at_least": seconds, "at_most": seconds + 60})
        for kind, own in limits.items()
    }


class Case:
    def __init__(self, args: argparse.Namespace, name: str, fmt: str, spec: tuple[str, list[str], list[str], str, dict[str, Any]]) -> None:
        self.kind, self.first, self.own, self.script, self.expect = spec
        self.fg = str(args.old_fg if self.expect.get("old") else args.fg)
        self.git_binary, self.fmt = str(args.git_oracle), fmt
        self.root = args.work / f"{name}-{fmt}"
        self.root.mkdir(parents=True)
        self.store, self.runs, self.began = self.root / "store", self.root / "runs", self.root / "began"
        self.runs.mkdir(mode=0o700)
        self.env = {
            "PATH": "/usr/bin:/bin", "HOME": str(self.root), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        self.checks: list[dict[str, Any]] = []

    def check(self, what: str, held: bool, detail: Any = "") -> None:
        self.checks.append({"check": what, "held": bool(held), "detail": str(detail)[-700:]})

    def run(self, *words: object) -> str:
        done = subprocess.run([str(word) for word in words], env=self.env, capture_output=True, text=True, timeout=120, check=False)
        assert done.returncode == 0, (words[:3], done.returncode, done.stderr[-500:])
        return done.stdout

    def prepare(self) -> None:
        source = self.root / "source"
        (source / "ci").mkdir(parents=True)
        # Two steps, so that a job can stay within the limit of each step and
        # still run into the limit of the run. The file tells that it began.
        step = f"      - run: echo began >> {self.began}; {self.script}\n"
        steps = step * (2 if self.script == "sleep 2" else 1)
        (source / "ci" / "job.yml").write_text(
            f"name: job\non: workflow_dispatch\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n{steps}", encoding="utf-8")
        self.run(self.git_binary, "init", "-q", "--initial-branch=main", f"--object-format={self.fmt}", source)
        self.run(self.git_binary, "-C", source, "add", ".")
        self.run(self.git_binary, "-C", source, "commit", "-qm", "job")
        self.run(self.fg, "init", self.store, TENANT, REPOSITORY, self.fmt)
        self.run(self.fg, "import", self.store, TENANT, REPOSITORY, PRINCIPAL, "seed", source / ".git")

    def command(self) -> list[str]:
        scope = [str(self.store), TENANT, REPOSITORY, MAIN]
        script = f"echo began >> {self.began}; {self.script}"
        result = ["--write", "ci/result", "--author", "T <t@example.invalid>", "--timestamp", "1700000000", "--message", "m"]
        if self.kind in ("workflow", "dispatch"):
            words = ["workflow", "run" if self.kind == "workflow" else "dispatch", *scope, "--trusted-local", "--object-format", self.fmt,
                     "--input", "ci", "--run-parent", str(self.runs), "--run-id", "0" * 31 + "1"]
            if self.kind == "workflow":
                return [*self.first, *words, "--workflow", "ci/job.yml", *self.own]
            page = json.loads(self.run(self.fg, "refs", *scope[:3], "--trusted-local", "--object-format", self.fmt))
            return [*self.first, *words, "--workflow", "ci", "--event", "workflow_dispatch", "--expected-head", page["snapshot_token"],
                    "--expected-commit", page["references"][0]["tip"], *self.own]
        if self.kind == "workspace":
            return [*self.first, "workspace", "run", *scope, str(self.runs), "0" * 31 + "1", "result.bundle", "--trusted-local", "--read", "ci",
                    *result, *self.own, "--", "/bin/sh", "-c", f"{script}; code=$?; echo done > ci/result; exit $code" if self.script != "exit 3" else script]
        jobs = [
            {"workspace_id": f"{number:032x}", "bundle": f"{number}.bundle", "writes": ["ci/result"], "author": "T <t@example.invalid>",
             "timestamp": 1700000000, "message": "m", "program": "/bin/sh", "args": ["-c", script]}
            for number in (1, 2)
        ]
        (self.root / "jobs.json").write_text(json.dumps({"jobs": jobs}), encoding="utf-8")
        return [*self.first, "workspace", "run-batch", *scope, str(self.runs), "--trusted-local", "--read", "ci", *self.own, "--spec", str(self.root / "jobs.json")]

    def judge(self) -> None:
        self.prepare()
        words = self.command()
        begun = time.monotonic()
        child = subprocess.Popen([self.fg, *words], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            if wanted := self.expect.get("signal"):
                while not self.began.exists() and child.poll() is None and time.monotonic() - begun < 60:
                    time.sleep(0.02)
                self.check("the job began before the signal", self.began.exists())
                child.send_signal(wanted)
                begun = time.monotonic()
            out, err = child.communicate(timeout=self.expect["at_most"] + 60)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()
        took = time.monotonic() - begun
        self.check("exit code", child.returncode == self.expect["exit"], f"{child.returncode}: {err}")
        self.check("time", self.expect.get("at_least", 0) <= took <= self.expect["at_most"], f"{took:.1f} s")
        self.check("every script ran once", self.runs_of_script(), self.began.read_text() if self.began.exists() else "none")
        bundles = [path.name for path in self.runs.glob("*.bundle")]
        if self.kind in ("workflow", "dispatch"):
            self.judge_workflow(out, err)
        else:
            self.check("a bundle exists exactly when the command succeeded", bool(bundles) == (self.expect["exit"] == 0), bundles)
        if "old" not in self.expect:
            for part in self.expect.get("says", []):
                self.check(f"stderr says {part!r}", part in err, err)
            for part in self.expect.get("silent", []):
                self.check(f"stderr does not say {part!r}", part not in err, err)

    def runs_of_script(self) -> bool:
        lines = self.began.read_text().splitlines() if self.began.exists() else []
        most = 2 if self.kind == "batch" or self.script == "sleep 2" else 1
        return 1 <= len(lines) <= most

    def judge_workflow(self, out: str, err: str) -> None:
        reports = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
        self.check("one result on stdout", len(reports) == 1, out)
        if reports:
            result = reports[0].get("run") or reports[0].get("dispatch") or {}
            self.check("the result says success exactly when the command succeeded",
                       result.get("succeeded") is (self.expect["exit"] == 0), json.dumps(result))
        if "old" in self.expect:
            return
        events = [json.loads(line) for line in err.splitlines() if line.startswith("{")]
        limits = [(event["limit"], event["limit_seconds"]) for event in events if event.get("type") == "workflow_time_limit"]
        wanted = self.expect["names"]
        self.check(f"stderr names the limit {wanted}", limits == ([wanted] if wanted else []), err)


def one_case(args: argparse.Namespace, name: str, fmt: str, spec: Any) -> dict[str, Any]:
    begun = time.monotonic()
    case = Case(args, name, fmt, spec)
    try:
        case.judge()
    except Exception as error:  # noqa: BLE001  # one broken case must not hide the others
        case.check("the case ran to its end", False, repr(error))
    return {
        "case": name, "object_format": fmt, "seconds": round(time.monotonic() - begun, 1),
        "ok": all(check["held"] for check in case.checks), "checks": case.checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--old-fg", type=Path, help="a release from before the fix, for the control")
    parser.add_argument("--long-seconds", type=int, default=330, help="how long the long jobs take; 0 leaves them out")
    parser.add_argument("--at-once", type=int, default=6)
    parser.add_argument("--only", action="append")
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args()
    if args.long_seconds and args.long_seconds < 310:
        parser.error("--long-seconds must be at least 310, or 0")
    args.fg = args.fg.resolve(strict=True)
    args.old_fg = args.old_fg and args.old_fg.resolve(strict=True)
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    slow = long_cases(args.long_seconds, False) if args.long_seconds else {}
    if args.long_seconds and args.old_fg:
        slow |= long_cases(args.long_seconds, True)
    cases = {name: spec for name, spec in (slow | CASES).items() if not args.only or name in args.only}
    rows = []
    # The long jobs only sleep, so they do not take places from the short ones.
    places = args.at_once + 2 * sum(name in slow for name in cases)
    with ThreadPoolExecutor(places) as pool, args.ndjson.open("w", encoding="utf-8") as log:
        jobs = [pool.submit(one_case, args, name, fmt, spec) for name, spec in cases.items() for fmt in ("sha1", "sha256")]
        for done in as_completed(jobs):
            row = done.result()
            rows.append(row)
            print(json.dumps(row, sort_keys=True), file=log, flush=True)
            print("ok  " if row["ok"] else "FAIL", row["case"], row["object_format"], row["seconds"], "s", flush=True)
            for check in row["checks"]:
                if not check["held"]:
                    print(f"     {check['check']}: {check['detail']}", flush=True)
    summary = {
        "schema": "frankengit-job-time-limits-v1",
        "cases": len(rows), "failed": sum(not row["ok"] for row in rows),
        "checks": sum(len(row["checks"]) for row in rows),
        "long_seconds": args.long_seconds, "older_release": bool(args.old_fg),
        "ok": bool(rows) and all(row["ok"] for row in rows),
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
