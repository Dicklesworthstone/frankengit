#!/usr/bin/env python3
"""Run both missed branch trees and publish their exact historical checks.

Every operation uses a fresh native fg process. Fixtures are independently
encoded Git objects; workflow execution and canonical admission are real.
"""

import json
from pathlib import Path
import shlex
import subprocess
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pull_request_smoke import PRINCIPAL, REPOSITORY, SOURCE, TARGET, TENANT, commit, identity


class Campaign:
    def __init__(self, binary, root):
        self.binary = binary
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.sequence = 0

    def invoke(self, label, arguments, code=0):
        self.sequence += 1
        stem = self.root / f"{self.sequence:03d}-{label}"
        with stem.with_suffix(".out").open("wb") as out, stem.with_suffix(".err").open("wb") as err:
            result = subprocess.run([self.binary, *map(str, arguments)], stdout=out, stderr=err, timeout=90)
        output, error = stem.with_suffix(".out").read_bytes(), stem.with_suffix(".err").read_bytes()
        if error:
            sys.stderr.buffer.write(error)
            sys.stderr.buffer.flush()
        assert result.returncode == code, (label, result.returncode, code, output, error)
        return output

    def rows(self, label, arguments, code=0):
        return [json.loads(line) for line in self.invoke(label, arguments, code).splitlines()]


def fixture(path, algorithm, effects, event="push"):
    (path / "refs/heads").mkdir(parents=True)
    (path / "HEAD").write_text(f"ref: {TARGET}\n")
    (path / "config").write_text(
        "[core]\nbare=true\nrepositoryformatversion="
        + ("1\n[extensions]\nobjectformat=sha256\n" if algorithm == "sha256" else "0\n")
    )

    def store(kind, body):
        oid = identity(algorithm, kind, body)
        destination = path / "objects" / oid[:2] / oid[2:]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(zlib.compress(f"{kind} {len(body)}\0".encode() + body))
        return oid

    workflow = (f"name: ordered-ancestor\non: {event}\njobs:\n  build:\n"
                "    runs-on: fgit-trusted-local\n    steps:\n"
                f"      - run: cat ci/input.txt >> {shlex.quote(str(effects))}\n").encode()
    script = store("blob", workflow)
    base = store("commit", commit(store("tree", b""), [], "base"))
    tips, predecessor = [], base
    for marker in (b"anchor\n", b"first\n", b"second\n"):
        content = store("blob", marker)
        ci = store("tree", b"100644 build.yml\0" + bytes.fromhex(script)
                   + b"100644 input.txt\0" + bytes.fromhex(content))
        root = store("tree", b"40000 ci\0" + bytes.fromhex(ci))
        predecessor = store("commit", commit(root, [predecessor], marker.decode().strip()))
        tips.append(predecessor)
    for reference, tip in ((TARGET, base), (SOURCE, tips[0]), ("refs/heads/future", tips[2])):
        (path / reference).write_text(tip + "\n")
    return base, tips


def run(campaign, algorithm, pull_request=False):
    home = campaign.root / algorithm
    home.mkdir()
    node, source, runs, effects = (home / name for name in ("node", "source", "runs", "effects"))
    runs.mkdir(mode=0o700)
    base, (anchor, first, second) = fixture(
        source, algorithm, effects, "pull_request" if pull_request else "push")
    scope = [node, TENANT, REPOSITORY]
    campaign.invoke("init", ["init", *scope, algorithm])
    campaign.invoke("import", ["import", *scope, PRINCIPAL, "ancestor-watch-fixture", source])
    header = campaign.invoke("incarnation", ["serve-http", *scope, "127.0.0.1:0",
                              "--trusted-local", "--print-credentials-header"]).decode().split()
    assert header[:3] == ["frankengit-http-credentials-v1", TENANT, REPOSITORY] and len(header) == 4
    watch = ["workflow", "watch", *scope, SOURCE, "--trusted-local", "--workflow", "ci",
             "--input", "ci", "--run-parent", runs, "--object-format", algorithm,
             "--ordered-branch-updates", "--publish-checks", "--principal-id", PRINCIPAL,
             "--expected-incarnation", header[3], "--allow-ancestor-checks"]

    def transition(action, previous, source_tip, label):
        campaign.invoke(label, ["pr", action, *scope, "7", "--trusted-local", "--principal",
            PRINCIPAL, "--idempotency-key", label, "--expected-version", str(previous),
            "--source-ref", SOURCE, "--target-ref", TARGET, "--expected-source", source_tip,
            "--expected-target", base, "--title", "Current source checks",
            "--body", "Old checks remain historical", "--object-format", algorithm])

    if pull_request:
        transition("open", 0, anchor, "initial-pr")
        watch.extend(["--pull-request", "7"])
    initial = campaign.rows("publish-anchor", watch)
    assert initial[-1]["dispatched"] == initial[-1]["committed_check_decisions"] == 1
    assert effects.read_text() == "anchor\n"

    for index, (old, new) in enumerate(((anchor, first), (first, second))):
        receipt, = campaign.rows("offline-update", ["branch", "update", *scope, "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", f"offline-{index}", "--ref", SOURCE,
            "--expected-tip", old, "--target", new, "--object-format", algorithm])
        assert receipt["command_committed"]
    # Refresh PR metadata after both source changes. In PR mode the cursor must
    # still remember the settled source batch across that version change.
    transition("update" if pull_request else "open", 1 if pull_request else 0, second, "current-pr")
    position = ["pr", "list", *scope, "--trusted-local", "--object-format", algorithm]
    before = campaign.invoke("before-mode-change", position)
    default = [value for value in watch if value != "--allow-ancestor-checks"]
    refused = campaign.rows("refuse-restart-with-another-policy", default, 2)
    assert refused[-1]["requires_reconciliation"] and refused[-1]["dispatched"] == 0
    assert refused[-1]["committed_check_decisions"] == 0
    assert "reporting identity" in refused[-1]["operation_error"], refused
    assert effects.read_text() == "anchor\n"
    assert campaign.invoke("after-mode-change", position) == before

    caught = campaign.rows("publish-both-offline-updates", [*watch, "--polls", 2, "--interval-ms", 10])
    summary = caught[-1]
    assert summary["dispatched"] == summary["committed_check_decisions"] == 2
    assert summary["refused_check_decisions"] == 0 and not summary["non_green"]
    assert not summary["requires_reconciliation"] and summary["node_closed"]
    assert summary["check_source_policy"] == "reachable_branch_ancestor"
    polls = [row["poll"] for row in caught if row["type"] == "workflow_watch_poll"]
    assert [poll["event"]["commit"] for poll in polls] == [first, second]
    if pull_request:
        assert all(poll["event"]["pull_request"]["number"] == "7"
                   and poll["event"]["pull_request"]["version"] == "2"
                   and poll["event"]["pull_request"]["recorded_source_commit"] == second
                   for poll in polls)
    manifests = [row for row in caught if row["type"] == "workflow_check_set"]
    assert len(manifests) == 2
    assert all(row["source_policy"] == "reachable_branch_ancestor" for row in manifests)
    checks = [check for row in manifests for check in row["checks"]]
    assert [check["source_commit"] for check in checks] == [first, second]
    assert all(check["source_ref_hex"] == SOURCE.encode().hex()
               and check["conclusion"] == "success" for check in checks)
    decisions = [row for row in caught if row["type"] == "workflow_check_set_decision"]
    assert len(decisions) == 2 and all(row["command_committed"] for row in decisions)
    assert len({row["tx_id"] for row in decisions}) == 2
    assert [row["check_id"] for row in decisions] == [row["check_id"] for row in checks]
    assert effects.read_text() == "anchor\nfirst\nsecond\n"

    page, = campaign.rows("current-pr-checks", ["pr", "checks", *scope, "7", "--trusted-local",
                                               "--object-format", algorithm])
    assert page["source_current"] and page["source_tip"] == second
    assert [row["id"] for row in page["checks"]] == [checks[1]["check_id"]]
    assert page["checks"][0]["conclusion"] == "success"
    assert page["merge_permission"] is None

    # Losing the local acknowledgement must recover the very same historical
    # canonical decision. It must not execute or publish a replacement result.
    event, = [entry for entry in runs.glob("watch-*/event-*")
              if json.loads((entry / "event.json").read_bytes())["commit"] == first]
    acknowledgement = (event / "reported").read_bytes()
    (event / "reported").unlink()
    before = campaign.invoke("before-historical-recovery", position)
    recovered = campaign.rows("recover-original-historical-check", watch)
    restored, = [row for row in recovered if row["type"] == "workflow_check_set_decision"]
    assert restored == decisions[0]
    assert recovered[-1]["dispatched"] == 0 and recovered[-1]["committed_check_decisions"] == 1
    assert (event / "reported").read_bytes() == acknowledgement
    assert campaign.invoke("after-historical-recovery", position) == before
    repeated = campaign.rows("repeat-settled-watch", watch)
    assert repeated[-1]["dispatched"] == repeated[-1]["committed_check_decisions"] == 0
    assert campaign.invoke("after-repeat", position) == before
    assert effects.read_text() == "anchor\nfirst\nsecond\n"
    return {"format": algorithm,
            "case": "ordered-pr-ancestor-checks" if pull_request else "ordered-ancestor-checks",
            "first": first, "second": second,
            "historical_check": checks[0]["check_id"], "current_check": checks[1]["check_id"],
            "mode_change_refused_before_execution": True, "original_decision_recovered": True,
            "reexecution_count": 0, "current_pr_excludes_ancestor_check": True}


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "pull-request"):
        raise SystemExit("usage: workflow_watch_ancestor_checks.py FG OUTPUT [pull-request]")
    campaign = Campaign(sys.argv[1], Path(sys.argv[2]))
    results = []
    for algorithm in ("sha1", "sha256"):
        result = run(campaign, algorithm, pull_request=len(sys.argv) == 4)
        results.append(result)
        print(json.dumps(result), flush=True)
    (campaign.root / "results.json").write_text(json.dumps(results, indent=2) + "\n")
