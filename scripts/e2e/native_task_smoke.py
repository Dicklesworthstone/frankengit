#!/usr/bin/env python3
"""Native task ownership across fresh fg processes and actual authority changes.

Requires the built native binary. There is no simulated transport, authority,
task store, or process in this campaign.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time


TENANT = "11" * 16
REPOSITORY = "22" * 16
SPONSOR = "33" * 16


def run_case(fg, directory, fmt):
    directory.mkdir(mode=0o700)
    node, task = directory / "node", directory / "task"
    task.mkdir(mode=0o700)
    definition, marker = directory / "definition.json", directory / "must-not-execute"
    definition.write_text(json.dumps({
        "name": "native-durable-task",
        "objective": "Preserve durable ownership through process restarts.",
        "acceptance": "Original requests reconcile without renewing their grants.",
        "paths": ["crates/fgit-agent/src/native_tasks.rs"],
        "checks": [f"touch {marker}"],
    }))
    calls = 0

    def invoke(arguments, expected=0, decode=True):
        nonlocal calls
        calls += 1
        result = subprocess.run(
            [str(fg), *map(str, arguments)], capture_output=True, timeout=90,
        )
        assert result.returncode == expected, (
            f"command {arguments[:4]} returned {result.returncode}, expected {expected}\n"
            f"stdout={result.stdout.decode(errors='replace')}\n"
            f"stderr={result.stderr.decode(errors='replace')}"
        )
        return json.loads(result.stdout) if decode else result

    def source():
        return invoke(["issue", "list", node, TENANT, REPOSITORY,
                       "--trusted-local", "--object-format", fmt])

    invoke(["init", node, TENANT, REPOSITORY, fmt], decode=False)
    initial_source = source()
    doctor = invoke(["doctor", node, TENANT, REPOSITORY], decode=False)
    identity = re.fullmatch(
        r"authenticated authority head at generation [1-9][0-9]*; "
        r"repository_incarnation=([0-9a-f]{32}); object_format=(sha1|sha256)\n",
        doctor.stdout.decode(),
    )
    assert identity is not None and identity.group(2) == fmt
    incarnation = identity.group(1)

    def args(operation, *flags):
        return ["agent", "task", "native", operation, node, TENANT, REPOSITORY,
                task, "--trusted-local", "--sponsor", SPONSOR,
                "--expected-incarnation", incarnation, "--object-format", fmt,
                *flags]

    def operation(name, *flags, expected=0):
        report = invoke(args(name, *flags), expected)
        assert report["type"] == "native_agent_task"
        assert report["profile"] == "native-single-task-journal-v1"
        assert report["publication_authorized"] is False
        assert report["agent_execution_started"] is False
        assert report["complete"] is (expected == 0)
        return report

    def anchor(position):
        return ["--expected-tail-entries", position["entries"],
                "--expected-tail-bytes", position["bytes"],
                "--expected-tail-digest", position["digest"]]

    def prepare(label, observed, lease=3600):
        path = directory / (label + ".request")
        before = journal.read_bytes()
        report = operation(
            "prepare-claim", *anchor(observed["journal_position"]),
            "--expected-generation", observed["snapshot"]["generation"],
            "--allow-operations", "treefs_workspace,submit_evidence,consume_budget",
            "--budget-bytes", 16384, "--budget-cpu-micros", 20000,
            "--lease-secs", lease, "--approval-root", "44" * 32,
            "--request-file", path,
        )
        assert report["status"] == "prepared" and report["task_mutated"] is False
        request = report["request"]
        assert request["file"] == str(path)
        assert request["request_id"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert request["before_position"] == observed["journal_position"]
        assert request["claimed_position"]["entries"] == observed["journal_position"]["entries"] + 1
        assert request["pins_must_be_retained_independently"] is True
        assert path.stat().st_mode & 0o077 == 0
        assert journal.read_bytes() == before, "preparation must not claim the task"
        return report

    def original(prepared):
        request = prepared["request"]
        return ["--request-file", request["file"],
                "--expected-request", request["request_id"],
                "--expected-run", request["expected_run"]]

    def claim(prepared, expected=0):
        return operation("claim", *original(prepared), expected=expected)

    def release(prepared, disposition="open", expected=0):
        return operation("release", *original(prepared),
                         "--disposition", disposition, expected=expected)

    def recover(prepared, disposition=None, expected=0):
        before = journal.read_bytes()
        name = "recover-claim" if disposition is None else "recover-release"
        flags = [] if disposition is None else ["--disposition", disposition]
        report = operation(name, *original(prepared), *flags, expected=expected)
        assert report["task_mutated"] is False
        assert report["recovery_only"] is True
        assert report["activation"] is None
        assert journal.read_bytes() == before, "recovery must never append or replace a task row"
        assert report["run"]["commitment"] == prepared["request"]["expected_run"]
        assert report["run"]["expires_at_logical_time"] == prepared["run"]["expires_at_logical_time"]
        if expected == 0:
            assert report["status"] == "recovered"
            assert report["original_outcome"]["status"] == "observed"
        else:
            assert report["status"] == "not_observed"
            assert report["original_outcome"] is None
        return report

    created = operation("create", "--definition", definition)
    journal = task / "task.journal"
    assert created["status"] == "created"
    observed = operation("show")
    assert observed["journal_position"]["entries"] == 0
    assert observed["snapshot"]["phase"] == "open"
    assert observed["snapshot"]["lease"] is None
    assert observed["untrusted_definition"]["checks"] == [f"touch {marker}"]
    first = prepare("first", observed)
    assert source()["snapshot_token"] == initial_source["snapshot_token"]

    # A prepared identity is only a prediction, not evidence of a stored outcome.
    recover(first, expected=2)
    recover(first, "open", expected=2)
    claimed = claim(first)
    assert claimed["persistence"]["status"] == "confirmed"
    assert claimed["persistence"]["write"] == "applied"
    assert claimed["activation"]["receipt_only"] is True
    assert claimed["journal_position"] == first["request"]["claimed_position"]
    owned_bytes = journal.read_bytes()
    recovered_claim = recover(first)
    assert recovered_claim["original_is_current"] is True
    assert recovered_claim["original_outcome"]["journal_position"] == claimed["journal_position"]
    assert recovered_claim["original_outcome"]["envelope_id"] == claimed["persistence"]["envelope_id"]
    recover(first, "open", expected=2)
    retried = claim(first)
    assert retried["persistence"]["write"] == "not_attempted"
    assert retried["activation"]["claim_id"] == claimed["activation"]["claim_id"]
    assert retried["run"]["commitment"] == first["request"]["expected_run"]
    assert retried["run"]["expires_at_logical_time"] == first["run"]["expires_at_logical_time"]
    assert journal.read_bytes() == owned_bytes

    wrong = original(first)
    wrong[wrong.index("--expected-request") + 1] = "ff" * 32
    refused = operation("claim", *wrong, expected=2)
    assert "persistence" not in refused
    recovery_refusal = operation("recover-claim", *wrong, expected=2)
    assert recovery_refusal["task_mutated"] is False
    assert recovery_refusal["activation"] is None
    assert "original_outcome" not in recovery_refusal
    invoke(args("claim", *original(first), "--allow-operations", "consume_budget"),
           expected=2, decode=False)
    corrupt = directory / "corrupt.request"
    data = bytearray(Path(first["request"]["file"]).read_bytes())
    data[-1] ^= 1
    corrupt.write_bytes(data)
    corrupt.chmod(0o600)
    changed = original(first)
    changed[1] = str(corrupt)
    operation("claim", *changed, expected=2)
    assert journal.read_bytes() == owned_bytes
    assert source()["snapshot_token"] == initial_source["snapshot_token"]

    # A real canonical publication advances the source while this original
    # request remains pinned. It may confirm its existing lease, never activate.
    opened = invoke(["issue", "open", node, TENANT, REPOSITORY, "7",
                     "--trusted-local", "--object-format", fmt,
                     "--principal", SPONSOR, "--idempotency-key", "native-task-source-open",
                     "--expected-version", "0", "--title", "advance source", "--body", ""])
    assert opened["command_committed"] is True
    advanced = source()["snapshot_token"]
    assert advanced != initial_source["snapshot_token"]
    stale = claim(first, expected=2)
    assert stale["persistence"]["status"] == "confirmed"
    assert stale["persistence"]["write"] == "not_attempted"
    assert stale["activation"] is None
    assert stale["journal_position"] == claimed["journal_position"]
    assert journal.read_bytes() == owned_bytes

    # Historical cleanup authenticates the old issuance against the actual
    # node, even after its source head advanced. Retrying never appends twice.
    released = release(first)
    assert released["snapshot"]["phase"] == "open"
    assert released["snapshot"]["lease"] is None
    assert released["controller_cancellation_certified"] is False
    released_bytes = journal.read_bytes()
    again = release(first)
    assert again["persistence"]["write"] == "not_attempted"
    assert again["journal_position"] == released["journal_position"]
    assert journal.read_bytes() == released_bytes
    release(first, "rework", expected=2)
    assert journal.read_bytes() == released_bytes

    unused = prepare("unused", operation("show"))
    commented = invoke(["issue", "comment", node, TENANT, REPOSITORY, "7",
                        "--trusted-local", "--object-format", fmt,
                        "--principal", SPONSOR, "--idempotency-key", "native-task-source-comment",
                        "--expected-version", "1", "--body", "advance again"])
    assert commented["command_committed"] is True
    unchanged = journal.read_bytes()
    denied = claim(unused, expected=2)
    assert "persistence" not in denied, "stale source must not start a new claim"
    assert journal.read_bytes() == unchanged
    current_source = source()["snapshot_token"]

    current = prepare("current", operation("show"))
    second_claimed = claim(current)
    # Each invocation is a new process. The original claim/release remain
    # observable after source changes and a different run takes ownership.
    historical_claim = recover(first)
    historical_release = recover(first, "open")
    for report in (historical_claim, historical_release):
        assert report["original_is_current"] is False
        assert report["journal_position"] == second_claimed["journal_position"]
        assert report["snapshot"]["generation"] == second_claimed["snapshot"]["generation"]
        assert report["snapshot"]["lease"]["run_commitment"] == current["request"]["expected_run"]
    assert historical_claim["original_outcome"] == recovered_claim["original_outcome"]
    assert historical_release["original_claim"] == recovered_claim["original_outcome"]
    assert historical_release["original_outcome"]["journal_position"] == released["journal_position"]
    assert historical_release["original_outcome"]["envelope_id"] == released["persistence"]["envelope_id"]
    assert historical_release["controller_cancellation_certified"] is False
    recover(first, "rework", expected=2)
    recover(unused, expected=2)
    rework = release(current, "rework")
    assert rework["snapshot"]["phase"] == "rework"
    assert rework["snapshot"]["lease"] is None
    recovered_rework = recover(current, "rework")
    assert recovered_rework["original_is_current"] is True
    assert recovered_rework["original_outcome"]["journal_position"] == rework["journal_position"]
    recover(current, "open", expected=2)

    # A fresh original request expires without ever acquiring custody. The
    # one-second wait observes a real CLI lease, not an invented test timestamp.
    expired = prepare("expired", operation("show"), lease=1)
    expiry = expired["request"]["expires_at_logical_time"]
    time.sleep(max(0, (expiry - time.time_ns()) / 1_000_000_000) + 0.05)
    before_expiry_attempt = journal.read_bytes()
    expired_result = claim(expired, expected=2)
    assert expired_result["error"] == "native task refused: Expired"
    assert "persistence" not in expired_result
    assert journal.read_bytes() == before_expiry_attempt
    recover(expired, expected=2)
    assert recover(first)["original_outcome"] == recovered_claim["original_outcome"]

    wrong_anchor = dict(rework["journal_position"], digest="fe" * 32)
    operation("show", *anchor(wrong_anchor), expected=2)
    assert journal.read_bytes() == before_expiry_attempt
    journal.write_bytes(before_expiry_attempt + b"partial")
    operation("show", expected=2)
    damaged = operation("recover-claim", *original(first), expected=2)
    assert "original_outcome" not in damaged
    assert damaged["activation"] is None
    assert journal.read_bytes() == before_expiry_attempt + b"partial"
    assert source()["snapshot_token"] == current_source, "task coordination must never publish authority"
    assert not marker.exists(), "untrusted check text must never execute"
    print(f"NATIVE_TASK_LIFECYCLE format={fmt} passed commands={calls}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    args = parser.parse_args()
    fg = args.fg.resolve(strict=True)
    if not fg.is_file():
        parser.error("--fg must name the actual built native binary")
    with tempfile.TemporaryDirectory(prefix="fg-native-task-cli-") as temporary:
        root = Path(temporary).resolve()
        for fmt in ("sha1", "sha256"):
            run_case(fg, root / fmt, fmt)


if __name__ == "__main__":
    main()
