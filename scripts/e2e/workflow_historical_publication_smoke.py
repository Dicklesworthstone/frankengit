#!/usr/bin/env python3
"""Real saved-workflow publication after branch movement, in both Git formats.

The --fg campaign executes actual jobs once, retains their original custody and
opens a fresh fg process for every subsequent operation. The --self-test mode
checks only independent native fixture bytes and result checkers; it does not
execute Rust or establish that the native campaign passed.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import zlib

from pull_request_smoke import (
    PRINCIPAL, REPOSITORY, SOURCE, TARGET, TENANT,
    commit, data_for, document, identity, invoke, publication, require, sha256_stream,
)
from workflow_publication_smoke import (
    JOBS, RUN_ID, changed, check_page, check_publication, expected_observation,
    fixture as workflow_fixture, self_test as publication_checker_self_test,
)

CURRENT = "current_tip"
ANCESTOR = "reachable_branch_ancestor"


def fixture(root, algorithm, execution_log):
    """Add a disjoint commit that keeps the executed source reachable elsewhere."""
    result = workflow_fixture(root, algorithm, execution_log)
    body = commit(result["tree"], [], "unrelated history")
    oid = identity(algorithm, "commit", body)
    path = root / "objects" / oid[:2] / oid[2:]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zlib.compress(f"commit {len(body)}\0".encode() + body))
    (root / "refs/heads/unrelated").write_text(oid + "\n", encoding="ascii")
    return dict(result, unrelated=oid)


def check_source_policy(report, expected):
    require(expected in (CURRENT, ANCESTOR), "unknown expected source policy")
    require(report["source_policy"] == expected, "receipt lost the sealed source policy")


def run_format(binary, algorithm):
    with tempfile.TemporaryDirectory(prefix="fg-workflow-historical-") as temporary:
        root = Path(temporary).resolve()
        node, source, runs = root / "node", root / "source", root / "runs"
        runs.mkdir(mode=0o700)
        executions = root / "executions.log"
        f = fixture(source, algorithm, executions)
        invoke(binary, ["init", node, TENANT, REPOSITORY, algorithm])
        invoke(binary, ["import", node, TENANT, REPOSITORY, PRINCIPAL,
                        "historical-workflow-fixture", source])
        refs = ["at", node, TENANT, REPOSITORY, "latest", "refs"]
        listing = ["pr", "list", node, TENANT, REPOSITORY,
                   "--trusted-local", "--object-format", algorithm]
        initial = document(invoke(binary, listing))
        result = document(invoke(binary, [
            "workflow", "run", node, TENANT, REPOSITORY, SOURCE, "--trusted-local",
            "--workflow", "workflow.yml", "--input", "workflow.yml", "--run-parent", runs,
            "--run-id", RUN_ID, "--expected-commit", f["source"], "--object-format", algorithm,
        ], 1))
        require(result["type"] == "workflow_result" and result["node_closed"] is True,
                "real workflow result and shutdown")
        report = result["run"]
        require(report["source_commit"] == report["executed_commit"] == f["source"]
                and report["authoritative_check"] is False and report["published"] is False
                and report["succeeded"] is False and report["workspaces_closed"] is True
                and report["request_interrupted"] is False, "actual execution boundary")
        incarnation = report["repository_incarnation"]
        jobs = {job["id"]: job for job in report["execution"]["jobs"]}
        require(set(jobs) == set(JOBS), "both original jobs must execute")
        for name, expected in JOBS.items():
            job = jobs[name]
            require(job["outcome"] == expected.outcome and len(job["steps"]) == 1,
                    "actual job outcome")
            require(job["steps"][0]["exit_code"] == expected.exit_code
                    and job["steps"][0]["stdout_hex"] == expected.stdout.hex(),
                    "actual job exit/output")
        require(executions.read_bytes() == b"sf", "each real job must execute once")
        require(document(invoke(binary, listing)) == initial, "execution published authority")

        directory = runs / f"workflow-{RUN_ID}"
        require(Path(os.fsdecode(bytes.fromhex(report["run_directory_hex"]))) == directory,
                "original private run directory")
        retained = {name: (directory / name).read_bytes()
                    for name in ["attempt.json", "execution.owner", "check-proposals.journal"]}
        marker = hashlib.sha256(retained["attempt.json"]).hexdigest()
        recovery = ["workflow", "recover", directory, TENANT, REPOSITORY, "--journal-id", marker]
        history = document(invoke(binary, recovery))
        require(history["type"] == "workflow_custody_history"
                and history["scope"] == dict(tenant=TENANT, repository=REPOSITORY, journal_id=marker)
                and history["execution_retried"] is False
                and history["authoritative_check"] is False and history["next_after"] is None,
                "original recovered custody scope")
        completed = {}
        for entry in history["entries"]:
            require(entry["source_commit"] == f["source"] and entry["object_format"] == algorithm
                    and entry["delivery"] == "pending" and entry["delivery_receipt_sha256"] is None,
                    "original exact-source unacknowledged custody")
            for index, fact in enumerate(entry["facts"]):
                if fact["status"] == "completed":
                    require(fact["job"] not in completed, "duplicate completed job")
                    require(fact["conclusion"] == JOBS[fact["job"]].custody_conclusion,
                            "custody must preserve the original proposed conclusion")
                    completed[fact["job"]] = (entry, index, fact)
        require(set(completed) == set(JOBS), "recover both actual terminal jobs")
        observations, commands = {}, {}
        for name, (entry, index, fact) in completed.items():
            exported = root / f"original-evidence-{name}.bin"
            artifact = document(invoke(binary, recovery + ["--batch", entry["batch_sha256"],
                                "--evidence", fact["evidence_sha256"], "--output", exported]))
            evidence = exported.read_bytes()
            require(artifact["artifact"]["sha256"] == fact["evidence_sha256"]
                    and artifact["artifact"]["bytes"] == len(evidence), "original exported evidence")
            observations[name] = expected_observation(entry, fact, evidence)
            commands[name] = [
                "workflow", "publish", node, TENANT, REPOSITORY, SOURCE, "--trusted-local",
                "--run-directory", directory, "--journal-id", marker,
                "--batch", entry["batch_sha256"], "--fact-index", index,
                "--principal-id", PRINCIPAL, "--idempotency-key", f"historical-default-{name}",
                "--minimum-pin", history["snapshot"], "--object-format", algorithm,
                "--expected-incarnation", incarnation,
            ]

        # Neither the final JSON report nor the external import source may stand
        # in for retained execution evidence during the historical publication.
        (directory / "report.json").unlink()
        shutil.rmtree(source)

        def branch(action, key, old=None, target=None):
            arguments = ["branch", action, node, TENANT, REPOSITORY, "--trusted-local",
                         "--principal", PRINCIPAL, "--idempotency-key", key,
                         "--ref", SOURCE, "--object-format", algorithm]
            if old is not None:
                arguments += ["--expected-tip", old]
            if target is not None:
                arguments += ["--target", target]
            receipt = document(invoke(binary, arguments))
            require(receipt["command_committed"] is True and receipt["outcome"] == "committed",
                    f"actual canonical branch {action}")

        def submit(name, arguments, policy, refusal=None):
            before_refs = invoke(binary, refs).stdout
            receipt = document(invoke(binary, arguments, 3 if refusal else 0))
            entry, index, _ = completed[name]
            check_publication(receipt, algorithm, f, incarnation, marker, entry, index,
                              observations[name], refusal is None, refusal)
            check_source_policy(receipt, policy)
            require(invoke(binary, refs).stdout == before_refs, "publication changed a code ref")
            return receipt

        branch("update", "historical-advance", f["source"], f["advanced"])
        strict = commands["a_success"]
        refused = submit("a_success", strict, CURRENT, "TargetRefMoved")
        after_refusal = document(invoke(binary, listing))
        mismatch = invoke(binary, strict + ["--allow-ancestor"], 2)
        require(not mismatch.stdout and mismatch.stderr,
                "changing source policy under the same sealed key was accepted")
        require(document(invoke(binary, listing)) == after_refusal,
                "same-key source-policy mismatch changed authority")
        require(submit("a_success", strict, CURRENT, "TargetRefMoved") == refused,
                "the original current-tip refusal was replaced")
        require(document(invoke(binary, listing)) == after_refusal, "refusal retry appended a decision")

        historical = changed(strict, "--idempotency-key", "historical-success") + ["--allow-ancestor"]
        accepted = submit("a_success", historical, ANCESTOR)
        require(accepted["check_id"] == refused["check_id"]
                and accepted["tx_id"] != refused["tx_id"],
                "new source policy changed the observation or reused the refused transaction")
        after_publication = document(invoke(binary, listing))
        require(after_publication["source_head"] != after_refusal["source_head"],
                "historical success was not canonically published")

        # A current PR for the newer tip must not inherit the old commit's check.
        current = dict(f, source=f["advanced"])
        metadata = data_for(current, "Check the current tip", "Historical observations are exact-source only.")
        opened = document(invoke(binary, [
            "pr", "open", node, TENANT, REPOSITORY, "7", "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", "historical-pr-open",
            "--expected-version", 0, "--source-ref", SOURCE, "--target-ref", TARGET,
            "--expected-source", current["source"], "--expected-target", current["target"],
            "--title", metadata["title"], "--body", metadata["body"], "--object-format", algorithm,
        ]))
        publication(opened, algorithm, 7, "open", 0, metadata)
        checks = ["pr", "checks", node, TENANT, REPOSITORY, "7", "--trusted-local",
                  "--object-format", algorithm]
        page = document(invoke(binary, checks))
        check_page(page, algorithm, current, incarnation, [])

        duplicate = changed(historical, "--idempotency-key", "historical-duplicate-identity")
        duplicate_receipt = submit("a_success", duplicate, ANCESTOR, "EvidenceStale")
        require(duplicate_receipt["check_id"] == accepted["check_id"],
                "a fresh key replaced an immutable observation")
        check_page(document(invoke(binary, checks)), algorithm, current, incarnation, [])

        # Use the other real, unpublished job to distinguish source eligibility
        # from duplicate-check rejection. Its commit remains reachable through
        # refs/heads/advanced and refs/heads/same-tip throughout both refusals.
        failure = commands["b_failure"] + ["--allow-ancestor"]
        branch("delete", "historical-remove-source", f["advanced"])
        absent = changed(failure, "--idempotency-key", "historical-absent-branch")
        absent_receipt = submit("b_failure", absent, ANCESTOR, "TargetRefMoved")
        check_page(document(invoke(binary, checks)), algorithm, current, incarnation, [], current=False)
        branch("create", "historical-unrelated-source", target=f["unrelated"])
        unrelated = changed(failure, "--idempotency-key", "historical-unrelated-branch")
        unrelated_receipt = submit("b_failure", unrelated, ANCESTOR, "TargetRefMoved")
        check_page(document(invoke(binary, checks)), algorithm, current, incarnation, [], current=False)

        # Recover decided requests after the source has ceased to contain their
        # commit. A fresh process must return the original terminal receipt.
        before_retries = document(invoke(binary, listing))
        for name, arguments, policy, receipt, refusal in [
            ("a_success", strict, CURRENT, refused, "TargetRefMoved"),
            ("a_success", historical, ANCESTOR, accepted, None),
            ("a_success", duplicate, ANCESTOR, duplicate_receipt, "EvidenceStale"),
            ("b_failure", absent, ANCESTOR, absent_receipt, "TargetRefMoved"),
            ("b_failure", unrelated, ANCESTOR, unrelated_receipt, "TargetRefMoved"),
        ]:
            require(submit(name, arguments, policy, refusal) == receipt,
                    "branch movement changed an already decided request")
        require(document(invoke(binary, listing)) == before_retries,
                "terminal recovery changed repository authority")

        # Near-identical permitted twin: the unchanged original failure evidence
        # can publish once this same branch again contains its executed source.
        branch("delete", "historical-remove-unrelated", f["unrelated"])
        branch("create", "historical-restore-source", target=f["advanced"])
        restored = changed(failure, "--idempotency-key", "historical-restored-branch")
        failure_receipt = submit("b_failure", restored, ANCESTOR)
        require(failure_receipt["check_id"] == absent_receipt["check_id"] == unrelated_receipt["check_id"]
                and failure_receipt["conclusion"] == "failure", "source eligibility changed the observed job")
        final_page = document(invoke(binary, checks))
        check_page(final_page, algorithm, current, incarnation, [])
        require(submit("a_success", historical, ANCESTOR) == accepted
                and submit("b_failure", restored, ANCESTOR) == failure_receipt,
                "later canonical reads changed the committed historical receipts")
        require(document(invoke(binary, checks)) == final_page, "committed retry advanced authority")
        require(executions.read_bytes() == b"sf", "publication or recovery reran an original shell job")
        require(document(invoke(binary, recovery)) == history, "publication altered or acknowledged custody")
        for name, original in retained.items():
            require((directory / name).read_bytes() == original, f"publication rewrote original {name}")
        print(json.dumps(dict(
            type="workflow_historical_publication_smoke", format=algorithm, passed=True,
            rust_executed=True, fresh_processes=True, native_fixture=True, real_jobs=2,
            default_current_tip_refused=True, same_key_policy_change_rejected=True,
            original_refusal_retained=True, immutable_check_identity=True,
            absent_and_unrelated_branch_refused=True, reachable_branch_twin_committed=True,
            current_pr_excludes_historical_checks=True, no_execution_retry=True,
            original_custody_unchanged=True,
        )))


def self_test():
    publication_checker_self_test()
    for algorithm in ["sha1", "sha256"]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            f = fixture(root / "source", algorithm, root / "executions.log")
            commits = {}
            for path in (root / "source/objects").glob("*/*"):
                header, body = zlib.decompress(path.read_bytes()).split(b"\0", 1)
                kind, size = header.split(b" ", 1)
                oid = path.parent.name + path.name
                require(int(size) == len(body) and identity(algorithm, kind.decode(), body) == oid,
                        "independent native object framing and identity")
                if kind == b"commit":
                    commits[oid] = body
            require(b"parent " + f["source"].encode() + b"\n" in commits[f["advanced"]],
                    "fixture advancement must contain the executed source")
            require(b"\nparent " not in commits[f["unrelated"]]
                    and f["unrelated"] != f["source"], "fixture unrelated source must be disjoint")
            require(not (root / "executions.log").exists(), "fixture construction ran a job")
    rejected = 0
    for expected in (CURRENT, ANCESTOR):
        check_source_policy(dict(source_policy=expected), expected)
        for value in (None, True, "latest", ANCESTOR if expected == CURRENT else CURRENT):
            try:
                check_source_policy(dict(source_policy=value), expected)
            except AssertionError:
                rejected += 1
            else:
                raise AssertionError("source policy checker accepted mismatched policy")
    print(json.dumps(dict(type="workflow_historical_publication_checker_self_test", checker_passed=True,
                          wrong_policies_rejected=rejected, rust_executed=False,
                          native_campaign_executed=False, synthetic_checker_inputs=True)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fg", type=Path)
    mode.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    binary = args.fg.resolve()
    require(binary.is_file() and os.access(binary, os.X_OK), "an executable built fg is required; no skipped success")
    with binary.open("rb") as executable:
        print(json.dumps(dict(type="binary_identity", sha256=sha256_stream(executable))))
    for algorithm in ["sha1", "sha256"]:
        run_format(binary, algorithm)


if __name__ == "__main__":
    main()
