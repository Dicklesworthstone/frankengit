#!/usr/bin/env python3
"""Real native task checks, separately approved publication and passive recovery.

This campaign invokes the supplied fg binary against real imported native
repositories. Git identities are computed independently from the fixture bytes.
No task owner, workflow runner, execution journal or native command is mocked.
"""
import argparse
import difflib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import tempfile
import time
import zlib

from native_task_patch_smoke import (
    AFTER, BEFORE, MIN_BYTES, MIN_CPU, OPERATIONS, REFERENCE, REPOSITORY, SPONSOR,
    TARGET, TENANT, commit_body, different_digest, directory_bytes, native_oid,
    private_file, private_json, require, sha256, tree_body, unified_patch,
)

WORKFLOW, FAILED_WORKFLOW = "workflow.yml", "failure.yml"
APPROVAL = "55" * 32
PREFIXES = ["README.md", FAILED_WORKFLOW, "src", WORKFLOW]


def workflow(script):
    return ("name: task-candidate-check\non: push\njobs:\n  check:\n"
            "    runs-on: fgit-trusted-local\n    steps:\n      - run: "
            + script + "\n").encode()


def fixture(root, fmt, marker):
    (root / "refs/heads").mkdir(parents=True)
    (root / "HEAD").write_text(f"ref: {REFERENCE}\n")
    (root / "config").write_text(
        "[core]\nbare = true\nrepositoryformatversion = "
        + ("1\n[extensions]\nobjectformat = sha256\n" if fmt == "sha256" else "0\n"))

    def store(kind, body):
        oid = native_oid(fmt, kind, body)
        path = root / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(f"{kind} {len(body)}\0".encode() + body))
        return oid

    observed = shlex.quote(str(marker))
    before_workflow = workflow(f"printf 'base-must-not-run\\n' >> {observed}; exit 19")
    candidate_workflow = workflow(
        'test "$(cat src/target.txt)" = "after native patch" || exit 17; '
        f"printf 'candidate-success\\n' >> {observed}; printf candidate-success")
    failure_workflow = workflow(
        'test "$(cat src/target.txt)" = "after native patch" || exit 23; '
        f"printf 'candidate-failure\\n' >> {observed}; printf candidate-failure; exit 7")
    readme = store("blob", b"Untouched root sibling.\n")
    keep = store("blob", b"Untouched nested sibling.\n")
    target = store("blob", BEFORE)
    before_blob = store("blob", before_workflow)
    failure_blob = store("blob", failure_workflow)

    def root_body(target_blob, workflow_blob):
        nested = store("tree", tree_body([
            ("100644", "keep.txt", keep), ("100644", "target.txt", target_blob)]))
        return tree_body([
            ("100644", "README.md", readme),
            ("100644", FAILED_WORKFLOW, failure_blob),
            ("40000", "src", nested),
            ("100644", WORKFLOW, workflow_blob),
        ])

    tree = store("tree", root_body(target, before_blob))
    identity = "Fixture <fixture@example.invalid>"
    base = store("commit", commit_body(tree, [], identity, identity, 1, "base\n"))
    (root / REFERENCE).write_text(base + "\n")
    # The candidate objects are only an independent hash oracle. Keep their
    # bytes out of the fixture object directory before native preparation.
    after_blob = native_oid(fmt, "blob", AFTER)
    candidate_blob = native_oid(fmt, "blob", candidate_workflow)
    nested = native_oid(fmt, "tree", tree_body([
        ("100644", "keep.txt", keep), ("100644", "target.txt", after_blob)]))
    candidate_tree = native_oid(fmt, "tree", tree_body([
        ("100644", "README.md", readme),
        ("100644", FAILED_WORKFLOW, failure_blob),
        ("40000", "src", nested),
        ("100644", WORKFLOW, candidate_blob),
    ]))
    return dict(base=base, tree=tree, candidate_tree=candidate_tree,
                workflow_blob=candidate_blob, failure_blob=failure_blob,
                before_workflow=before_workflow, candidate_workflow=candidate_workflow)


def values_named(value, key):
    found = []
    if isinstance(value, dict):
        if key in value:
            found.append(value[key])
        for child in value.values():
            found.extend(values_named(child, key))
    elif isinstance(value, list):
        for child in value:
            found.extend(values_named(child, key))
    return found


def run_case(fg, directory, fmt):
    directory.mkdir(mode=0o700)
    node, source, task = directory / "node", directory / "source", directory / "task"
    task.mkdir(mode=0o700)
    marker, inert_marker = directory / "executions", directory / "task-text-must-not-run"
    source_fixture = fixture(source, fmt, marker)
    definition = directory / "task.json"
    private_json(definition, dict(
        name="native-task-candidate-check",
        objective="Review a native patch candidate before publication.",
        acceptance="Run only the independently selected candidate workflow once.",
        paths=[TARGET, WORKFLOW], checks=[f"touch {inert_marker}"],
    ))
    spec = dict(reference=REFERENCE, expected_commit=source_fixture["base"],
                paths=[TARGET, WORKFLOW], read_prefixes=PREFIXES,
                author="Task Host <host@example.invalid>",
                committer="Task Host <host@example.invalid>",
                timestamp=1_700_000_002, message="Checked unpublished task candidate\n")
    body = commit_body(source_fixture["candidate_tree"], [source_fixture["base"]],
                       spec["author"], spec["committer"], spec["timestamp"], spec["message"])
    candidate_commit = native_oid(fmt, "commit", body)
    patch_spec, patch_file = directory / "patch.json", directory / "edit.patch"
    private_json(patch_spec, spec)
    workflow_diff = "".join(difflib.unified_diff(
        source_fixture["before_workflow"].decode().splitlines(keepends=True),
        source_fixture["candidate_workflow"].decode().splitlines(keepends=True),
        fromfile=f"a/{WORKFLOW}", tofile=f"b/{WORKFLOW}"))
    patch = (unified_patch(TARGET, BEFORE, AFTER)
             + f"diff --git a/{WORKFLOW} b/{WORKFLOW}\n".encode()
             + workflow_diff.encode())
    private_file(patch_file, patch)
    calls = 0

    def invoke(arguments, code=0, decode=True):
        nonlocal calls
        calls += 1
        result = subprocess.run([str(fg), *map(str, arguments)],
                                capture_output=True, timeout=180)
        require(result.returncode == code,
                f"fg {arguments!r} returned {result.returncode}, expected {code}\n"
                f"stdout={result.stdout.decode(errors='replace')}\n"
                f"stderr={result.stderr.decode(errors='replace')}")
        return json.loads(result.stdout) if decode else result.stdout

    invoke(["init", node, TENANT, REPOSITORY, fmt], decode=False)
    node.chmod(0o700)
    invoke(["import", node, TENANT, REPOSITORY, SPONSOR, "native-task-check-fixture",
            source], decode=False)
    identity = re.fullmatch(
        r"authenticated authority head at generation [1-9][0-9]*; "
        r"repository_incarnation=([0-9a-f]{32}); object_format=(sha1|sha256)\n",
        invoke(["doctor", node, TENANT, REPOSITORY], decode=False).decode())
    require(identity is not None and identity.group(2) == fmt, "actual native repository identity")
    incarnation = identity.group(1)

    def source_token():
        return invoke(["issue", "list", node, TENANT, REPOSITORY,
                       "--trusted-local", "--object-format", fmt])["snapshot_token"]

    def refs():
        return invoke(["at", node, TENANT, REPOSITORY, "latest", "refs"], decode=False)

    initial_source, initial_refs = source_token(), refs()

    def operation(name, *flags, code=0, task_path=None, agent_started=False,
                  process_started=False):
        report = invoke([
            "agent", "task", "native", name, node, TENANT, REPOSITORY,
            task_path or task, "--trusted-local", "--sponsor", SPONSOR,
            "--expected-incarnation", incarnation, "--object-format", fmt, *flags,
        ], code)
        require(report["type"] == "native_agent_task" and report["schema_version"] == 1,
                "native task response schema")
        require(report["operation"] == name and report["complete"] is (code == 0),
                "task operation completion")
        require(report["publication_authorized"] is False, "checks cannot grant publication")
        require(report["agent_execution_started"] is agent_started, "original agent run is not resumed")
        require(report.get("process_execution_started", False) is process_started,
                "process start refers to this invocation")
        require("node_cleanup_error" not in report and "signal_cleanup_error" not in report,
                "native command must drain its owners")
        return report

    created = operation("create", "--definition", definition)
    observed = operation("show")
    require(created["status"] == "created", "actual task creation")
    require(observed["untrusted_definition"]["checks"] == [f"touch {inert_marker}"],
            "descriptive task checks remain data")
    position = observed["journal_position"]
    request_file = directory / "request.json"
    prepared = operation(
        "prepare-claim", "--expected-tail-entries", position["entries"],
        "--expected-tail-bytes", position["bytes"], "--expected-tail-digest", position["digest"],
        "--expected-generation", observed["snapshot"]["generation"],
        "--allow-operations", OPERATIONS, "--budget-bytes", MIN_BYTES,
        "--budget-cpu-micros", MIN_CPU, "--lease-secs", 3600,
        "--approval-root", "44" * 32, "--request-file", request_file,
    )
    original = prepared["request"]
    require(sha256(request_file.read_bytes()) == original["request_id"], "independent original request")
    original_flags = [
        "--request-file", original["file"], "--expected-request", original["request_id"],
        "--expected-run", original["expected_run"],
    ]
    claimed = operation("claim", *original_flags)
    require(claimed["persistence"]["status"] == "confirmed", "durably claimed original run")
    journal = task / "task.journal"
    task_before_checks = journal.read_bytes()
    attempted = operation("prepare-patch", *original_flags, "--patch-spec", patch_spec,
                          "--patch-file", patch_file, agent_started=True)
    require(attempted["status"] == "candidate_prepared"
            and attempted["attempt_budget_consumed"] is True
            and attempted["checks_executed"] is False, "candidate effect consumes its original budget only")
    candidate = attempted["candidate"]
    require(candidate["commit"] == candidate_commit
            and candidate["tree"] == source_fixture["candidate_tree"], "independent native candidate identity")
    attempt_dir = Path(attempted["attempt_directory"])
    original_custody = directory_bytes(attempt_dir)
    artifact = Path(candidate["artifact"]).read_bytes()
    bundle_bytes, receipt_bytes = struct.unpack(">QI", artifact[8:20])
    require(artifact[:8] == b"FGTPCH01" and len(artifact) == 20 + bundle_bytes + receipt_bytes,
            "native candidate artifact framing")
    bundle = artifact[20:20 + bundle_bytes]
    require(candidate["bundle_sha256"] == sha256(bundle), "exact original bundle identity")
    require(not marker.exists() and not inert_marker.exists(), "preparation executes neither workflow nor task text")

    def input_flags(input_pin=None, tail=None):
        tail = attempted["effect_position"] if tail is None else tail
        return [*original_flags, "--expected-input", input_pin or attempted["candidate_input"],
                "--expected-effect-entries", tail["entries"],
                "--expected-effect-bytes", tail["bytes"], "--expected-effect-digest", tail["digest"]]

    check_spec = dict(schema="native-task-check-v1", workflow_path=WORKFLOW,
                      read_prefixes=PREFIXES, expires_at_unix_nanos=time.time_ns() + 600_000_000_000,
                      run_timeout_secs=30, step_timeout_secs=5,
                      stream_bytes=4096, total_output_bytes=16384)
    check_path = directory / "check.json"
    failed_path = directory / "failed-check.json"
    private_json(check_path, check_spec)
    private_json(failed_path, dict(check_spec, workflow_path=FAILED_WORKFLOW))
    check_hash, failed_hash = sha256(check_path.read_bytes()), sha256(failed_path.read_bytes())

    def check_flags(path=check_path, digest=check_hash, approval=APPROVAL):
        return ["--check-spec", path, "--expected-check-spec", digest, "--check-approval-root", approval]

    def assert_original_custody():
        current = directory_bytes(attempt_dir)
        require(all(current.get(name) == value for name, value in original_custody.items()),
                "checking cannot rewrite candidate input, artifact, effect journal or consumed budget")
        require(journal.read_bytes() == task_before_checks, "checking cannot advance the task journal")

    # Correct syntax with wrong independent pins, closed-schema and expired
    # grants must all refuse before a new continuation slot or process exists.
    wrong_tail = dict(attempted["effect_position"],
                      digest=different_digest(attempted["effect_position"]["digest"]))
    invalid = [
        (input_flags(), check_flags(digest=different_digest(check_hash))),
        (input_flags(input_pin=different_digest(attempted["candidate_input"])), check_flags()),
        (input_flags(tail=wrong_tail), check_flags()),
    ]
    for label, value in [
        ("expired", dict(check_spec, expires_at_unix_nanos=time.time_ns() - 1_000_000)),
        ("unknown", dict(check_spec, command=f"touch {inert_marker}")),
    ]:
        path = directory / f"{label}-check.json"
        private_json(path, value)
        invalid.append((input_flags(), check_flags(path, sha256(path.read_bytes()))))
    for pins, grant in invalid:
        refused = operation("check-patch", *pins, *grant, code=2)
        require(refused.get("check_observation_complete") is not True, "refusal cannot claim an observed check")
        require(directory_bytes(attempt_dir) == original_custody
                and not marker.exists() and not inert_marker.exists(),
                "invalid check grant must have no continuation or executable side effect")

    def execution_result(report, succeeded, selected_workflow, expected_blob, output, exit_code):
        require(report["check_observation_complete"] is True
                and report["check_succeeded"] is succeeded
                and report["check_requires_containment"] is False
                and report["execution_retried"] is False, "verified terminal native check observation")
        require(report["observed_process_execution_started"] is True, "real native step was observed")
        check_dir, workflow_dir = Path(report["check_directory"]), Path(report["workflow_directory"])
        require(check_dir.parent == attempt_dir
                and check_dir.name == "check-" + report["check_continuation_id"], "original node-owned check slot")
        require(workflow_dir.parent == check_dir
                and workflow_dir.name == "workflow-" + report["check_continuation_id"][:32],
                "deterministic native workflow nonce")
        receipt = check_dir / "receipt.json"
        require(sha256(receipt.read_bytes()) == report["check_receipt_sha256"]
                and receipt.stat().st_mode & 0o077 == 0, "independently pinned private receipt")
        native = json.loads((workflow_dir / "report.json").read_bytes())
        expected = dict(type="trusted_workflow_run", object_format=fmt,
                        source_commit=source_fixture["base"], source_tree=source_fixture["tree"],
                        source_ref_hex=REFERENCE.encode().hex(), input_kind="unpublished_candidate",
                        executed_commit=candidate_commit, executed_tree=source_fixture["candidate_tree"],
                        workflow_blob=expected_blob, workflow_path_hex=selected_workflow.encode().hex(),
                        succeeded=succeeded, workspaces_closed=True, request_interrupted=False,
                        authoritative_check=False, published=False, hostile_code_isolated=False)
        for key, value in expected.items():
            require(native[key] == value and type(native[key]) is type(value),
                    f"actual native execution binding: {key}")
        require(native["candidate"] == dict(commit=candidate_commit,
                tree=source_fixture["candidate_tree"], bundle_sha256=sha256(bundle), admitted=False),
                "execution names the original unpublished candidate")
        require(values_named(native["execution"], "stdout_hex") == [output.encode().hex()],
                "retained native step stdout")
        require(values_named(native["execution"], "exit_code") == [exit_code],
                "retained native process exit")
        for name in ["attempt.json", "execution.owner", "check-proposals.journal"]:
            require((workflow_dir / name).is_file(), "real native execution custody: " + name)
        for key in ["commitment", "budget", "expires_at_logical_time"]:
            require(report["run"][key] == attempted["run"][key], "check does not renew original run: " + key)
        assert_original_custody()
        return check_dir, workflow_dir

    successful = operation("check-patch", *input_flags(), *check_flags(), process_started=True)
    require(successful["status"] == "check_completed", "completed successful check")
    success_dir, success_workflow = execution_result(
        successful, True, WORKFLOW, source_fixture["workflow_blob"], "candidate-success", 0)
    require(marker.read_text().splitlines() == ["candidate-success"], "candidate workflow ran exactly once")
    after_success = directory_bytes(attempt_dir)
    operation("check-patch", *input_flags(), *check_flags(), code=2)
    copied_task = directory / "copied-task"
    shutil.copytree(task, copied_task)
    copied_task.chmod(0o700)
    operation("check-patch", *input_flags(), *check_flags(), code=2, task_path=copied_task)
    require(directory_bytes(attempt_dir) == after_success
            and marker.read_text().splitlines() == ["candidate-success"],
            "same grant and relocated task cannot reopen execution")

    failed = operation("check-patch", *input_flags(), *check_flags(failed_path, failed_hash),
                       code=1, process_started=True)
    require(failed["status"] == "check_failed", "failed process is a completed non-green check, not refusal")
    execution_result(failed, False, FAILED_WORKFLOW, source_fixture["failure_blob"], "candidate-failure", 7)
    require(marker.read_text().splitlines() == ["candidate-success", "candidate-failure"],
            "each separately selected workflow ran once")
    require(source_token() == initial_source and refs() == initial_refs,
            "workflow execution cannot publish source or canonical check metadata")
    released = operation("release", *original_flags, "--disposition", "open")
    require(released["snapshot"]["phase"] == "open" and released["snapshot"]["lease"] is None,
            "release original task ownership")
    advanced = invoke([
        "issue", "open", node, TENANT, REPOSITORY, 7, "--trusted-local", "--object-format", fmt,
        "--principal", SPONSOR, "--idempotency-key", "task-check-source-advance",
        "--expected-version", 0, "--title", "Advance authority after native task checks", "--body", "",
    ])
    require(advanced["command_committed"] is True and source_token() != initial_source,
            "actual canonical head moved after execution")
    advanced_source = source_token()
    task_after_release = journal.read_bytes()
    retained = directory_bytes(attempt_dir)

    def recover(report, path, digest, code=0, receipt_pin=None, approval=APPROVAL):
        return operation("recover-check", *input_flags(), *check_flags(path, digest, approval),
                         "--expected-check-receipt", receipt_pin or report["check_receipt_sha256"],
                         code=code)

    for report, path, digest, code, status in [
        (successful, check_path, check_hash, 0, "check_recovered"),
        (failed, failed_path, failed_hash, 1, "failed_check_recovered"),
    ]:
        for _ in range(2):
            recovered = recover(report, path, digest, code)
            require(recovered["status"] == status and recovered["check_observation_complete"] is True
                    and recovered["check_succeeded"] is report["check_succeeded"],
                    "passive recovery preserves the original successful or failed result")
            require(recovered["check_receipt_sha256"] == report["check_receipt_sha256"]
                    and recovered["check_continuation_id"] == report["check_continuation_id"]
                    and recovered["execution_retried"] is False
                    and recovered["observed_process_execution_started"] is True,
                    "independent receipt and observed execution remain original")
            for key in ["commitment", "budget", "expires_at_logical_time"]:
                require(recovered["run"][key] == attempted["run"][key], "recovery cannot renew original grant")
    wrong_receipt = recover(successful, check_path, check_hash, 4,
                            receipt_pin=different_digest(successful["check_receipt_sha256"]))
    require(wrong_receipt["status"] == "check_needs_reconciliation"
            and wrong_receipt.get("check_observation_complete") is not True,
            "an independent receipt mismatch leaves retained execution unresolved")
    recover(successful, check_path, check_hash, 2, approval="66" * 32)
    require(directory_bytes(attempt_dir) == retained, "recovery reads without changing any original custody")

    # Keep the independently retained receipt pin unchanged while corrupting
    # real execution custody. A JSON success flag cannot replace these bytes.
    for path in [success_dir / "receipt.json", success_workflow / "execution.owner",
                 success_workflow / "check-proposals.journal"]:
        original_bytes = path.read_bytes()
        altered = bytearray(original_bytes)
        altered[len(altered) // 2] ^= 1
        path.write_bytes(altered)
        try:
            refused = recover(successful, check_path, check_hash, 4)
            require(refused["status"] == "check_needs_reconciliation"
                    and refused.get("check_observation_complete") is not True
                    and refused.get("check_succeeded") is not True,
                    "tampered receipt or execution cannot produce a verified successful check")
        finally:
            path.write_bytes(original_bytes)
    require(directory_bytes(attempt_dir) == retained
            and journal.read_bytes() == task_after_release
            and marker.read_text().splitlines() == ["candidate-success", "candidate-failure"],
            "recovery and tamper refusal cannot rerun processes or mutate task/effect custody")
    require(source_token() == advanced_source and refs() == initial_refs
            and not inert_marker.exists(), "checks preserve canonical authority and never execute task text")
    print(f"NATIVE_TASK_CHECK format={fmt} passed commands={calls}", flush=True)

    # Publication has its own exact grant. Neither the spent original task
    # budget nor a successful check receipt is publication authority.
    publication_approval = "77" * 32
    publication_grant = dict(
        schema="native-task-publication-v1", publisher=SPONSOR,
        source_ref_hex=REFERENCE.encode().hex(), expected_base=source_fixture["base"],
        candidate_commit=candidate_commit, candidate_tree=source_fixture["candidate_tree"],
        bundle_sha256=sha256(bundle), check_receipt_sha256=successful["check_receipt_sha256"],
        dispatch_before_unix_nanos=time.time_ns() + 600_000_000_000,
        idempotency_nonce="88" * 32,
    )

    def publication_file(label, value):
        path = directory / f"{label}-publication.json"
        private_json(path, value)
        return path, sha256(path.read_bytes())

    def publication_flags(path, digest, approval=publication_approval):
        return ["--publication-spec", path, "--expected-publication-spec", digest,
                "--publication-approval-root", approval]

    def publish_flags(report=successful, check_file=check_path, digest=check_hash):
        return [*input_flags(), *check_flags(check_file, digest),
                "--expected-check-receipt", report["check_receipt_sha256"]]

    def publication_operation(name, flags, code=0, dispatched=False, authorized=False):
        report = invoke([
            "agent", "task", "native", name, node, TENANT, REPOSITORY, task,
            "--trusted-local", "--sponsor", SPONSOR,
            "--expected-incarnation", incarnation, "--object-format", fmt, *flags,
        ], code)
        require(report["type"] == "native_agent_task" and report["schema_version"] == 1
                and report["operation"] == name and report["complete"] is (code == 0),
                "publication keeps the native command envelope")
        require(report["publication_authorized"] is authorized
                and report.get("publication_dispatched", False) is dispatched,
                "only separately approved fresh publication can dispatch admission")
        require(report["agent_execution_started"] is False
                and report.get("original_run_resumed", False) is False
                and report.get("process_execution_started", False) is False,
                "publication and recovery cannot resume a spent run or execute a process")
        require("node_cleanup_error" not in report and "signal_cleanup_error" not in report,
                "publication command drains its owners")
        return report

    original_marker = marker.read_bytes()
    publication_inputs = directory_bytes(attempt_dir)
    refused_grants = [
        ("spec-pin", dict(publication_grant)),
        ("expired", dict(publication_grant, dispatch_before_unix_nanos=time.time_ns() - 1)),
        ("candidate", dict(publication_grant, candidate_commit=different_digest(candidate_commit))),
        ("bundle", dict(publication_grant, bundle_sha256=different_digest(sha256(bundle)))),
        ("unknown-field", dict(publication_grant, command=f"touch {inert_marker}")),
    ]
    for label, grant in refused_grants:
        path, digest = publication_file(label, grant)
        if label == "spec-pin":
            digest = different_digest(digest)
        refused = publication_operation(
            "publish-patch", [*publish_flags(), *publication_flags(path, digest)], code=2)
        require(refused.get("publication_outcome_known") is not True
                and refused.get("repository_published") is not True,
                "invalid publication grant cannot claim a canonical outcome")
        require(source_token() == advanced_source and refs() == initial_refs
                and directory_bytes(attempt_dir) == publication_inputs
                and journal.read_bytes() == task_after_release
                and marker.read_bytes() == original_marker and not inert_marker.exists(),
                "publication preflight refusal leaves source, custody and execution untouched")

    failed_publication, failed_publication_hash = publication_file(
        "failed-check", dict(publication_grant,
                             check_receipt_sha256=failed["check_receipt_sha256"]))
    rejected_check = publication_operation(
        "publish-patch", [*publish_flags(failed, failed_path, failed_hash),
                          *publication_flags(failed_publication, failed_publication_hash)], code=2)
    require(rejected_check.get("publication_outcome_known") is not True
            and source_token() == advanced_source and refs() == initial_refs
            and directory_bytes(attempt_dir) == publication_inputs
            and marker.read_bytes() == original_marker,
            "a real completed exit-7 check cannot authorize source publication")

    # This exact approval's latest-dispatch cutoff passes after publication.
    # Passive recovery must resolve history without granting a new dispatch.
    publication_grant["dispatch_before_unix_nanos"] = time.time_ns() + 30_000_000_000
    publication_path, publication_hash = publication_file("successful", publication_grant)
    grant_flags = publication_flags(publication_path, publication_hash)
    before_unknown = source_token()
    for _ in range(2):
        unknown = publication_operation("recover-publication", grant_flags, code=4)
        require(unknown["status"] == "publication_needs_reconciliation"
                and unknown["publication_outcome_known"] is False
                and unknown["repository_published"] is None,
                "an unknown publication is unresolved rather than an invented non-commit")
    require(source_token() == before_unknown and refs() == initial_refs
            and directory_bytes(attempt_dir) == publication_inputs
            and journal.read_bytes() == task_after_release,
            "passive unknown lookup cannot reserve a key or mutate any authority")
    publication = publication_operation(
        "publish-patch", [*publish_flags(), *grant_flags], dispatched=True, authorized=True)
    require(publication["status"] == "patch_published"
            and publication["publication_outcome_known"] is True
            and publication["publication_recovered"] is False
            and publication["repository_published"] is True
            and publication["publication_authority"] == "trusted-local-operator",
            "independent publication approval reaches real ordinary admission")
    terminal = publication["publication_terminal"]
    require(terminal["outcome"] == "committed" and terminal["repository_commit_id"]
            and terminal["tx_id"] and terminal["decision_sequence"],
            "a canonical committed transaction supplies the publication result")
    published_source, published_refs = source_token(), refs()
    require(published_source != advanced_source and published_refs != initial_refs
            and candidate_commit.encode() in published_refs,
            "the actual source ref advances to the independently hashed candidate")
    for path, expected_bytes in [(TARGET, AFTER), (WORKFLOW, source_fixture["candidate_workflow"])]:
        visible = invoke([
            "show", node, TENANT, REPOSITORY, "--trusted-local", "--object-format", fmt,
            "--ref", REFERENCE, "--path", path, "--expected-commit", candidate_commit,
        ])
        require(visible["source_commit"] == candidate_commit
                and visible["root_tree"] == source_fixture["candidate_tree"]
                and bytes.fromhex(visible["bytes_hex"]) == expected_bytes
                and visible["has_more"] is False,
                "published source bytes are exactly the checked candidate")
    require(marker.read_bytes() == original_marker
            and directory_bytes(attempt_dir) == publication_inputs
            and journal.read_bytes() == task_after_release,
            "publication preserves the original spent run and never reruns a workflow")

    # Advance the real source ref again through native import. Build the tiny
    # Git fixture independently; production still uses no external Git process.
    def store_successor_object(kind, body):
        oid = native_oid(fmt, kind, body)
        path = source / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(f"{kind} {len(body)}\0".encode() + body))
        return oid

    after_blob = store_successor_object("blob", AFTER)
    checked_workflow_blob = store_successor_object("blob", source_fixture["candidate_workflow"])
    keep_blob = native_oid(fmt, "blob", b"Untouched nested sibling.\n")
    nested = store_successor_object("tree", tree_body([
        ("100644", "keep.txt", keep_blob), ("100644", "target.txt", after_blob)]))
    root_tree = store_successor_object("tree", tree_body([
        ("100644", "README.md", native_oid(fmt, "blob", b"Untouched root sibling.\n")),
        ("100644", FAILED_WORKFLOW, source_fixture["failure_blob"]),
        ("40000", "src", nested), ("100644", WORKFLOW, checked_workflow_blob)]))
    require(root_tree == source_fixture["candidate_tree"]
            and store_successor_object("commit", body) == candidate_commit,
            "independent successor fixture retains the exact published parent")
    successor = store_successor_object("commit", commit_body(
        root_tree, [candidate_commit], spec["author"], spec["committer"],
        spec["timestamp"] + 1, "Successor after checked task publication\n"))
    (source / REFERENCE).write_text(successor + "\n")
    # Updating an existing ref needs an explicit mapping with its exact old value
    # (docs/LOCAL_GIT_FETCH.md); an unmapped import only creates absent refs.
    invoke(["import", node, TENANT, REPOSITORY, SPONSOR,
            "task-publication-successor", source,
            "--map", REFERENCE, REFERENCE, candidate_commit], decode=False)
    successor_source, successor_refs = source_token(), refs()
    require(successor_source != published_source and successor_refs != published_refs
            and successor.encode() in successor_refs,
            "the real repository has advanced beyond the historical task publication")

    # A new exact key can still carry valid checked provenance while losing its
    # branch lease. Exercise the real canonical refusal, distinct from preflight.
    stale_grant = dict(publication_grant, idempotency_nonce="99" * 32,
                       dispatch_before_unix_nanos=time.time_ns() + 30_000_000_000)
    stale_path, stale_hash = publication_file("stale-base", stale_grant)
    stale_flags = publication_flags(stale_path, stale_hash)
    canonical_refusal = publication_operation(
        "publish-patch", [*publish_flags(), *stale_flags], code=2,
        dispatched=True, authorized=True)
    require(canonical_refusal["status"] == "publication_refused"
            and canonical_refusal["publication_outcome_known"] is True
            and canonical_refusal["repository_published"] is False
            and canonical_refusal["publication_recovered"] is False,
            "ordinary admission records a terminal refusal for the stale exact-old lease")
    refused_terminal = canonical_refusal["publication_terminal"]
    require(refused_terminal["outcome"] == "refused"
            and refused_terminal["refusal_code"] and refused_terminal["refusal_record_id"]
            and refused_terminal["repository_commit_id"] is None,
            "the refusal comes from native canonical evidence")
    settled_source = source_token()
    require(refs() == successor_refs and marker.read_bytes() == original_marker
            and directory_bytes(attempt_dir) == publication_inputs
            and journal.read_bytes() == task_after_release,
            "a recorded refusal preserves the successor ref and original task/check custody")

    # A recovery consumer has only the independent publication grant/pin and
    # node selectors. Remove every historical task/check input from its original
    # location while retaining the bytes under other names for failure analysis.
    for path in [task, request_file, patch_spec, patch_file, check_path, failed_path, attempt_dir]:
        path.rename(path.with_name("unavailable-" + path.name))
    cutoff = max(publication_grant["dispatch_before_unix_nanos"],
                 stale_grant["dispatch_before_unix_nanos"])
    remaining = (cutoff - time.time_ns()) / 1_000_000_000
    if remaining >= 0:
        time.sleep(remaining + 0.05)
    require(time.time_ns() > cutoff, "both publication dispatch cutoffs have passed")
    for original, flags, code, status in [
        (publication, grant_flags, 0, "publication_recovered"),
        (canonical_refusal, stale_flags, 2, "refused_publication_recovered"),
    ]:
        for name, selectors in [
            ("recover-publication", flags),
            ("recover-publication", flags),
            ("publish-patch", [*publish_flags(), *flags]),
        ]:
            recovered = publication_operation(name, selectors, code=code)
            require(recovered["status"] == status
                    and recovered["publication_outcome_known"] is True
                    and recovered["publication_recovered"] is True
                    and recovered["repository_published"] is original["repository_published"]
                    and recovered["publication_terminal"] == original["publication_terminal"]
                    and recovered["publication_idempotency_key"] == original["publication_idempotency_key"],
                    "after-cutoff, artifact-free recovery returns the exact original canonical outcome")
    require(source_token() == settled_source and refs() == successor_refs
            and marker.read_bytes() == original_marker and not inert_marker.exists()
            and not task.exists() and not attempt_dir.exists(),
            "historical recovery cannot reopen task custody, rerun or roll back the successor ref")
    print(f"NATIVE_TASK_PUBLICATION format={fmt} passed commands={calls}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    arguments = parser.parse_args()
    fg = arguments.fg.resolve(strict=True)
    if not fg.is_file() or not os.access(fg, os.X_OK):
        parser.error("--fg must name the actual built executable")
    with tempfile.TemporaryDirectory(prefix="fg-native-task-check-") as temporary:
        root = Path(temporary).resolve()
        for fmt in ("sha1", "sha256"):
            run_case(fg, root / fmt, fmt)


if __name__ == "__main__":
    main()
