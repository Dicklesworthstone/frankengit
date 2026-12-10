#!/usr/bin/env python3
"""Real source-grounded task candidates and passive recovery across fg processes.

The supplied binary is the actual fg consumer. Fixtures use native Git object
hashes and loose-object encoding; neither an upstream Git executable nor a
simulated authority, task store, evaluator, broker, or command is used.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zlib


TENANT, REPOSITORY, SPONSOR = "11" * 16, "22" * 16, "33" * 16
REFERENCE = "refs/heads/main"
TARGET, KEEP = "src/target.txt", "src/keep.txt"
BEFORE, AFTER = b"before native patch\n", b"after native patch\n"
MIN_BYTES, MIN_CPU = 384 * 1024 * 1024, 30_000_000
CONTEXT_BYTES, CONTEXT_CPU = 25 * 1024 * 1024, 30_000_000
OPERATIONS = "read_canonical_object,treefs_workspace,create_candidate_object"
CONTEXT_OPERATIONS = OPERATIONS + ",read_derived_generation"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def native_oid(fmt, kind, body):
    return hashlib.new(fmt, f"{kind} {len(body)}\0".encode() + body).hexdigest()


def tree_body(entries):
    return b"".join(mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
                    for mode, name, oid in entries)


def commit_body(tree, parents, author, committer, timestamp, message):
    return (f"tree {tree}\n" + "".join(f"parent {parent}\n" for parent in parents)
            + f"author {author} {timestamp} +0000\n"
            + f"committer {committer} {timestamp} +0000\n\n" + message).encode()


def fixture(root, fmt):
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

    readme = store("blob", b"Untouched root sibling.\n")
    keep = store("blob", b"Untouched nested sibling.\n")
    before = store("blob", BEFORE)
    nested = store("tree", tree_body([
        ("100644", "keep.txt", keep), ("100644", "target.txt", before)]))
    tree = store("tree", tree_body([
        ("100644", "README.md", readme), ("40000", "src", nested)]))
    identity = "Fixture <fixture@example.invalid>"
    base = store("commit", commit_body(tree, [], identity, identity, 1, "base\n"))
    (root / REFERENCE).write_text(base + "\n")
    return dict(base=base, tree=tree, nested=nested, readme=readme, keep=keep, before=before)


def expected_candidate(fmt, source, spec):
    after = native_oid(fmt, "blob", AFTER)
    nested = native_oid(fmt, "tree", tree_body([
        ("100644", "keep.txt", source["keep"]), ("100644", "target.txt", after)]))
    tree = native_oid(fmt, "tree", tree_body([
        ("100644", "README.md", source["readme"]), ("40000", "src", nested)]))
    body = commit_body(tree, [source["base"]], spec["author"], spec["committer"],
                       spec["timestamp"], spec["message"])
    return dict(commit=native_oid(fmt, "commit", body), tree=tree, nested=nested, body=body,
                after=after)


def unified_patch(path, before, after):
    require(before.endswith(b"\n") and after.endswith(b"\n"), "fixture line endings")
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            "@@ -1 +1 @@\n").encode() + b"-" + before + b"+" + after


def private_file(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(data)


def private_json(path, value):
    private_file(path, json.dumps(value, sort_keys=True).encode())


def directory_bytes(directory):
    """Observe exact retained files; no journal names or opaque bytes are guessed."""
    result = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "attempt unexpectedly contains a symbolic link")
        if path.is_file():
            result[str(path.relative_to(directory))] = path.read_bytes()
    return result


def different_digest(value):
    data = bytearray.fromhex(value)
    data[0] ^= 1
    return data.hex()


def check_review(report, fmt, source, expected, bundle):
    for key, value in dict(
        type="candidate_review", schema_version=1, profile="verified-bundle-v1",
        candidate_origin="untrusted_bundle", kind="workspace",
        published_to_repository=False, approval_granted=False, objects_staged=False,
        node_closed=True, bundle_sha256=sha256(bundle), bundle_bytes=len(bundle),
        candidate_commit=expected["commit"], parents=[source["base"]],
        candidate_commit_hex=expected["body"].hex(),
        candidate_commit_text=expected["body"].decode(), prerequisites=[source["base"]],
    ).items():
        require(report[key] == value and type(report[key]) is type(value),
                f"native bundle consumer binding: {key}")
    review = report["review"]
    for key, value in dict(
        type="source_review", complete=True, node_closed=True, tenant_id=TENANT,
        repository_id=REPOSITORY, object_format=fmt, comparison="direct",
        requested_before=source["base"], requested_after=expected["commit"],
        before_tree=source["tree"], after_tree=expected["tree"], entry_count=2,
    ).items():
        require(review[key] == value, f"native candidate review: {key}")
    # docs/SOURCE_REVIEW_COMMAND.md: entries are sorted by raw path and a changed
    # directory is an explicit record beside its changed children, so entry_count
    # is not a count of regular files. Exactly the granted file and its parent.
    require(len(review["entries"]) == 2, "only the granted file and its parent directory changed")
    directory, entry = review["entries"]
    require(directory["path_hex"] == b"src".hex() and directory["change"] == "Modified",
            "native comparison must record the changed parent directory")
    require(directory["before"] == dict(oid=source["nested"], mode="040000")
            and directory["after"] == dict(oid=expected["nested"], mode="040000"),
            "parent directory record carries both exact subtree ids and the tree mode")
    require(entry["path_hex"] == TARGET.encode().hex() and entry["change"] == "Modified",
            "native comparison must identify the nested target")
    require(entry["before"] == dict(oid=source["before"], mode="100644"), "original blob")
    require(entry["after"] == dict(oid=expected["after"], mode="100644"), "actual candidate blob")
    content = entry["content"]
    require(content["kind"] == "text" and content["before_bytes"] == len(BEFORE)
            and content["after_bytes"] == len(AFTER), "native blob review lengths")
    rebuilt, cursor = bytearray(), 0
    for hunk in content["hunks"]:
        old, new = hunk["old"], hunk["new"]
        start, end = old["byte_start"], old["byte_end"]
        require(0 <= cursor <= start <= end <= len(BEFORE), "ordered native diff spans")
        require(bytes.fromhex(hunk["before_hex"]) == BEFORE[start:end], "old hunk bytes")
        replacement = bytes.fromhex(hunk["after_hex"])
        require(replacement == AFTER[new["byte_start"]:new["byte_end"]], "new hunk bytes")
        rebuilt.extend(BEFORE[cursor:start])
        rebuilt.extend(replacement)
        cursor = end
    rebuilt.extend(BEFORE[cursor:])
    require(bytes(rebuilt) == AFTER, "real review hunks must reconstruct the actual edited file")


def run_case(fg, directory, fmt):
    directory.mkdir(mode=0o700)
    node, source_path, task = directory / "node", directory / "source", directory / "task"
    task.mkdir(mode=0o700)
    source_fixture = fixture(source_path, fmt)
    marker = directory / "must-not-execute"
    definition = directory / "definition.json"
    private_json(definition, dict(
        name="native-task-patch",
        objective="Create a bounded native candidate for one exact nested file.",
        acceptance="Keep every untouched sibling and preserve original attempt ownership.",
        paths=[TARGET], checks=[f"touch {marker}"],
    ))
    spec = dict(
        reference=REFERENCE, expected_commit=source_fixture["base"], paths=[TARGET],
        read_prefixes=["README.md", "src"], author="Task Host <host@example.invalid>",
        committer="Task Host <host@example.invalid>", timestamp=1_700_000_001,
        message="Bounded native task patch\n",
    )
    expected = expected_candidate(fmt, source_fixture, spec)
    spec_path, patch_path = directory / "patch-spec.json", directory / "edit.patch"
    private_json(spec_path, spec)
    patch = unified_patch(TARGET, BEFORE, AFTER)
    private_file(patch_path, patch)
    context_path = directory / "source-context.json"
    context_selection = dict(reference=REFERENCE, terms=["before"], path_prefixes=[TARGET])
    private_json(context_path, context_selection)
    calls = 0

    def invoke(arguments, code=0, decode=True):
        nonlocal calls
        calls += 1
        result = subprocess.run([str(fg), *map(str, arguments)], capture_output=True, timeout=120)
        require(result.returncode == code,
                f"fg {arguments!r} returned {result.returncode}, expected {code}\n"
                f"stdout={result.stdout.decode(errors='replace')}\n"
                f"stderr={result.stderr.decode(errors='replace')}")
        return json.loads(result.stdout) if decode else result.stdout

    invoke(["init", node, TENANT, REPOSITORY, fmt], decode=False)
    node.chmod(0o700)
    invoke(["import", node, TENANT, REPOSITORY, SPONSOR, "native-task-patch-fixture",
            source_path], decode=False)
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
    indexed = invoke(["index", node, TENANT, REPOSITORY, fmt, REFERENCE, "build", "genesis"])
    require(indexed["type"] == "index_activation"
            and indexed["snapshot_token"] == initial_source
            and indexed["source_commit"] == source_fixture["base"]
            and indexed["root_tree"] == source_fixture["tree"]
            and indexed["repository_transaction_created"] is False,
            "real source index must authenticate the original unchanged repository")

    def operation(name, *flags, code=0, task_path=None, started=False):
        report = invoke([
            "agent", "task", "native", name, node, TENANT, REPOSITORY,
            task_path or task, "--trusted-local", "--sponsor", SPONSOR,
            "--expected-incarnation", incarnation, "--object-format", fmt, *flags,
        ], code)
        require(report["type"] == "native_agent_task" and report["schema_version"] == 1,
                "native task response schema")
        require(report["profile"] == "native-single-task-journal-v1", "native task profile")
        require(report["operation"] == name and report["complete"] is (code == 0),
                "operation completion")
        require(report["publication_authorized"] is False, "task metadata must not grant publication")
        require(report["agent_execution_started"] is started, "actual attempt start must be preserved")
        require("node_cleanup_error" not in report and "signal_cleanup_error" not in report,
                "real process must drain its native owners")
        return report

    def anchor(position):
        return ["--expected-tail-entries", position["entries"],
                "--expected-tail-bytes", position["bytes"],
                "--expected-tail-digest", position["digest"]]

    def original(prepared):
        saved = prepared["request"]
        return ["--request-file", saved["file"], "--expected-request", saved["request_id"],
                "--expected-run", saved["expected_run"]]

    journal = task / "task.journal"

    def prepare(label, observed, operations=OPERATIONS, byte_budget=MIN_BYTES,
                cpu_budget=MIN_CPU, context_spec=None):
        request_path = directory / f"{label}.request"
        before = journal.read_bytes()
        prepared = operation(
            "prepare-claim", *anchor(observed["journal_position"]),
            "--expected-generation", observed["snapshot"]["generation"],
            "--allow-operations", operations, "--budget-bytes", byte_budget,
            "--budget-cpu-micros", cpu_budget, "--lease-secs", 3600,
            "--approval-root", "44" * 32, "--request-file", request_path,
            *([] if context_spec is None else ["--context-spec", context_spec]),
        )
        saved = prepared["request"]
        require(prepared["status"] == "prepared" and prepared["task_mutated"] is False,
                "freeze an independently retained request before claiming")
        require(saved["file"] == str(request_path)
                and saved["request_id"] == sha256(request_path.read_bytes()), "exact request artifact")
        require(saved["before_position"] == observed["journal_position"]
                and saved["claimed_position"]["entries"] == observed["journal_position"]["entries"] + 1,
                "predicted exact claimed position")
        require(saved["pins_must_be_retained_independently"] is True
                and request_path.stat().st_mode & 0o077 == 0, "private independently pinned request")
        require(journal.read_bytes() == before, "prepare must not claim")
        return prepared

    def claim(prepared):
        claimed = operation("claim", *original(prepared))
        require(claimed["persistence"]["status"] == "confirmed"
                and claimed["persistence"]["write"] == "applied", "actual durable claim")
        require(claimed["activation"]["receipt_only"] is True
                and claimed["journal_position"] == prepared["request"]["claimed_position"],
                "real original task activation")
        return claimed

    def release(prepared):
        released = operation("release", *original(prepared), "--disposition", "open")
        require(released["persistence"]["status"] == "confirmed", "exact lease cleanup")
        require(released["snapshot"]["phase"] == "open" and released["snapshot"]["lease"] is None,
                "release must return only the original lease")
        return released

    def prepare_patch(prepared, chosen_spec=spec_path, chosen_patch=patch_path,
                      code=0, task_path=None, started=True):
        return operation("prepare-patch", *original(prepared), "--patch-spec", chosen_spec,
                         "--patch-file", chosen_patch, code=code, task_path=task_path, started=started)

    def recover(prepared, attempted, output, code=0, input_pin=None, tail_pin=None):
        tail = attempted["effect_position"] if tail_pin is None else tail_pin
        return operation(
            "recover-patch", *original(prepared),
            "--expected-input", attempted["candidate_input"] if input_pin is None else input_pin,
            "--expected-effect-entries", tail["entries"],
            "--expected-effect-bytes", tail["bytes"],
            "--expected-effect-digest", tail["digest"], "--bundle-output", output, code=code,
        )

    created = operation("create", "--definition", definition)
    require(created["status"] == "created", "actual native task creation")
    observed = operation("show")
    require(observed["untrusted_definition"]["checks"] == [f"touch {marker}"], "retain inert check text")
    require(not list(node.glob("patch-*")), "no candidate attempt before an explicit grant")

    # A task's desired path and check text cannot manufacture operation scope or
    # replenish an original run whose byte budget is below the candidate envelope.
    for label, scope, budget in [
        ("missing-operation", "read_canonical_object,treefs_workspace", MIN_BYTES),
        ("insufficient-budget", OPERATIONS, MIN_BYTES - 1),
    ]:
        limited = prepare(label, observed, scope, budget)
        claim(limited)
        before = journal.read_bytes()
        refused = prepare_patch(limited, code=2, started=False)
        require(refused["status"] == "refused" and "effect_position" not in refused,
                "insufficient original grant must refuse before any effect owner")
        require(journal.read_bytes() == before and not list(node.glob("patch-*")),
                "a refused grant must not create a new issuing slot")
        observed = release(limited)

    # Context acquisition reserves an allowance within this same original run.
    # A candidate cannot spend that allowance again or burn an attempt slot
    # when either combined dimension is one unit below its required envelope.
    for label, byte_budget, cpu_budget in [
        ("context-byte-budget", MIN_BYTES + CONTEXT_BYTES - 1, MIN_CPU + CONTEXT_CPU),
        ("context-cpu-budget", MIN_BYTES + CONTEXT_BYTES, MIN_CPU + CONTEXT_CPU - 1),
    ]:
        limited = prepare(label, observed, CONTEXT_OPERATIONS, byte_budget,
                          cpu_budget, context_path)
        claim(limited)
        before = journal.read_bytes()
        refused = prepare_patch(limited, code=2, started=False)
        require(refused["status"] == "refused" and "effect_position" not in refused,
                "retained source allowance must be included before starting candidate work")
        require(journal.read_bytes() == before and not list(node.glob("patch-*")),
                "insufficient combined grant must preserve the original issuing slot")
        observed = release(limited)

    first = prepare("first", observed, CONTEXT_OPERATIONS, MIN_BYTES + CONTEXT_BYTES,
                    MIN_CPU + CONTEXT_CPU, context_path)
    original_request = Path(first["request"]["file"]).read_bytes()
    require(original_request[:8] == b"FGTREQ02"
            and first["request"]["context_packet_count"] == 1,
            "original request must durably retain the native source packet")
    before_context = journal.read_bytes()
    retained_context = operation("context", *original(first))
    require(retained_context["status"] == "retained_context_observed"
            and retained_context["source_reads_reissued"] is False
            and retained_context["observation_only"] is True,
            "source observation must restore the original independent request pins")
    source_context = retained_context["source_context"]
    require(source_context["profile"] == "native-task-source-context-v1"
            and source_context["packet_count"] == 1
            and source_context["retained_original_observation"] is True
            and source_context["current_source_revalidated"] is False
            and source_context["source_text_is_untrusted"] is True,
            "retained source text must remain bounded evidence rather than authority")
    require(len(source_context["packets"]) == 1, "one original context packet")
    packet = source_context["packets"][0]
    require(packet["packet_id"] == first["request"]["context_packet_ids"][0]
            and packet["request_intent_commitment"] == first["request"]["expected_run"]
            and packet["authority_receipt"] == first["run"]["original_authority"],
            "packet identity, original task run and authenticated source must remain joined")
    sources = packet["untrusted_sources"]
    require(len(sources) == 1 and sources[0]["untrusted_bytes_hex"] == BEFORE.hex()
            and sources[0]["untrusted_utf8"] == BEFORE.decode(),
            "the candidate's original file bytes must come from real native retrieval")
    evidence = packet["evidence"]
    for key, value in dict(
        tenant_id=TENANT, repository_id=REPOSITORY, incarnation_id=incarnation,
        object_format=fmt, reference_hex=REFERENCE.encode().hex(), head=initial_source,
        commit=source_fixture["base"], tree=source_fixture["tree"],
    ).items():
        require(evidence["source"][key] == value, f"retained source evidence: {key}")
    require(evidence["lexical_generation"] == dict(
        token=indexed["index_token"], number=str(indexed["index_number"])),
        "context must preserve the actual activated source index generation")
    require(evidence["complete"] is True and len(evidence["files"]) == 1,
            "the fixture's exact source selection must hydrate completely")
    selected = evidence["files"][0]
    require(selected["path_hex"] == TARGET.encode().hex()
            and selected["blob"] == source_fixture["before"]
            and selected["source_bytes"] == len(BEFORE)
            and selected["excerpt_windows"] == [dict(byte_offset=0, byte_length=len(BEFORE))],
            "retained excerpt must identify its exact native path, blob and byte window")
    require(any(anchor["channel"] == "content" and anchor["byte_offset"] == 0
                and anchor["byte_length"] == len(b"before") for anchor in selected["anchors"]),
            "native content match must retain its exact source anchor")
    acquisition = evidence["task_context_request"]
    require(acquisition["profile"] == "native-task-source-context-v1"
            and acquisition["selection"] == context_selection
            and acquisition["limits"]["max_source_bytes"] == 8 * 1024 * 1024
            and acquisition["limits"]["max_excerpt_bytes"] == 8 * 1024,
            "operator source selection and fixed acquisition bounds must survive restart")
    require(evidence["preparation_allowance"] == dict(
        bytes=CONTEXT_BYTES, cpu_micros=CONTEXT_CPU,
        effect_journaled=False, measured_consumption=False),
        "retained allowance must remain distinct from actual candidate effect receipts")
    require(first["run"]["budget"]["bytes"] == MIN_BYTES + CONTEXT_BYTES
            and first["run"]["budget"]["cpu_micros"] == MIN_CPU + CONTEXT_CPU
            and retained_context["run"] == first["run"]
            and journal.read_bytes() == before_context,
            "observing source context cannot renew or consume the original task run")
    wrong_context_pins = original(first)
    wrong_context_pins[3] = different_digest(first["request"]["request_id"])
    refused_context = operation("context", *wrong_context_pins, code=2)
    require("source_context" not in refused_context
            and journal.read_bytes() == before_context,
            "an incorrect independent request pin must withhold retained source bytes")
    claimed = claim(first)
    claimed_journal = journal.read_bytes()
    wrong_spec = directory / "wrong-write-grant.json"
    private_json(wrong_spec, dict(spec, paths=[KEEP]))
    refused = prepare_patch(first, wrong_spec, code=2, started=False)
    require(refused["status"] == "refused", "task planned path does not replace independent write grant")
    outside_patch = directory / "outside-plan.patch"
    private_file(outside_patch, unified_patch(KEEP, b"Untouched nested sibling.\n", b"forbidden\n"))
    refused = prepare_patch(first, wrong_spec, outside_patch, code=2, started=False)
    require(refused["status"] == "refused", "independent grant must still respect the original plan")
    require(journal.read_bytes() == claimed_journal and not list(node.glob("patch-*")),
            "path refusals must precede durable candidate work")

    attempted = prepare_patch(first)
    require(attempted["status"] == "candidate_prepared", "actual native candidate prepared")
    require(attempted["execution_profile"] == "native-patch-candidate-only"
            and attempted["process_execution_started"] is False
            and attempted["checks_executed"] is False, "bounded native evaluator only")
    require(attempted["candidate_retained"] is True and attempted["effect_settled"] is True
            and attempted["attempt_budget_consumed"] is True
            and attempted["effect_responsibility_quiescent"] is True, "durable terminal attempt")
    require(attempted["effect_position"]["entries"] == 4, "accepted, bound, started and acknowledged")
    require(attempted["candidate_input"] != attempted["effect_input"], "distinct input domains")
    candidate = attempted["candidate"]
    require(candidate["commit"] == expected["commit"] and candidate["tree"] == expected["tree"],
            "native commit/tree identities must preserve both untouched siblings")
    attempt_dir = Path(attempted["attempt_directory"])
    require(attempt_dir.parent == node and attempt_dir.name.startswith("patch-"),
            "one original run must consume a node-owned issuing slot")
    require(attempt_dir.stat().st_mode & 0o077 == 0, "private attempt custody")
    artifact = Path(candidate["artifact"])
    require(artifact == attempt_dir / "candidate.fgpatch", "actual retained candidate location")
    archive = artifact.read_bytes()
    require(sha256(archive) == candidate["artifact_sha256"] and archive[:8] == b"FGTPCH01",
            "exact retained archive")
    bundle_len, receipt_len = struct.unpack(">QI", archive[8:20])
    require(20 + bundle_len + receipt_len == len(archive), "archive framing")
    bundle = archive[20:20 + bundle_len]
    receipt = json.loads(archive[20 + bundle_len:])
    require(candidate["bundle_bytes"] == len(bundle)
            and candidate["bundle_sha256"] == sha256(bundle), "bundle retention identity")
    for key, value in dict(
        profile="native-task-candidate-v1", request_id=first["request"]["request_id"],
        run_commitment=first["request"]["expected_run"], input_commitment=attempted["candidate_input"],
        reference=REFERENCE, source_commit=source_fixture["base"], candidate_commit=expected["commit"],
        root_tree=expected["tree"], patch_sha256=sha256(patch), patch_bytes=len(patch),
        bundle_sha256=sha256(bundle), bundle_bytes=len(bundle),
        commit_body_sha256=sha256(expected["body"]), paths=[TARGET.encode().hex()],
        checks_executed=False, repository_published=False,
    ).items():
        require(receipt[key] == value, f"actual retained receipt: {key}")
    retained = directory_bytes(attempt_dir)
    require(journal.read_bytes() == claimed_journal and source_token() == initial_source
            and refs() == initial_refs, "candidate preparation must preserve task and canonical source")

    # A second process cannot reopen an issuing broker, including through an
    # independently copied task journal whose original claim is still valid.
    retried = prepare_patch(first, code=2, started=False)
    require(retried["attempt_directory"] == str(attempt_dir), "retry targets original issuing slot")
    copied_task = directory / "copied-task"
    shutil.copytree(task, copied_task)
    copied_task.chmod(0o700)
    copied = operation("show", task_path=copied_task)
    require(copied["journal_position"] == claimed["journal_position"], "copy retains original claim")
    copied_refusal = prepare_patch(first, code=2, task_path=copied_task, started=False)
    require(copied_refusal["claim_id"] == attempted["claim_id"]
            and copied_refusal["candidate_input"] == attempted["candidate_input"]
            and copied_refusal["attempt_directory"] == str(attempt_dir),
            "a valid copied claim must reach the same non-resettable node slot")
    require(directory_bytes(attempt_dir) == retained and len(list(node.glob("patch-*"))) == 1,
            "retries and task copies must not append or create a second budget owner")

    release(first)
    advanced = invoke([
        "issue", "open", node, TENANT, REPOSITORY, 7, "--trusted-local", "--object-format", fmt,
        "--principal", SPONSOR, "--idempotency-key", "task-patch-source-advance",
        "--expected-version", 0, "--title", "Advance canonical source after task work", "--body", "",
    ])
    require(advanced["command_committed"] is True, "actual authority advancement")
    advanced_source = source_token()
    require(advanced_source != initial_source and refs() == initial_refs,
            "canonical metadata advances without publishing the candidate")

    before_context = journal.read_bytes()
    observed_again = operation("context", *original(first))
    require(observed_again["source_context"] == source_context
            and observed_again["run"] == retained_context["run"]
            and observed_again["source_reads_reissued"] is False
            and observed_again["observation_only"] is True,
            "source advancement must not refresh the original context, run, budget or expiry")
    require(Path(first["request"]["file"]).read_bytes() == original_request
            and journal.read_bytes() == before_context
            and directory_bytes(attempt_dir) == retained,
            "passive context disclosure cannot alter request, lease or candidate custody")

    output = directory / "recovered.bundle"
    recovered = recover(first, attempted, output)
    require(recovered["status"] == "candidate_recovered"
            and recovered["independent_effect_tail_verified"] is True
            and recovered["effect_position"] == attempted["effect_position"], "pinned passive recovery")
    require(recovered["run"]["commitment"] == first["run"]["commitment"]
            and recovered["run"]["expires_at_logical_time"] == first["run"]["expires_at_logical_time"]
            and recovered["run"]["budget"] == first["run"]["budget"], "recovery cannot renew the run")
    require(recovered["effect_receipt"] == attempted["effect_receipt"]
            and recovered["effect_responsibility_quiescent"] is True
            and recovered["attempt_budget_consumed"] is True
            and recovered["repository_published"] is False, "original settled charge remains")
    require(output.read_bytes() == bundle, "export must preserve exact original acknowledged bytes")
    repeated_output = directory / "recovered-again.bundle"
    repeated = recover(first, attempted, repeated_output)
    require(repeated["effect_receipt"] == attempted["effect_receipt"]
            and repeated_output.read_bytes() == bundle, "repeat recovery is passive export")

    # The ordinary native workspace consumer must verify and review the exported
    # bundle. Hash-only assertions cannot substitute for this actual integration.
    review = invoke([
        "workspace", "inspect", node, TENANT, REPOSITORY, REFERENCE, output,
        "--trusted-local", "--expected-base", source_fixture["base"],
        "--expected-commit", expected["commit"],
    ])
    check_review(review, fmt, source_fixture, expected, bundle)

    bad_tail = dict(attempted["effect_position"],
                    digest=different_digest(attempted["effect_position"]["digest"]))
    for name, keyword in [
        ("wrong-tail", dict(tail_pin=bad_tail)),
        ("wrong-input", dict(input_pin=different_digest(attempted["candidate_input"]))),
    ]:
        refused_output = directory / f"{name}.bundle"
        recover(first, attempted, refused_output, code=2, **keyword)
        require(not refused_output.exists(), "invalid independent pin must not export bytes")
    corrupted = bytearray(archive)
    corrupted[20 + bundle_len // 2] ^= 1
    artifact.write_bytes(corrupted)
    tampered_output = directory / "tampered.bundle"
    try:
        recover(first, attempted, tampered_output, code=2)
        require(not tampered_output.exists(), "tampered retained bytes must not be re-endorsed")
    finally:
        artifact.write_bytes(archive)
    for refused_output in [task / "forbidden.bundle", node / "forbidden.bundle"]:
        recover(first, attempted, refused_output, code=2)
        require(not refused_output.exists(), "export cannot mutate task or node custody")
    recover(first, attempted, output, code=2)
    require(output.read_bytes() == bundle, "an existing export must never be overwritten")
    require(directory_bytes(attempt_dir) == retained and source_token() == advanced_source
            and refs() == initial_refs, "recovery and refusals must not reissue work or publish")

    # This is a valid, authorized patch whose old context is wrong. It must reach
    # the real evaluator AFTER durable start, fail honestly, and keep its charge.
    observed = operation("show")
    failed_request = prepare("failing-context", observed)
    claim(failed_request)
    bad_patch = directory / "context-mismatch.patch"
    private_file(bad_patch, unified_patch(TARGET, b"not the actual old file\n", AFTER))
    failed = prepare_patch(failed_request, chosen_patch=bad_patch, code=2)
    require(failed["status"] == "candidate_attempt_failed" and failed["candidate"] is None,
            "real hunk failure must not fabricate a successful candidate")
    require(failed["effect_settled"] is True and failed["attempt_budget_consumed"] is True
            and failed["effect_responsibility_quiescent"] is True
            and failed["effect_position"]["entries"] == 4, "failed started attempt remains charged")
    failure_dir = Path(failed["attempt_directory"])
    require(failure_dir.parent == node and failure_dir != attempt_dir, "new run gets its own slot")
    failure_receipt = json.loads((failure_dir / "failure.json").read_bytes())
    require(failure_receipt["candidate"] is None and failure_receipt["reason"] == "refused"
            and failure_receipt["run_commitment"] == failed_request["request"]["expected_run"],
            "explicit typed failure receipt")
    require(not (failure_dir / "candidate.fgpatch").exists(), "no candidate artifact on hunk failure")
    failed_retained = directory_bytes(failure_dir)
    prepare_patch(failed_request, code=2, started=False)
    require(directory_bytes(failure_dir) == failed_retained, "fixed patch cannot reset a failed run")
    release(failed_request)
    absent_output = directory / "failed-attempt.bundle"
    recovered_failure = recover(failed_request, failed, absent_output, code=2)
    require(recovered_failure["status"] == "failed_attempt_recovered"
            and recovered_failure["candidate"] is None
            and recovered_failure["effect_receipt"] == failed["effect_receipt"],
            "failed recovery must report the exact original terminal attempt")
    require(recovered_failure["attempt_budget_consumed"] is True
            and recovered_failure["effect_responsibility_quiescent"] is True
            and not absent_output.exists(), "failed recovery exports no fabricated bundle")
    require(directory_bytes(failure_dir) == failed_retained
            and directory_bytes(attempt_dir) == retained, "passive recovery cannot mutate either attempt")
    require(source_token() == advanced_source and refs() == initial_refs,
            "all task work and recovery leave canonical publication separate")
    require(not marker.exists(), "untrusted check text must never execute")
    print(f"NATIVE_TASK_PATCH format={fmt} passed commands={calls}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    arguments = parser.parse_args()
    fg = arguments.fg.resolve(strict=True)
    if not fg.is_file() or not os.access(fg, os.X_OK):
        parser.error("--fg must name the actual built executable")
    with tempfile.TemporaryDirectory(prefix="fg-native-task-patch-") as temporary:
        root = Path(temporary).resolve()
        for fmt in ("sha1", "sha256"):
            run_case(fg, root / fmt, fmt)


if __name__ == "__main__":
    main()
