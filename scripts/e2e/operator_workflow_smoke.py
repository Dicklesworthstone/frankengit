#!/usr/bin/env python3
"""Run the shipped JS watcher/check publisher against a supplied real native node.

Fixed, secret-free trusted-host scripts only. Canonical Rust PR reads establish
publication; schema peers, workflow success and local receipts do not.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import time

from operator_issue_smoke import OperatorCampaign, issue_server, TOKEN
from operator_artifact_smoke import artifact_case
from operator_workspace_smoke import file_tree
from patch_smoke import loose
from scoped_events_smoke import PRINCIPAL, REPOSITORY, TENANT, file_sha256, require

ROOT = Path(__file__).resolve().parents[2]
SOURCE, TARGET = "refs/heads/feature", "refs/heads/main"
CONCLUSIONS = {"a_success": "success", "b_failure": "failure", "c_skipped": "action_required"}


def check_id(job):
    preimage = (b"frankengit/trusted-workflow-check/v1\0" + bytes.fromhex(PRINCIPAL)
                + bytes.fromhex(job["run_id"]) + bytes.fromhex(job["attempt_id"])
                + hashlib.sha256(job["job"].encode()).digest())
    return "check/" + base64.b32hexencode(hashlib.sha256(preimage).digest()).decode().lower().rstrip("=")


def node_rows(c, script, arguments, expected=0, *, error_reply=False):
    """Use the shared request/drain owner for every retained NDJSON command."""
    return c.node_command(script, arguments, expected, error_reply=error_reply, json_lines=True)


def verify_fixture(c, source, oracle_run, fmt, label, *arguments):
    command = [str(ROOT / "scripts/e2e/oracle/oracle.sh"), "capture", "git-2.54.0", str(oracle_run),
               str(source.relative_to(oracle_run / "work")), fmt + "-workflow-" + label, "--",
               *(arguments or ("fsck", "--full", "--strict", "--no-reflogs"))]
    with (source.parent / (label + ".oracle.stdout")).open("wb") as out, (source.parent / (label + ".oracle.stderr")).open("wb") as err:
        checked = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=30, check=False)
    c.record(kind="pinned_git_fixture_operation", command=command, exit=checked.returncode)
    if checked.returncode:
        sys.stderr.write((source.parent / (label + ".oracle.stderr")).read_text(errors="replace"))
    require(checked.returncode == 0, "pinned sandboxed Git rejected workflow objects")


def supervisor_selection(home, config):
    state = home / "supervisor"
    state.mkdir(mode=0o700)
    selected = dict(schema="frankengit-workflow-supervisor-v1", state_directory=str(state), lanes=[dict(
        name="selected", publisher=dict(schema="frankengit-workflow-check-publisher-v1", watch=config,
                                       state_directory=str(home / "publisher"), principal_id=PRINCIPAL))])
    selection = home / "supervisor.json"
    selection.write_text(json.dumps(selected))
    return selection


def native_reply_loss_launcher(c, home, trigger=None):
    # Run the real native binary with its direct dispatch stdout redirected.
    # Other commands, including the pinned source read, use their normal pipes.
    condition = 'True' if trigger is None else f'os.path.exists({str(trigger)!r})'
    launcher = home / "native-stdout-loss"
    launcher.write_text(
        f"#!{Path(sys.executable).resolve()}\n"
        "import os, sys\n"
        f"if sys.argv[1:3] == ['workflow', 'dispatch'] and {condition}:\n"
        "    with open('/dev/full', 'wb') as sink:\n"
        "        os.dup2(sink.fileno(), 1)\n"
        f"os.execv({str(c.fg)!r}, [{str(c.fg)!r}, *sys.argv[1:]])\n"
    )
    launcher.chmod(0o700)
    return launcher


def kill_active_dispatch(owner, fg, repository):
    children = Path(f"/proc/{owner.pid}/task/{owner.pid}/children")
    expected = [os.fsencode(fg), b"workflow", b"dispatch", os.fsencode(repository)]
    for pid in map(int, children.read_text().split()):
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            continue
        try:
            command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            if command[:4] == expected and str(pid) in children.read_text().split():
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                return pid
        except FileNotFoundError:
            continue
        finally:
            os.close(fd)
    raise AssertionError("supervisor has no original active native dispatch child")


def supervisor_case(c, home, repository, config, canonical, next_revision):
    fmt = config["object_format"]
    watch, publisher, state = Path(config["state_directory"]), home / "publisher", home / "supervisor"
    drop_reply = home / "drop-native-dispatch-reply"
    config = dict(config, fg=str(native_reply_loss_launcher(c, home, drop_reply)))
    selection = supervisor_selection(home, config)
    script = ROOT / "scripts/fg_workflow_supervisor.mjs"

    def call(action, *extra, expected=0):
        return node_rows(c, script, [action, "--config", str(selection),
                         *([] if action == "status" else ["--trusted-local"]), *extra], expected)

    def settled_status(value, failed, succeeded, committed):
        require(value["type"] == "workflow_supervisor_status" and value["read_only"] is True
                and value["owner_present"] is False and len(value["lanes"]) == 1, "supervisor status owner/scope changed")
        lane = value["lanes"][0]
        require("error" not in lane and lane["watcher"]["observed_failed"] == failed
                and lane["watcher"]["observed_succeeded"] == succeeded
                and lane["watcher"]["execution_unknown"] == lane["watcher"]["queued"] == 0
                and lane["watcher"]["owner_present"] is False
                and lane["publication"]["committed"] == committed
                and lane["publication"]["pending"] == lane["publication"]["unknown"] == lane["publication"]["refused"] == 0
                and lane["publication"]["unplanned_runs"] == 0
                and lane["publication_owner_present"] is lane["recovery_owner_present"] is False,
                "supervisor lost settled watcher/publication custody")

    def checks(page, conclusions):
        jobs = {check_id(job): job for path in publisher.glob("plan-*.json")
                for job in json.loads(path.read_bytes())["jobs"]}
        require(len(page["checks"]) == 3 and {row["job"] for row in page["checks"]} == set(conclusions),
                "canonical check set incomplete or duplicated")
        for row in page["checks"]:
            job = jobs[row["id"]]
            require(row["publisher"] == PRINCIPAL and row["conclusion"] == conclusions[row["job"]]
                    and all(row[key] == job[key] for key in ("run_id", "attempt_id", "graph_root", "evidence_sha256")),
                    "canonical supervisor publication identity or conclusion changed")

    initial_status = call("status")[-1]
    settled_status(initial_status, 0, 0, 0)
    require(initial_status["bound"] is False and canonical()["checks"] == [], "unstarted supervisor published state")
    first = call("once", expected=1)[-1]
    lane = first["lanes"][0]
    original_plan, = publisher.glob("plan-*.json")
    require(first["failed"] is True and first["pending"] is first["containment_unknown"] is False
            and "error" not in lane and lane["execution"]["outcome"] == "observed_failed"
            and lane["execution"]["watch_id"] == json.loads(original_plan.read_bytes())["watch_id"]
            and "native_directory" not in lane["execution"]
            and lane["before"]["committed"] == 0 and lane["after"]["committed"] == 3,
            "real workflow failure was hidden or did not reach publication")
    marker = home / "executions"
    require(marker.read_bytes() == b"sf", "supervisor did not execute exactly success/failure/skip")
    page = canonical()
    checks(page, CONCLUSIONS)
    c.facts[fmt + "_failed_execution_still_publishes"] = True
    c.facts[fmt + "_exact_native_job_identities"] = True

    authority = c.run("at", repository, TENANT, REPOSITORY, "latest")
    settled_status(call("status")[-1], 1, 0, 3)
    again = call("once", expected=1)[-1]
    require(again["lanes"][0]["execution"]["type"] == "workflow_watch_idle"
            and again["lanes"][0]["execution"]["reason"] == "commit_already_observed"
            and marker.read_bytes() == b"sf" and canonical() == page
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "new supervisor process reran or republished an observed failed workflow")
    c.facts[fmt + "_status_restart_dedup"] = True

    tip = next_revision()
    require(canonical(8, tip)["checks"] == [], "new revision inherited old success")
    service = call("serve", "--max-cycles", "2", "--interval-ms", "1")
    require(len(service) == 3 and [row["type"] for row in service] ==
            ["workflow_supervisor_cycle", "workflow_supervisor_cycle", "workflow_supervisor_service"]
            and [row["cycle"] for row in service[:2]] == [1, 2] and service[-1]["cycles"] == 2
            and service[0]["lanes"][0]["execution"]["outcome"] == "observed_succeeded"
            and service[1]["lanes"][0]["execution"]["type"] == "workflow_watch_idle"
            and service[-1]["quarantined"] == [] and marker.read_bytes() == b"sfsfx",
            "bounded supervisor service did not execute the new permitted revision exactly once")
    require(all(row["failed"] is row["pending"] is row["stopped"] is row["containment_unknown"] is False
                and row["authoritative_check"] is row["execution_retried"] is False for row in service),
            "service scope or terminal flags changed")
    current = canonical(8, tip)
    checks(current, {name: "success" for name in CONCLUSIONS})
    settled_status(call("status")[-1], 1, 1, 6)
    c.facts[fmt + "_permitted_revision_and_bounded_service"] = True

    authority = c.run("at", repository, TENANT, REPOSITORY, "latest")
    original = next(watch.glob("result-*.json"))
    saved = home / "retained-summary"
    saved.mkdir(mode=0o700)
    original.rename(saved / original.name)
    retained = {str(path.relative_to(home)): path.read_bytes() for directory in [watch, publisher, state]
                for path in directory.iterdir() if path.is_file()}
    missing_status = call("status", expected=2)[-1]
    require(missing_status["lanes"][0]["watcher"]["execution_unknown"] == 1,
            "missing completed summary was treated as permission to rerun")
    unavailable = home / "retained-native-store"
    repository.rename(unavailable)
    try:
        repaired = call("reconcile")[-1]
        require(repaired["type"] == "workflow_supervisor_reconciliation" and repaired["failed"] is repaired["pending"] is False
                and repaired["execution_retried"] is repaired["publication_submitted"] is repaired["locks_removed"] is False,
                "offline reconciliation executed, published or erased an owner")
        settled_status(call("status")[-1], 1, 1, 6)
    finally:
        unavailable.rename(repository)
    require(original.read_bytes() == (saved / original.name).read_bytes()
            and all((home / name).read_bytes() == data for name, data in retained.items())
            and canonical(8, tip) == current and marker.read_bytes() == b"sfsfx"
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "reconciliation changed original custody, repeated execution or canonical state")
    c.facts[fmt + "_offline_summary_reconciliation"] = True
    for directory in [watch, publisher, state]:
        require(not (directory / "owner.lock").exists() and not (directory / "recovery.lock").exists(), "completed owner lock remains")
        for path in [directory, *directory.iterdir()]:
            require(path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0, "public or foreign workflow custody")
    c.facts[fmt + "_original_custody_and_owners"] = True
    require(first["authoritative_check"] is first["execution_retried"] is False
            and repaired["authoritative_check"] is False and current["merge_permission"] is None,
            "local workflow observation became merge authority")
    c.facts[fmt + "_native_authority_and_scope"] = True
    lost_tip = next_revision(tip, 9)
    empty_page = canonical(9, lost_tip)
    before_loss = marker.read_bytes()
    require(empty_page["checks"] == [], "new revision inherited old checks")
    drop_reply.touch()
    try:
        lost = call("once", expected=1)[-1]
    finally:
        drop_reply.unlink()
    lane = lost["lanes"][0]
    observations = call("status", expected=2)[-1]
    require(lost["containment_unknown"] is False and lane["error"]["stage"] == "execution"
            and "Dispatch unresolved" in lane["error"]["message"]
            and observations["owner_present"] is False
            and observations["lanes"][0]["watcher"]["owner_present"] is False
            and observations["lanes"][0]["watcher"]["execution_unknown"] == 1,
            "lost native reply did not leave an unowned unresolved execution")
    intent, = [value for path in watch.glob("intent-*.json") if
               (value := json.loads(path.read_bytes()))["commit"] == lost_tip]
    batch = Path(config["run_parent"]) / ("dispatch-" + intent["run_id"])
    witness, report = batch / "finalization.json", batch / "report.json"
    witness_bytes, report_bytes = witness.read_bytes(), report.read_bytes()
    result = watch / f"result-{intent['id']}.json"
    plan = publisher / f"plan-{intent['id']}.json"
    require(json.loads(witness_bytes) == dict(type="workflow_dispatch_finalization", schema_version=1,
            node_closed=True, report_sha256=hashlib.sha256(report_bytes).hexdigest())
            and not (watch / f"reply-{intent['id']}.json").exists()
            and not result.exists() and not plan.exists()
            and marker.read_bytes() == before_loss + b"sfx" and canonical(9, lost_tip) == empty_page,
            "lost reply did not preserve the original finalized report and outstanding checks")

    saved_witness = home / "retained-native-finalization.json"
    witness.rename(saved_witness)
    try:
        blocked = call("once", expected=1)[-1]
        require("unresolved" in blocked["lanes"][0]["error"]["message"]
                and not result.exists() and not plan.exists()
                and marker.read_bytes() == before_loss + b"sfx" and canonical(9, lost_tip) == empty_page,
                "restart used an unproved report for execution or check publication")
    finally:
        saved_witness.rename(witness)

    before_reconciliation = c.run("at", repository, TENANT, REPOSITORY, "latest")
    repository.rename(unavailable)
    try:
        pending = call("reconcile", expected=2)[-1]
        require(pending["pending"] is True and pending["failed"] is False
                and pending["execution_retried"] is pending["publication_submitted"] is pending["locks_removed"] is False,
                "offline reconciliation reported missing check plans as settled or admitted new effects")
        for lane in [pending["lanes"][0], call("status", expected=2)[-1]["lanes"][0]]:
            require(lane["watcher"]["execution_unknown"] == 0 and lane["watcher"]["observed_succeeded"] == 2
                    and lane["publication"]["unplanned_runs"] == 1 and lane["publication"]["pending"] == 0
                    and lane["publication"]["committed"] == 6 and "error" not in lane,
                    "bound supervisor omitted the exact recovered run awaiting publication planning")
    finally:
        unavailable.rename(repository)
    require(result.is_file() and not plan.exists()
            and marker.read_bytes() == before_loss + b"sfx" and canonical(9, lost_tip) == empty_page
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == before_reconciliation,
            "offline custody reconciliation published, reran or changed canonical authority")

    restarted = call("once")[-1]
    lane = restarted["lanes"][0]
    require(restarted["failed"] is restarted["pending"] is restarted["containment_unknown"] is False
            and lane["before"]["committed"] == lane["after"]["committed"] == 9
            and lane["execution"]["reason"] == "commit_already_observed"
            and result.exists() and plan.exists(),
            "ordinary restart did not publish the recovered jobs before checking for work")
    recovered_page = canonical(9, lost_tip)
    checks(recovered_page, {name: "success" for name in CONCLUSIONS})
    recovered_plan = json.loads(plan.read_bytes())
    require(recovered_plan["report_sha256"] == json.loads(result.read_bytes())["report_sha256"]
            and all(Path(job["directory"]).parent == batch for job in recovered_plan["jobs"]),
            "publication did not use the original finalized report and attempt custody")
    recovered_head = c.run("at", repository, TENANT, REPOSITORY, "latest")
    repeated = call("once")[-1]["lanes"][0]
    require(repeated["before"]["committed"] == repeated["after"]["committed"] == 9
            and marker.read_bytes() == before_loss + b"sfx"
            and witness.read_bytes() == witness_bytes and report.read_bytes() == report_bytes
            and canonical(9, lost_tip) == recovered_page
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == recovered_head,
            "repeated restart changed custody, repeated execution or republished checks")
    settled_status(call("status")[-1], 1, 2, 9)
    c.facts[fmt + "_offline_reconciled_run_awaits_publication_plan"] = True
    c.facts[fmt + "_restart_reconciles_finalized_dispatch"] = True

    blocked_tip = next_revision(lost_tip, 10)
    pending_page = canonical(10, blocked_tip)
    before_signal = marker.read_bytes()
    pending_head = c.run("at", repository, TENANT, REPOSITORY, "latest")
    require(pending_page["checks"] == [], "new interrupted run inherited checks")
    active = home / "dispatch-active"
    release = home / "dispatch-release"
    output, errors = home / "native-kill.out", home / "native-kill.err"
    args = [str(c.node), str(script), "once", "--config", str(selection), "--trusted-local"]
    try:
        with output.open("wb") as out, errors.open("wb") as err:
            with subprocess.Popen(args, stdout=out, stderr=err) as owner:
                deadline = time.monotonic() + 20
                while not active.exists() and owner.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                try:
                    require(active.exists() and owner.poll() is None, "native step did not start before the test deadline")
                    pid = kill_active_dispatch(owner, c.fg, repository)
                    exit_code = owner.wait(timeout=10)
                finally:
                    release.touch()
                    if owner.poll() is None:
                        owner.kill()
                        owner.wait(timeout=10)
        c.record(kind="native_dispatch_owner_killed", pid=pid, supervisor_exit=exit_code)
        require(exit_code == 1, "surviving supervisor did not report native process loss")
        lost = json.loads(output.read_bytes())
        lane = lost["lanes"][0]
        require(lane["error"]["stage"] == "execution" and "signal=SIGKILL" in lane["error"]["message"],
                "real native signal loss was not observed")
        require(lost["containment_unknown"] and lane["error"]["containment_unknown"],
                "native signal death released containment responsibility")
        locks = [state / "owner.lock", watch / "owner.lock"]
        identities = [lock.stat().st_ino for lock in locks]
        retained = call("status", expected=2)[-1]
        require(retained["owner_present"] and retained["lanes"][0]["watcher"]["owner_present"]
                and retained["lanes"][0]["watcher"]["execution_unknown"] == 1,
                "native loss did not retain original execution custody")
        original, = [intent for path in watch.glob("intent-*.json") if
                     (intent := json.loads(path.read_bytes()))["commit"] == blocked_tip]
        batch = Path(config["run_parent"]) / ("dispatch-" + original["run_id"])
        require(bool(list(batch.glob("workflow-*/attempt.json"))) and not (batch / "finalization.json").exists(),
                "native process loss missed the pre-finalization execution boundary")
        pending = call("reconcile", expected=2)[-1]
        require(pending["lanes"][0]["watcher"]["execution_unknown"] == 1
                and not pending["execution_retried"] and not pending["publication_submitted"],
                "reconciliation treated the terminated native child as completed")
        refused = c.node_command(script, ["once", "--config", str(selection), "--trusted-local"], 1,
                                 error_reply=True, text_reply=True)
        require([lock.stat().st_ino for lock in locks] == identities
                and "EEXIST" in refused
                and marker.read_bytes() == before_signal + b"s"
                and canonical(10, blocked_tip) == pending_page
                and c.run("at", repository, TENANT, REPOSITORY, "latest") == pending_head,
                "native signal recovery changed locks, repeated work or advanced canonical state")
        c.facts[fmt + "_native_signal_keeps_execution_fences"] = True
    finally:
        release.touch()
    print(f"OPERATOR_SUPERVISOR {fmt}: actual execution/publication, bounded service, dedup, offline reconciliation and finalized dispatch recovery", flush=True)


def run_case(c, oracle_run, fmt, nested, supervised=False):
    home = c.work / fmt
    home.mkdir(mode=0o700)
    source, repository = home / "source", home / "repository"
    (source / "refs/heads").mkdir(parents=True)
    (source / "HEAD").write_text(f"ref: {TARGET}\n")
    (source / "config").write_text("[core]\nbare=true\nrepositoryformatversion=" +
        ("0\n" if fmt == "sha1" else "1\n[extensions]\nobjectformat=sha256\n"))
    workflow_dir, inputs = ("ci/workflows", "inputs/selected") if nested else ("ci", "inputs")
    marker = home / "executions"
    log = shlex.quote(str(marker))
    artifact_build = "" if supervised else "; printf 'artifact\\000bytes\\377' > result.bin; chmod +x result.bin; printf 'log\\000bytes\\377' >&2"
    artifact_check = "" if supervised else ("set -eu; printf 'artifact\\000bytes\\377' > expected.bin; "
        "test -x .fgit-artifacts/result.bin; cmp expected.bin .fgit-artifacts/result.bin; "
        f"printf verified > {shlex.quote(str(home / 'artifact-delivery-verified'))}; ")
    dependency = "" if supervised else "    needs: a_success\n"
    workflow = ("name: native-operator\non: push\njobs:\n"
        "  a_success:\n    runs-on: fgit-trusted-local\n    steps:\n"
        f"      - run: test \"$(cat {inputs}/message.txt)\" = 'selected native workflow input'; test ! -e elsewhere/secret; "
        f"test ! -e inputs/omitted; printf s >> {log}; printf workflow-ok{artifact_build}\n"
        f"  b_failure:\n{dependency}    runs-on: fgit-trusted-local\n    steps:\n"
        f"      - run: {artifact_check}printf f >> {log}; printf workflow-failed; exit 7\n"
        "  c_skipped:\n    needs: b_failure\n    runs-on: fgit-trusted-local\n    steps:\n"
        f"      - run: printf x >> {log}\n").encode()
    files = {(workflow_dir + "/workflow.yml").encode(): (b"100644", workflow),
             (inputs + "/message.txt").encode(): (b"100644", b"selected native workflow input\n"),
             b"elsewhere/secret": (b"100644", b"unselected fixture, not a credential\n")}
    if nested:
        files[b"inputs/omitted"] = (b"100644", b"unselected nested sibling\n")
    tree, _ = file_tree(fmt, files, lambda kind, body: loose(source, fmt, kind, body))

    def commit(parents, message):
        body = (f"tree {tree}\n" + "".join(f"parent {p}\n" for p in parents) +
                "author Workflow Fixture <workflow@example.invalid> 1 +0000\n"
                "committer Workflow Fixture <workflow@example.invalid> 1 +0000\n\n" + message + "\n").encode()
        return loose(source, fmt, "commit", body)

    target = commit([], "target")
    tip = commit([target], "source")
    for ref, value in ((TARGET, target), (SOURCE, tip)):
        (source / ref).write_text(value + "\n")
    raw_ref = b"refs/heads/feature-\xff"
    if not supervised:
        for i in range(101):
            (source / f"refs/heads/aux-{i:03d}").write_text(target + "\n")
        with open(os.fsencode(source) + b"/" + raw_ref, "wb") as native_ref:
            native_ref.write((tip + "\n").encode("ascii"))
    verify_fixture(c, source, oracle_run, fmt, "initial")
    c.run("init", repository, TENANT, REPOSITORY, fmt)
    c.run("import", repository, TENANT, REPOSITORY, PRINCIPAL, "operator-workflow-fixture", source)
    credentials, incarnation = c.credentials(repository, home)
    header = credentials.read_text().splitlines()[0]

    def grants(scopes):
        pending = home / "credentials.next"
        pending.write_text(f"{header}\n{hashlib.sha256(TOKEN.encode()).hexdigest()} {PRINCIPAL} {scopes}\n")
        pending.replace(credentials)

    token = home / "token"
    token.write_text(TOKEN)
    watch_state, run_parent, pub_state = (home / name for name in ("watch", "runs", "publisher"))
    for directory in (watch_state, run_parent, pub_state):
        directory.mkdir(mode=0o700)
    config = dict(schema="frankengit-workflow-watch-v1", fg=str(c.fg), storage_root=str(repository),
        tenant_id=TENANT, repository_id=REPOSITORY, repository_incarnation=incarnation, object_format=fmt,
        ref_hex=SOURCE.encode().hex(), workflow_directory_hex=workflow_dir.encode().hex(),
        input_prefixes_hex=[workflow_dir.encode().hex(), inputs.encode().hex()], event="push",
        state_directory=str(watch_state), run_parent=str(run_parent), max_runs=16,
        trust="selected-branch-host-execution")
    if not supervised:
        artifact_root = home / "artifacts"
        artifact_root.mkdir(mode=0o700)
        config["artifacts"] = dict(root=str(artifact_root), maximum_file_mib=1, total_payload_mib=2,
            capture_logs=True, selections=[dict(workflow_path_hex=(workflow_dir + "/workflow.yml").encode().hex(),
                job_id="a_success", output_path_hex=b"result.bin".hex())], total_delivery_mib=1,
            inputs=[dict(workflow_path_hex=(workflow_dir + "/workflow.yml").encode().hex(),
                consumer_job_id="b_failure", producer_job_id="a_success", output_path_hex=b"result.bin".hex(),
                destination_hex=b"result.bin".hex())])
    config_path = home / "watch.json"
    config_path.write_text(json.dumps(config))
    watch_cli, check_cli = ROOT / "scripts/fg_workflow_watch.mjs", ROOT / "scripts/fg_workflow_checks.mjs"
    watch_args = ["--config", str(config_path), "--trusted-local"]

    def open_pull(number, selected_tip):
        opened = json.loads(c.run("pr", "open", repository, TENANT, REPOSITORY, str(number), "--trusted-local",
            "--principal", PRINCIPAL, "--idempotency-key", "operator-workflow-pr" if number == 7 else "operator-workflow-pr-" + str(number), "--expected-version", "0",
            "--source-ref", SOURCE, "--target-ref", TARGET, "--expected-source", selected_tip, "--expected-target", target,
            "--title", "Native workflow operator", "--body", "Fixed trusted fixture", "--object-format", fmt))
        require(opened["command_committed"] is True and opened["node_closed"] is True, "PR did not commit and close")

    def canonical(number=7, selected_tip=tip):
        page = json.loads(c.run("pr", "checks", repository, TENANT, REPOSITORY, str(number), "--trusted-local", "--object-format", fmt))
        require(page["type"] == "pull_request_checks" and page["schema_version"] == 1
                and page["tenant_id"] == TENANT and page["repository_id"] == REPOSITORY
                and page["repository_incarnation"] == incarnation and page["object_format"] == fmt
                and page["found"] is True and page["number"] == str(number) and page["pull_request_version"] == "1"
                and page["node_closed"] is True and page["source_current"] is True and page["source_tip"] == selected_tip
                and page["target_tip"] == target and page["source_ref_hex"] == SOURCE.encode().hex()
                and page["target_ref_hex"] == TARGET.encode().hex() and page["complete"] is True
                and page["scope"] == "trusted_workflow_observations" and page["merge_permission"] is None,
                "canonical check scope or source/cleanup changed")
        return page

    if supervised:
        def next_revision(parent=tip, number=8):
            # A distinct permitted fixture revision; the original failing input,
            # execution and receipts remain retained and keep their conclusions.
            permitted_workflow = workflow.replace(b"exit 7", b"exit 0")
            if number == 10:
                active = shlex.quote(str(home / "dispatch-active"))
                release = shlex.quote(str(home / "dispatch-release"))
                barrier = (f"printf active > {active}; n=0; "
                           f"until test -e {release} || test \"$n\" -ge 150; do sleep 0.1; n=$((n+1)); done; ")
                permitted_workflow = permitted_workflow.replace(b"printf workflow-ok", barrier.encode() + b"printf workflow-ok", 1)
            permitted = {**files, (workflow_dir + "/workflow.yml").encode(): (b"100644", permitted_workflow)}
            next_tree, _ = file_tree(fmt, permitted, lambda kind, body: loose(source, fmt, kind, body))
            timestamp = number - 6
            body = (f"tree {next_tree}\nparent {parent}\nauthor Workflow Fixture <workflow@example.invalid> {timestamp} +0000\n"
                    f"committer Workflow Fixture <workflow@example.invalid> {timestamp} +0000\n\nPermitted workflow twin\n").encode()
            next_tip = loose(source, fmt, "commit", body)
            (source / SOURCE).write_text(next_tip + "\n")
            suffix = "" if number == 8 else f"-{number}"
            bundle = f"permitted{suffix}.bundle"
            verify_fixture(c, source, oracle_run, fmt, "permitted" + suffix)
            verify_fixture(c, source, oracle_run, fmt, "permitted-bundle" + suffix, "bundle", "create", "../" + bundle, SOURCE)
            c.run("bundle", "sync-import", repository, TENANT, REPOSITORY, home / bundle,
                  "--trusted-local", "--object-format", fmt, "--principal", PRINCIPAL, "--key-stdin",
                  "--allow-ref-updates", "--expect", SOURCE + "=" + parent,
                  input_bytes=("operator-supervisor-permitted-fixture" + suffix).encode())
            open_pull(number, next_tip)
            return next_tip
        open_pull(7, tip)
        supervisor_case(c, home, repository, config, canonical, next_revision)
        return

    before = c.run("at", repository, TENANT, REPOSITORY, "latest")
    refs_args = ["refs", repository, TENANT, REPOSITORY, "--trusted-local", "--object-format", fmt]
    page = json.loads(c.run(*refs_args, "--limit", "100"))
    require(page["has_more"] and len(page["references"]) == 100 and
            all(row["reference_hex"] < config["ref_hex"] for row in page["references"]),
            "fixture did not place the watched ref beyond the first inventory page")
    for reference, expected_tip in ((SOURCE.encode(), tip), (raw_ref, tip), (b"refs/heads/featur", None)):
        found = json.loads(c.run(*refs_args, "--ref-hex", reference.hex(), "--expected-head", page["snapshot_token"]))
        require(found == dict(type="reference_lookup", schema_version=1, node_closed=True, tenant_id=TENANT,
                    repository_id=REPOSITORY, repository_incarnation=incarnation, object_format=fmt,
                    reference_hex=reference.hex(), snapshot_token=page["snapshot_token"], source_head=page["source_head"],
                    tip=expected_tip),
                "exact ref lookup changed a native name, scope, pin or nullable tip")
    wrong_state = home / "wrong-incarnation-watch"
    wrong_state.mkdir(mode=0o700)
    wrong_config = home / "wrong-incarnation.json"
    wrong_incarnation = ("0" if incarnation[0] != "0" else "1") + incarnation[1:]
    wrong_config.write_text(json.dumps(dict(config, state_directory=str(wrong_state),
                                           repository_incarnation=wrong_incarnation)))
    wrong_args = ["--config", str(wrong_config), "--trusted-local"]
    wrong = c.node_command(watch_cli, ["once", *wrong_args], 2, error_reply=True)
    require(wrong["type"] == "workflow_watch_error" and "lookup scope or closure" in wrong["message"] and
            c.node_command(watch_cli, ["status", *wrong_args])["records"] == [] and
            not marker.exists() and not list(run_parent.iterdir()),
            "a foreign incarnation created execution custody or started a native run")
    c.facts[f"{fmt}_watch_exact_ref_and_incarnation"] = True
    watched = c.node_command(watch_cli, ["once", *watch_args], 1)
    require(watched["outcome"] == "observed_failed" and marker.read_bytes() == b"sf",
            "watcher did not observe exactly the real success/failure/skip execution")
    native_dispatch = json.loads((Path(watched["native_directory"]) / "dispatch.json").read_bytes())
    require(native_dispatch["source_head"] == page["source_head"] and
            native_dispatch["source_ref_hex"] == config["ref_hex"] and native_dispatch["source_commit"] == tip,
            "the actual dispatch did not retain the authenticated exact branch observation")
    require(c.run("at", repository, TENANT, REPOSITORY, "latest") == before,
            "job execution published canonical repository state")
    c.facts[f"{fmt}_watch_execution_and_input_selection"] = True
    status = c.node_command(watch_cli, ["status", *watch_args])
    require(len(status["records"]) == 1 and status["records"][0]["state"] == "observed_failed",
            "watch status lost its exact failed run")
    c.node_command(watch_cli, ["reconcile", *watch_args])
    c.node_command(watch_cli, ["once", *watch_args], 1)
    require(marker.read_bytes() == b"sf" and c.run("at", repository, TENANT, REPOSITORY, "latest") == before,
            "watch status/reconcile/dedup reran jobs or published state")
    c.facts[f"{fmt}_watch_dedup_and_reconcile"] = True
    artifact_case(c, home, repository, config, credentials, incarnation, token, grants, before)
    open_pull(7, tip)

    require(canonical()["checks"] == [], "execution was presented as check publication")
    pub_args = ["--watch-config", str(config_path), "--state", str(pub_state), "--principal-id", PRINCIPAL, "--trusted-local"]
    published = node_rows(c, check_cli, ["once", *pub_args])
    require(published[-1]["publications"] == 3 and published[-1]["runs"][0]["committed"] == 3
            and published[-1]["runs"][0]["pending"] == 0, "publisher did not commit exactly three jobs")
    plans = list(pub_state.glob("plan-*.json"))
    require(len(plans) == 1, "one original watcher plan required")
    plan = json.loads(plans[0].read_bytes())
    jobs = {row["job"]: row for row in plan["jobs"]}
    page = canonical()
    checks = {row["job"]: row for row in page["checks"]}
    require(len(page["checks"]) == len(plan["jobs"]) == 3 and set(jobs) == set(checks) == set(CONCLUSIONS),
            "canonical checks missing, duplicate or unexpected")
    for name, conclusion in CONCLUSIONS.items():
        row, job = checks[name], jobs[name]
        require(row["conclusion"] == conclusion and row["publisher"] == PRINCIPAL
                and row["id"] == check_id(job)
                and all(row[field] == job[field] for field in ("run_id", "attempt_id", "graph_root"))
                and row["evidence_sha256"] == job["evidence_sha256"], "canonical job identity/conclusion differs")
    c.facts[f"{fmt}_canonical_success_failure_and_skip"] = True
    retained = {p.name: p.read_bytes() for p in pub_state.iterdir() if p.name.startswith(("plan-", "started-"))}
    authority = c.run("at", repository, TENANT, REPOSITORY, "latest")
    for operation in ("once", "resume", "status"):
        rows = node_rows(c, check_cli, [operation, *pub_args])
        require(rows[-1]["runs"][0]["committed"] == 3 and rows[-1].get("publications", 0) == 0,
                "settled check publication was dispatched again")
    c.facts[f"{fmt}_publisher_dedup_and_original_keys"] = True
    # Actual complete entrypoints on a prefilled unread stdout pipe. Their
    # original ten-second writer deadline must not leave a Node owner alive.
    def custody_bytes():
        return {str(directory): {p.name: p.read_bytes() if p.is_file() else None
                                 for p in directory.iterdir()} for directory in (watch_state, pub_state)}

    original_custody = custody_bytes()
    watch_status = c.node_command(watch_cli, ["status", *watch_args])
    publication_status = node_rows(c, check_cli, ["status", *pub_args])[-1]
    watch_error = c.node_command(watch_cli, ["status", *watch_args], 2,
                                 error_reply=True, block_stdout=True)
    require(watch_error["type"] == "workflow_watch_error"
            and watch_error["retained_observation"] == watch_status
            and watch_error["execution_retried"] is False,
            "watcher output loss did not retain the original read-only observation")
    require(custody_bytes() == original_custody and marker.read_bytes() == b"sf"
            and canonical() == page and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "watcher output failure changed custody, execution or canonical state")
    c.facts[f"{fmt}_watch_output_failure_no_execution"] = True
    publication_error = c.node_command(check_cli, ["status", *pub_args], 4,
                                       error_reply=True, block_stdout=True)
    require(publication_error["type"] == "workflow_check_error"
            and publication_error["retained_operation"] == publication_status
            and publication_error["publication_unknown"] is False
            and publication_error["execution_retried"] is False,
            "publisher output loss changed a known completed observation to unknown")
    require(custody_bytes() == original_custody and marker.read_bytes() == b"sf"
            and canonical() == page and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "publisher output failure changed original keys, terminal custody or canonical state")
    c.facts[f"{fmt}_publication_output_failure_retains_terminal"] = True
    selection = supervisor_selection(home, config)
    bound = node_rows(c, ROOT / "scripts/fg_workflow_supervisor.mjs",
                      ["once", "--config", str(selection), "--trusted-local"], 1)[-1]
    lane = bound["lanes"][0]
    require("error" not in lane and lane["execution"]["type"] == "workflow_watch_idle"
            and lane["before"]["committed"] == lane["after"]["committed"] == 3
            and custody_bytes() == original_custody,
            "supervisor binding changed the already-settled watcher or publisher")
    supervisor_binding = home / "supervisor" / "binding.json"
    binding_bytes = supervisor_binding.read_bytes()
    saved = home / "retained-terminals"
    saved.mkdir(mode=0o700)
    terminals = list(pub_state.glob("terminal-*.json"))
    require(len(terminals) == 3, "three terminal receipts required before recovery exercise")
    for terminal in terminals:
        terminal.rename(saved / terminal.name)
    expected_outcomes = {job["job"]: json.loads(
        (saved / f'terminal-{plan["watch_id"]}-{index:03d}.json').read_bytes())
        for index, job in enumerate(plan["jobs"])}
    detached_watch = home / "retained-watch.json"
    config_path.rename(detached_watch)
    grants("pulls-read")
    try:
        # The supervisor remains bound even when standalone configuration and
        # terminal check replies are absent. No listener or token is needed.
        saved_lane = ["--supervisor-config", str(selection), "--lane", "selected", "--watch-id", watched["id"]]
        listing = c.node_command(watch_cli, ["artifact-list", *saved_lane])
        by_commit = ["--supervisor-config", str(selection), "--lane", "selected", "--commit", f"{fmt}:{tip}"]
        require(c.node_command(watch_cli, ["artifact-list", *by_commit]) == listing
                and listing["commit"] == tip and listing["watch_id"] == watched["id"],
                "commit and original watch identifier selected different retained evidence")
        found, = [row for row in listing["items"] if row.get("path_hex") == b"result.bin".hex()]
        recovered_file = c.node_command(watch_cli, ["artifact-verify", *saved_lane, "--select", found["selector"],
            "--output", str(home / "watched-artifact-0")])
        require(recovered_file["artifact_id"] == found["artifact_id"] and recovered_file["payload_sha256_verified"]
                and recovered_file["job_success_asserted"] is False and not config_path.exists()
                and not list(pub_state.glob("terminal-*.json")), "bound artifact read changed detached publication state")
        c.facts[f"{fmt}_supervised_artifact_verification"] = True
        with issue_server(c, repository, credentials, "workflow-" + fmt) as server:
            remote = ["--endpoint", server.url, "--token-file", str(token)]
            recovery = ["recover", "--supervisor-config", str(selection), "--lane", "selected", "--trusted-local", *remote]
            denied = node_rows(c, check_cli, recovery, 3, error_reply=True)[-1]
            require(denied["type"] == "workflow_check_error" and denied["message"] == "outcome_http_refused"
                    and denied["publication_unknown"] is True and denied["retained_recovery"]["runs"][0]["pending"] == 3
                    and not list(pub_state.glob("observed-*.json")),
                    "outcomes denial invented a terminal observation")
            grants("outcomes-read")
            # Use only the public status selector to reach a later lost reply.
            inspect = ["status", "--supervisor-config", str(selection), "--lane", "selected",
                       "--trusted-local", "--watch-id", plan["watch_id"]]
            detail = node_rows(c, check_cli, inspect, 3)[-1]["selected_run"]
            chosen = detail["jobs"][1]
            name = plan["jobs"][1]["job"]
            require(chosen["job"] == name and chosen["publication"] == "unknown"
                    and chosen["planned_conclusion"] == checks[name]["conclusion"]
                    and chosen["request_sha256"] == expected_outcomes[name]["request_sha256"],
                    "offline job selection changed the original request")
            selected_lookup = [*recovery, "--request-sha256", chosen["request_sha256"]]
            event, partial = node_rows(c, check_cli, selected_lookup, 3)
            require(event["job"] == name and event["tx_id"] == expected_outcomes[name]["tx_id"]
                    and partial["lookups"] == 1 and partial["runs"][0]["unknown"] == 2
                    and partial["remote_read_only"] and not partial["request_reexecuted"],
                    "single-request recovery settled the wrong publication or hid outstanding work")
            later = node_rows(c, check_cli, inspect, 3)[-1]["selected_run"]["jobs"]
            require([row["publication"] for row in later] == ["unknown", "committed", "unknown"]
                    and later[1]["check_id"] is None and later[1]["decision_source"] == "original_key_outcome"
                    and later[1]["decision_sequence"] == expected_outcomes[name]["decision_sequence"]
                    and node_rows(c, check_cli, selected_lookup, 3)[-1]["lookups"] == 0,
                    "selected outcome was not retained exactly across restart")
            # Withhold the new receipt too, then exercise the original full recovery.
            single, = pub_state.glob("observed-*.json")
            single.rename(saved / single.name)
            *observations, recovered = node_rows(c, check_cli, recovery)
            require(recovered["remote_read_only"] is True and recovered["request_reexecuted"] is False
                    and recovered["lookups"] == 3 and recovered["runs"][0]["committed"] == 3
                    and len(observations) == 3 and {row["job"] for row in observations} == set(expected_outcomes),
                    "original-key outcome recovery lost terminal identity or resubmitted")
            require(single.read_bytes() == (saved / single.name).read_bytes(),
                    "selected and full recovery retained different original outcomes")
            c.facts[f"{fmt}_targeted_original_request_recovery"] = True
            for observation in observations:
                expected = expected_outcomes[observation["job"]]
                require(observation["type"] == "workflow_check_outcome_observed"
                        and observation["tx_id"] == expected["tx_id"]
                        and observation["decision"]["repository_commit_id"] == expected["repository_commit_id"],
                        "recovery did not retain the exact original transaction and repository decision")
            detached_watch.rename(config_path)
            repeated = node_rows(c, check_cli, ["recover", *pub_args, *remote])[-1]
            require(repeated["lookups"] == 0 and repeated["runs"][0]["committed"] == 3,
                    "standalone recovery did not share the same terminal custody")
    finally:
        if detached_watch.exists():
            detached_watch.rename(config_path)
    c.facts[f"{fmt}_outcome_grant_twins_and_service_drain"] = True
    require(supervisor_binding.read_bytes() == binding_bytes
            and all((pub_state / name).read_bytes() == data for name, data in retained.items())
            and marker.read_bytes() == b"sf" and canonical() == page
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "recovery changed keys, reran execution or changed canonical state")
    c.facts[f"{fmt}_recovery_no_execution_or_publication"] = True

    launcher = native_reply_loss_launcher(c, home)
    lost_state, lost_runs = home / "lost-native-watch", home / "lost-native-runs"
    lost_state.mkdir(mode=0o700)
    lost_runs.mkdir(mode=0o700)
    lost_config = home / "lost-native.json"
    lost_config.write_text(json.dumps(dict(config, fg=str(launcher), state_directory=str(lost_state),
                                           run_parent=str(lost_runs))))
    lost_args = ["--config", str(lost_config), "--trusted-local"]
    lost = c.node_command(watch_cli, ["once", *lost_args], 3, error_reply=True)
    require(b"dispatch receipt output incomplete" in bytes.fromhex(lost["native_stderr_hex"]),
            "native stdout was not actually lost after completion")
    pending, = c.node_command(watch_cli, ["status", *lost_args], 3)["records"]
    require(pending["state"] == "execution_unknown"
            and not (lost_state / f"reply-{pending['id']}.json").exists(),
            "output loss unexpectedly retained a reply")
    # Preserve the original marker while simulating damage in this private
    # fixture. An existing but malformed marker must never look like absence.
    start_path = lost_state / f"started-{pending['id']}.json"
    saved_start = home / "original-start.json"
    start_path.rename(saved_start)
    try:
        start_path.write_bytes(b"null\n")
        for operation in ("status", "reconcile", "once"):
            broken = c.node_command(watch_cli, [operation, *lost_args], 2, error_reply=True)
            require(broken["message"] == f"Invalid watcher custody record in {start_path.name}."
                    and broken["execution_retried"] is False and start_path.read_bytes() == b"null\n"
                    and not (lost_state / f"result-{pending['id']}.json").exists() and marker.read_bytes() == b"sfsf",
                    "damaged start record was reclassified, replaced or executed again")
    finally:
        saved_start.rename(start_path)
    require(c.node_command(watch_cli, ["status", *lost_args], 3)["records"] == [pending],
            "restoring the original start marker changed the execution identity")
    c.facts[f"{fmt}_corrupt_start_refused"] = True
    batch = Path(pending["native_directory"])
    witness = batch / "finalization.json"
    report = (batch / "report.json").read_bytes()
    finalization = json.loads(witness.read_bytes())
    require(finalization == dict(type="workflow_dispatch_finalization", schema_version=1, node_closed=True,
                                 report_sha256=hashlib.sha256(report).hexdigest())
            and witness.stat().st_mode & 0o777 == 0o600,
            "native lost-output record did not bind the exact original report")
    retained = home / "retained-finalization.json"
    witness.rename(retained)
    without, = c.node_command(watch_cli, ["reconcile", *lost_args], 3)["records"]
    result_path = lost_state / f"result-{pending['id']}.json"
    require(without == pending and not result_path.exists(),
            "reconciliation accepted a report without evidence of native finalization")
    lost_publication = home / "lost-native-publication"
    lost_publication.mkdir(mode=0o700)
    recover_args = ["once", "--watch-config", str(lost_config), "--state", str(lost_publication),
                    "--principal-id", PRINCIPAL, "--trusted-local", "--reconcile-completed"]
    unresolved = c.node_command(check_cli, recover_args, 3, error_reply=True)
    require("execution is unresolved" in unresolved["message"]
            and not list(lost_publication.glob("plan-*.json"))
            and canonical() == page, "publication was prepared without native finalization")
    retained.rename(witness)
    repaired, = c.node_command(watch_cli, ["reconcile", *lost_args])["records"]
    require(repaired["id"] == pending["id"] and repaired["state"] == "observed_failed"
            and (batch / "report.json").read_bytes() == report and marker.read_bytes() == b"sfsf"
            and canonical() == page and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "native finalization recovery reran execution, changed report bytes or published state")
    c.facts[f"{fmt}_native_reply_loss_requires_finalization"] = True

    # Restore the unresolved local view in this private test only, so the
    # composed entry point must consume the same original finalized evidence.
    local_result = result_path.read_bytes()
    result_path.unlink()
    owner = lost_state / "owner.lock"
    owner.mkdir(mode=0o700)
    original_owner = owner.stat().st_ino
    custody = {batch / f"workflow-{run['run_id']}" / name:
               (batch / f"workflow-{run['run_id']}" / name).read_bytes()
               for run in json.loads(report)["runs"]
               for name in ("attempt.json", "check-proposals.journal")}
    refs_before = c.run("at", repository, TENANT, REPOSITORY, "latest", "refs")
    recovered = node_rows(c, check_cli, recover_args)[-1]
    require(recovered["publications"] == 3 and recovered["runs"][0]["committed"] == 3
            and recovered["runs"][0]["pending"] == 0
            and owner.stat().st_ino == original_owner and result_path.read_bytes() == local_result,
            "composed recovery did not settle the original jobs and preserve ownership")
    plan = json.loads((lost_publication / f"plan-{pending['id']}.json").read_bytes())
    recovered_checks = {check_id(job): job for job in plan["jobs"]}
    previous_checks = {row["id"]: row for row in page["checks"]}
    current_checks = {row["id"]: row for row in canonical()["checks"]}
    require(len(recovered_checks) == 3 and not recovered_checks.keys() & previous_checks.keys()
            and current_checks.keys() == previous_checks.keys() | recovered_checks.keys()
            and all(current_checks[key] == row for key, row in previous_checks.items())
            and all(current_checks[key]["conclusion"] == CONCLUSIONS[job["job"]]
                    and all(current_checks[key][field] == job[field]
                            for field in ("run_id", "attempt_id", "graph_root", "evidence_sha256"))
                    for key, job in recovered_checks.items()),
            "recovery published a different native check or altered a prior check")
    require(node_rows(c, check_cli, recover_args)[-1]["publications"] == 0
            and marker.read_bytes() == b"sfsf" and (batch / "report.json").read_bytes() == report
            and json.loads(witness.read_bytes()) == finalization
            and all(path.read_bytes() == raw for path, raw in custody.items())
            and c.run("at", repository, TENANT, REPOSITORY, "latest", "refs") == refs_before,
            "recovery repeated execution or changed original native custody or refs")
    c.facts[f"{fmt}_finalized_reply_loss_publication"] = True


    # Run a separately retained attempt, then advance the original branch.
    historical_watch = home / "historical-watch.json"
    hist_state, hist_runs = home / "historical-watch", home / "historical-runs"
    strict_pub, unrelated_pub, ancestor_pub = (home / name for name in
        ("historical-exact-pub", "historical-unrelated-pub", "historical-ancestor-pub"))
    for directory in (hist_state, hist_runs, strict_pub, unrelated_pub, ancestor_pub):
        directory.mkdir(mode=0o700)
    historical_watch.write_text(json.dumps(dict(config, state_directory=str(hist_state), run_parent=str(hist_runs))))
    original_jobs = canonical()["checks"]
    prior_effects = marker.read_bytes()
    observation = c.node_command(watch_cli, ["once", "--config", str(historical_watch), "--trusted-local"], 1)
    require(observation["commit"] == tip and marker.read_bytes() == prior_effects + b"sf",
            "historical fixture did not execute its original commit once")

    advanced = commit([tip], "historical publication descendant")
    (source / SOURCE).write_text(advanced + "\n")
    verify_fixture(c, source, oracle_run, fmt, "historical-bundle", "bundle", "create", "../historical.bundle", SOURCE)
    c.run("bundle", "sync-import", repository, TENANT, REPOSITORY, home / "historical.bundle",
          "--trusted-local", "--object-format", fmt, "--principal", PRINCIPAL, "--key-stdin",
          "--allow-ref-updates", "--expect", SOURCE + "=" + tip, input_bytes=b"historical-advance")
    open_pull(8, advanced)
    current = canonical(8, advanced)
    require(current["checks"] == [], "new commit inherited old checks before publication")

    def submit_at(state, expected, allow_ancestor=False):
        return node_rows(c, check_cli, ["once", "--watch-config", str(historical_watch), "--state", str(state),
            "--principal-id", PRINCIPAL, "--trusted-local", *(["--allow-ancestor"] if allow_ancestor else [])], expected)

    def branch(action, name, key, *args):
        c.run("branch", action, repository, TENANT, REPOSITORY, "--trusted-local", "--principal", PRINCIPAL,
              "--object-format", fmt, "--idempotency-key", key, "--ref", name, *args)

    # Keep the descendant independently reachable through the branch churn.
    # Native updates require fast-forward, so use exact delete/absent-create.
    branch("create", "refs/heads/historical-descendant", "historical-keep-descendant", "--target", advanced)

    def move(old, new, key):
        branch("delete", SOURCE, key + "-delete", "--expected-tip", old)
        branch("create", SOURCE, key + "-create", "--target", new)

    def moved_refused(rows):
        return (len(rows) == 4 and rows[-1]["runs"][0]["refused"] == 3
                and all(row["refusal_code"] == "TargetRefMoved" for row in rows[:-1]))

    require(moved_refused(submit_at(strict_pub, 1)), "default current-tip publication accepted an older source")
    move(advanced, target, "historical-unrelated-tip")
    require(moved_refused(submit_at(unrelated_pub, 1, True)), "ancestor publication accepted a source absent from the branch")
    move(target, advanced, "historical-restore-descendant")
    refs_before = c.run("at", repository, TENANT, REPOSITORY, "latest", "refs")
    *accepted, settled = submit_at(ancestor_pub, 0, True)
    require(len(accepted) == settled["runs"][0]["committed"] == 3
            and all(row["outcome"] == "committed" for row in accepted),
            "ancestor policy did not publish the saved original jobs")
    saved_plan = json.loads((ancestor_pub / f"plan-{observation['id']}.json").read_bytes())
    jobs = {check_id(job): job for job in saved_plan["jobs"]}
    require({row["check_id"] for row in accepted} == jobs.keys()
            and all(job["source_commit"] == tip for job in jobs.values())
            and canonical(8, advanced)["checks"] == []
            and c.run("at", repository, TENANT, REPOSITORY, "latest", "refs") == refs_before,
            "historical publication changed job identity, disclosed checks for the new commit, or changed refs")
    authority = c.run("at", repository, TENANT, REPOSITORY, "latest")
    require(submit_at(ancestor_pub, 0, True)[-1]["publications"] == 0
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority
            and marker.read_bytes() == prior_effects + b"sf",
            "historical publication repeated execution or an authority decision")

    # The PR read is source-current by contract. Restore its original tip with
    # an explicit expected-tip change to read the exact historical checks.
    move(advanced, tip, "historical-read-original-source")
    recorded = {row["id"]: row for row in canonical()["checks"]}
    require(recorded.keys() == {row["id"] for row in original_jobs} | jobs.keys()
            and all(recorded[key]["conclusion"] == CONCLUSIONS[job["job"]]
                    and all(recorded[key][field] == job[field] for field in
                            ("run_id", "attempt_id", "graph_root", "evidence_sha256"))
                    for key, job in jobs.items()),
            "original-commit canonical check read disagrees with retained native evidence")
    c.facts[f"{fmt}_historical_check_publication"] = True

    # Consume immutable custody after the original producing run is unavailable
    # at its execution path. The new branch contains only the packaging job.
    receipt_path, = (home / "artifact-receipts").glob("job-*-artifacts.json")
    producer_receipt = json.loads(receipt_path.read_bytes())
    produced, = producer_receipt["manifest"]["outputs"]
    producer = producer_receipt["manifest"]["producer"]
    original_run = Path(watched["native_directory"])
    consumer_marker = home / "retained-artifact-consumed"
    consumer_workflow = ("name: retained-package\non: push\njobs:\n"
        "  package:\n    runs-on: fgit-trusted-local\n    steps:\n"
        "      - run: set -eu; printf 'artifact\\000bytes\\377' > expected.bin; "
        "test -x .fgit-artifacts/prior/program; cmp expected.bin .fgit-artifacts/prior/program; "
        f"printf p >> {shlex.quote(str(consumer_marker))}\n").encode()
    consumer_path = (workflow_dir + "/workflow.yml").encode()
    tree, _ = file_tree(fmt, {**files, consumer_path: (b"100644", consumer_workflow)},
                        lambda kind, body: loose(source, fmt, kind, body))
    consumer_tip = commit([tip], "consume retained producer output")
    (source / SOURCE).write_text(consumer_tip + "\n")
    verify_fixture(c, source, oracle_run, fmt, "retained-consumer-bundle", "bundle", "create", "../retained-consumer.bundle", SOURCE)
    c.run("bundle", "sync-import", repository, TENANT, REPOSITORY, home / "retained-consumer.bundle",
          "--trusted-local", "--object-format", fmt, "--principal", PRINCIPAL, "--key-stdin",
          "--allow-ref-updates", "--expect", SOURCE + "=" + tip, input_bytes=b"retained-consumer")
    open_pull(9, consumer_tip)

    retained = dict(workflow_path_hex=consumer_path.hex(), consumer_job_id="package",
        producer_manifest_id_sha256=producer_receipt["manifest_id_sha256"],
        artifact_id_sha256=produced["artifact_id_sha256"], output_path_hex=produced["path_hex"],
        destination_hex=b"prior/program".hex())

    def consumer_configuration(label):
        state = home / label
        state.mkdir(mode=0o700)
        for name in ("watch", "runs", "publisher"):
            (state / name).mkdir(mode=0o700)
        return dict({k: v for k, v in config.items() if k != "artifacts"},
                    state_directory=str(state / "watch"), run_parent=str(state / "runs"))

    # The actual input comes from the earlier public list selector. The saved
    # native receipt above is an independent comparison, never a CLI argument.
    authority = c.run("at", repository, TENANT, REPOSITORY, "latest")
    template = consumer_configuration("retained-consumer")
    template_path, ready = home / "template.json", home / "consumer.json"
    template_path.write_text(json.dumps(template))
    bind = ["artifact-bind", *by_commit, "--select", found["selector"], "--consumer-config", str(template_path),
            "--artifact-root", config["artifacts"]["root"], "--workflow-path-hex", consumer_path.hex(),
            "--consumer-job", "package", "--destination-hex", b"prior/program".hex(), "--total-delivery-mib", "1", "--output"]
    # The current branch tip is now the consumer's commit. It has no
    # observation in the producing lane and cannot stand in for the producer.
    absent = c.node_command(watch_cli, ["artifact-list", *by_commit[:-1], consumer_tip], 2, error_reply=True)
    require(absent["code"] == "artifact_watch_unsettled" and absent["read_only"],
            "an unobserved commit selected a different saved run")
    c.facts[f"{fmt}_artifact_commit_selection"] = True
    lost_path = home / "lost-consumer-reply.json"
    lost = c.node_command(watch_cli, [*bind, str(lost_path)], 3, block_stdout=True, error_reply=True)
    require(lost["type"] == "workflow_artifact_bind_error" and lost["output_may_exist"] and lost_path.is_file()
            and not lost["execution_performed"], "lost binding reply hid an already installed consumer configuration")
    conflict = c.node_command(watch_cli, [*bind, str(lost_path)], 2, error_reply=True)
    result = c.node_command(watch_cli, [*bind, str(ready)])
    consumer = json.loads(ready.read_bytes())
    require(conflict["code"] == "artifact_output_exists" and ready.read_bytes() == lost_path.read_bytes()
            and result["configuration_sha256"] == file_sha256(ready) and result["watch_id"] == watched["id"]
            and found["executable"] and result["executable"] and not result["payload_sha256_verified"]
            and not result["cache_reuse_authorized"]
            and result["retained_input"] == retained and consumer["artifacts"]["retained_inputs"] == [retained]
            and consumer["artifacts"]["total_delivery_mib"] == 1 and not consumer_marker.exists()
            and not any(Path(consumer["state_directory"]).iterdir()) and not any(Path(consumer["run_parent"]).iterdir())
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "binding changed the original producer, started a script, published a check or failed offline recovery")
    c.facts[f"{fmt}_retained_artifact_binding"] = True
    original_run.rename(home / "archived-producer-dispatch")

    wrong_dir = home / "wrong-retained-consumer"
    wrong_consumer = consumer_configuration(wrong_dir.name)
    wrong_consumer["artifacts"] = dict(consumer["artifacts"], retained_inputs=[
        dict(retained, artifact_id_sha256=retained["producer_manifest_id_sha256"])])
    wrong_path = wrong_dir / "config.json"
    wrong_path.write_text(json.dumps(wrong_consumer))
    rejected = c.node_command(watch_cli, ["once", "--config", str(wrong_path), "--trusted-local"], 1)
    failed_report = json.loads((Path(rejected["native_directory"]) / "report.json").read_bytes())
    failed_job, = failed_report["runs"][0]["execution"]["jobs"]
    require(rejected["outcome"] == "observed_stopped" and rejected["stop_reason"] == "workflow_refused"
            and failed_job["outcome"] == "refused" and failed_job["steps"] == []
            and failed_job["failure"]["detail"] == "artifact input delivery: selected retained artifact differs from the original output"
            and failed_report["runs"][0]["artifact_inputs"] == []
            and not consumer_marker.exists() and canonical(9, consumer_tip)["checks"] == []
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == authority,
            "a substituted retained artifact entered the consumer or published a result")

    selection = supervisor_selection(home / "retained-consumer", consumer)
    supervisor_cli = ROOT / "scripts/fg_workflow_supervisor.mjs"
    supervisor_args = ["once", "--config", str(selection), "--trusted-local"]
    cycle = c.node_command(supervisor_cli, supervisor_args)
    lane, = cycle["lanes"]
    require(lane["execution"]["outcome"] == "observed_succeeded" and lane["after"]["committed"] == 1
            and consumer_marker.read_bytes() == b"p" and not original_run.exists(),
            "supervisor failed to use the pinned prior output after removing its run path")
    report_path, = Path(consumer["run_parent"]).glob("dispatch-*/report.json")
    report = json.loads(report_path.read_bytes())
    delivery, = report["runs"][0]["artifact_inputs"][0]["inputs"]
    origin = delivery["retained_producer"]
    require(delivery["output"] == produced and delivery["producer_manifest_id_sha256"] == retained["producer_manifest_id_sha256"]
            and origin["run_id"] == producer["run_id"] and origin["producer_success_asserted"] is False
            and origin["executed_commit"] == producer["executed_commit"] == tip,
            "consumer delivery lost the original manifest or production lineage")
    check, = canonical(9, consumer_tip)["checks"]
    require(check["job"] == "package" and check["conclusion"] == "success", "canonical check did not identify the actual consumer")
    repeated = c.node_command(supervisor_cli, supervisor_args)
    require(repeated["lanes"][0]["execution"]["reason"] == "commit_already_observed"
            and consumer_marker.read_bytes() == b"p" and canonical(9, consumer_tip)["checks"] == [check],
            "restart duplicated the retained consumer's execution or publication")
    c.facts[f"{fmt}_retained_artifact_supervised_consumption"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("fg", "node", "work", "summary", "oracle-run"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--nested-inputs", action="store_true",
                        help="require native nested inputs; never falls back to broader selection")
    parser.add_argument("--supervisor", action="store_true", help="exercise the shipped supervisor over the same native fixture")
    args = parser.parse_args()
    os.umask(0o077)
    fg, node, oracle = args.fg.resolve(strict=True), args.node.resolve(strict=True), args.oracle_run.resolve(strict=True)
    args.work.resolve().relative_to(oracle / "work")
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not any(args.work.iterdir()) and args.work.stat().st_mode & 0o077 == 0, "empty private work directory required")
    c = OperatorCampaign(fg, node, args.work.resolve())
    summary = dict(complete=False, facts=c.facts, binary_sha256=file_sha256(fg), node_sha256=file_sha256(node),
        entrypoints=["scripts/fg_workflow_supervisor.mjs"] if args.supervisor else
                    ["scripts/fg_workflow_watch.mjs", "scripts/fg_workflow_checks.mjs"],
        supervisor=args.supervisor,
        nested_inputs=args.nested_inputs, oracle_pin="git-2.54.0", oracle_run=str(oracle), artifacts=str(c.work),
        non_claim="Fixed trusted-host scripts, not hostile-code isolation, every operator, same-source native qualification, TLS, required-check policy or deployment.")

    def stop(_signum, _frame):
        raise InterruptedError("workflow campaign interrupted; retain original custody and drain owned service")

    signal.signal(signal.SIGTERM, stop)
    try:
        identity = c.node_command(ROOT / "scripts/verify_js.mjs", ["runtime"])
        require(identity.get("type") == "js_runtime_identity" and identity.get("corpus_started") is False, "pinned runtime required")
        summary["node_version"] = identity["node"]
        for fmt in ("sha1", "sha256"):
            run_case(c, oracle, fmt, args.nested_inputs, args.supervisor)
        summary["complete"] = True
    except BaseException as error:
        summary["failure"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
