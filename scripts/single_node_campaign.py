"""Single-node campaign custody and receipt checks for the release driver."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from prepare_operator_native import MAX_EXECUTABLE_BYTES, identity, prepare, stream_digest


# These native suites report the executable they used in their own terminal.
NATIVE_SUITES = {
    "suites-node-first_clone", "suites-node-incremental_fetch", "suites-node-tag_lifecycle",
    "suites-repair-compaction_e2e", "suites-repair-storage_maintenance_e2e",
}
MAX_RECEIPT = 16 * 1024 * 1024
MAX_LOG = 64 * 1024 * 1024


class CampaignError(Exception):
    """A specific non-pass cause, also suitable for the verification record."""


def require(ok, cause):
    if not ok:
        raise CampaignError(cause)


def bounded_digest(path, limit):
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        require(size <= limit, "log_budget")
        return stream_digest(stream, size)


def read_records(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "log_budget")
    require(data.endswith(b"\n"), "truncated_receipt")
    try:
        rows = [json.loads(line) for line in data.splitlines()]
    except (ValueError, RecursionError) as error:
        raise CampaignError("malformed_receipt") from error
    require(rows and all(isinstance(r, dict) for r in rows), "malformed_receipt")
    return rows, hashlib.sha256(data).hexdigest()


def validate_receipt(path, root, manifest, profile, fg_sha256=None, source=None, target=None):
    """Check producer sets against the manifest and each retained child log."""
    rows, receipt_hash = read_records(path, MAX_RECEIPT)
    first, terminal = rows[0], rows[-1]
    require(first.get("kind") == "suite_begin" and first.get("suite_profile") == profile,
            "receipt_profile")
    require(terminal.get("kind") == "suite_terminal" and
            all(r.get("kind") == "suite_script" for r in rows[1:-1]), "receipt_terminal")
    def verify_environment(row):
        if source:
            env = row.get("env", {})
            require(env.get("revision") == source and env.get("revision_dirty") is False,
                    "receipt_revision")
            require(target and env.get("target") == target and env.get("profile") == "release",
                    "receipt_target")

    for seq, row in enumerate(rows, 1):
        require(row.get("schema") == "frankengit.e2e.suite.v1" and row.get("seq") == seq
                and first.get("run_id") and row.get("run_id") == first["run_id"], "receipt_run")
        verify_environment(row)

    required = {r.suite_id: r.script_path for r in manifest if r.classification == "required"}
    optional = [r.suite_id for r in manifest if r.classification == "optional"]
    require(required and terminal.get("status") == "pass", "run_all_failed")
    for field in ("manifest_required", "selected", "started", "passed", "manifest_optional"):
        values = terminal.get(field)
        expected = optional if field == "manifest_optional" else required
        require(isinstance(values, list) and all(isinstance(v, str) for v in values)
                and sorted(values) == sorted(expected), f"receipt_{field}")
    discovered = terminal.get("discovered", [])
    filtered = terminal.get("filtered", [])
    require(len(discovered) == len(set(discovered)) and set(required) <= set(discovered)
            and sorted(filtered) == sorted(set(discovered) - set(required)), "receipt_filtered")
    scripts = rows[1:-1]
    require(sorted(r.get("script_id", "") for r in scripts) == sorted(required), "receipt_scripts")
    for script in scripts:
        sid = script["script_id"]
        require(script.get("disposition") == script.get("first_attempt_disposition") == "ok"
                and script.get("exit_code") == 0 and script.get("attempts_run") == 1
                and script.get("script") == str(root / required[sid]), "receipt_script")
        log = path.parent / "scripts" / sid / "attempt-1" / "e2e.ndjson"
        require(script.get("log_path") == str(log) and log.is_file(), "child_log_missing")
        records, digest = read_records(log, MAX_LOG)
        require(script.get("log_digest") == f"sha256:{digest}", "child_log_digest")
        end = records[-1]
        summary = end.get("terminal", {})
        require(end.get("kind") == "terminal"
                and not any(r.get("kind") == "terminal" for r in records[:-1])
                and end.get("result", {}).get("status") == "pass"
                and summary.get("status") == summary.get("first_attempt_status") == "pass"
                and summary.get("exit_code") == 0 and summary.get("containment") == "ok"
                and summary.get("cleanup_state") in {"ok", "skipped"}
                and summary.get("orphans") == summary.get("cleanup_failures") == []
                and end.get("obligations", {}).get("outstanding") == 0, "child_terminal")
        assertions = [r["acceptance_id"] for r in records if r.get("kind") == "assert"
                      and r.get("result", {}).get("status") == "pass"]
        require(assertions and len(set(assertions)) == len(assertions)
                and sorted(assertions) == sorted(script.get("passed_ids", []))
                == sorted(script.get("assertion_ids", [])) == sorted(summary.get("passed_ids", []))
                == sorted(summary.get("assertion_ids", [])), "child_assertions")
        verify_environment(end)
        if source:
            require(end.get("script") == required[sid], "child_script")
        if sid in NATIVE_SUITES:
            require(fg_sha256 and end.get("fields", {}).get("fg_digest") == fg_sha256,
                    "child_candidate")
    return receipt_hash


def verify_source(root, sha):
    head = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=root).decode().strip()
    changes = subprocess.check_output(["git", "status", "--porcelain=v1", "--untracked-files=all"],
                                      cwd=root)
    require(head == sha and not changes, "candidate_source_changed")


def build_candidate(root, sha):
    # Use the same caller-host Cargo/RCH build and private snapshot as operator.
    verify_source(root, sha)
    result = subprocess.run(["bash", "-c", """
        set -euo pipefail
        . scripts/verify_native_tools.sh
        prepare_native_tools
        build_native_tools -p fgit-cli --bin fg --release >&2
        printf '%s\\n' "$VERIFY_NATIVE_HOST" "$VERIFY_TARGET_DIRECTORY"
        native_binary_path fg release
    """], cwd=root, stdout=subprocess.PIPE, text=True, check=False)
    require(result.returncode == 0, "candidate_build_failed")
    target, directory, returned = result.stdout.splitlines()
    binary = prepare(returned, directory)
    verify_source(root, sha)
    return target, binary


def candidate_identity(binary):
    require(binary.is_file() and os.access(binary, os.X_OK), "candidate_missing")
    before = identity(binary.stat())
    require(before[2] > 0, "candidate_missing")
    digest = bounded_digest(binary, MAX_EXECUTABLE_BYTES)
    require(identity(binary.stat()) == before, "candidate_changed")
    return before, digest


def execute(root, runner, args, manifest, sha, details):
    """Leave the first attempt intact on disk even if the driver is interrupted."""
    base = Path(os.environ.get("VERIFY_ARTIFACT_DIR", root / "evidence/verify")).resolve()
    try:
        base.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="single-node-", dir=base))
    except OSError as error:
        raise CampaignError("receipt_storage") from error
    receipt = out / "receipt.ndjson"
    details["receipt"] = str(receipt)
    require(args.timeout > 0, "invalid_timeout")
    env = os.environ.copy()
    for key in ("FG_BIN", "FG_NATIVE_BIN", "FG_MCP_BIN", "FGE_LIB", "FGE_RUN_DIR"):
        env.pop(key, None)
    binary = None
    if args.skip_prereqs:
        if args.diagnostic_fg is not None:
            binary = args.diagnostic_fg.resolve()
            require(args.diagnostic_sha256, "candidate_digest_missing")
        else:
            require(not args.diagnostic_sha256 and not any(
                r.suite_id in NATIVE_SUITES and r.classification == "required" for r in manifest
            ), "candidate_missing")
    else:
        require(not args.diagnostic_fg and not args.diagnostic_sha256, "diagnostic_candidate")
        target, binary = build_candidate(root, sha)
        details.update(source=sha, target=target, profile="release")
        env.update(FGE_PROFILE="release", FGE_TARGET=target, FGE_REVISION_DIRTY="false")
    if binary:
        initial, digest = candidate_identity(binary)
        if args.skip_prereqs:
            require(args.diagnostic_sha256 == digest, "candidate_digest_mismatch")
        details["fg_sha256"] = digest
        env["FG_BIN"] = str(binary)

    stop = out / "stop"
    env["FGE_STOP_FILE"] = str(stop)
    stopped = None

    def cancel(signum, frame):
        nonlocal stopped
        if not stopped:
            stopped = "campaign_cancelled"
            stop.touch()

    # Keep the runner alive to drain the active suite under its watchdog.
    # The private stop marker prevents any subsequent suite from starting.
    handlers = {s: signal.signal(s, cancel) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        cmd = [str(runner), "--profile", args.profile, "--out", str(out),
               "--timeout", str(args.timeout)]
        budget = MAX_LOG
        with subprocess.Popen(cmd, cwd=root, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
            while block := child.stdout.read1(65536):
                if len(block) > budget and not stopped:
                    stopped = "log_budget"
                    stop.touch()
                if budget:
                    sys.stderr.buffer.write(block[:budget])
                    budget = max(0, budget - len(block))
        details["exit"] = child.returncode
        if receipt.is_file():
            details["receipt_sha256"] = bounded_digest(receipt, MAX_RECEIPT)
        if stopped:
            raise CampaignError(stopped)
        try:
            if binary:
                require(binary.is_file() and candidate_identity(binary) == (initial, digest),
                        "candidate_changed")
            if not args.skip_prereqs:
                verify_source(root, sha)
        except (CampaignError, OSError, ValueError, subprocess.SubprocessError) as error:
            details["final_check"] = str(error) if isinstance(error, CampaignError) else "candidate_io"
            if not child.returncode:
                raise
        if child.returncode:
            raise CampaignError("run_all_failed")
        require(receipt.is_file(), "receipt_missing")
        verified = validate_receipt(receipt, root, manifest, args.profile,
                                    details.get("fg_sha256"), None if args.skip_prereqs else sha,
                                    details.get("target"))
        require(verified == details["receipt_sha256"], "receipt_changed")
        if stopped:
            raise CampaignError(stopped)
    finally:
        for s, handler in handlers.items():
            signal.signal(s, handler)
