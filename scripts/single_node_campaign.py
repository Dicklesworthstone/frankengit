"""Single-node campaign custody and receipt checks for the release driver."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from prepare_operator_native import MAX_EXECUTABLE_BYTES, identity, prepare, stream_digest


# These native suites report the executable they used in their own terminal.
NATIVE_SUITES = {
    "suites-node-first_clone", "suites-node-incremental_fetch", "suites-node-source_tree_archive",
    "suites-node-tag_lifecycle",
    "suites-repair-compaction_e2e", "suites-repair-raptorq_hardening_e2e",
    "suites-repair-storage_maintenance_e2e",
}
MAX_RECEIPT = 16 * 1024 * 1024
MAX_LOG = 64 * 1024 * 1024


class CampaignError(Exception):
    """A specific non-pass cause, also suitable for the verification record."""


class CancelController:
    """Tracks SIGINT/SIGTERM cancellation across pre-execution and execution phases."""

    def __init__(self) -> None:
        self.cancelled = False
        self.stage: str | None = None
        self.current_stage = "pre_execution"
        self.stop_path: Path | None = None
        self._handlers: dict[int, object] = {}

    def install(self) -> None:
        def _handle(signum, frame):
            if not self.cancelled:
                self.cancelled = True
                self.stage = self.current_stage
                if self.stop_path is not None:
                    try:
                        self.stop_path.touch()
                    except OSError:
                        pass

        self._handlers = {s: signal.signal(s, _handle) for s in (signal.SIGINT, signal.SIGTERM)}

    def restore(self) -> None:
        for sig, handler in self._handlers.items():
            signal.signal(sig, handler)
        self._handlers.clear()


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


def _summarize_partial_scripts(receipt_path, manifest, bindings=None, *, max_log=MAX_LOG):
    """Extract diagnostic per-suite rows and orphan/abort counters from a partial receipt."""
    required_by_id = {r.suite_id: r for r in manifest if r.classification == "required"}
    rows, _ = read_records(receipt_path, MAX_RECEIPT)
    suites = []
    aborted = 0
    orphans_total = 0
    passed_ok = set()
    for row in rows:
        if row.get("kind") != "suite_script":
            continue
        sid = row.get("script_id")
        if sid not in required_by_id:
            continue
        mrow = required_by_id[sid]
        disp = row.get("disposition")
        if disp == "ok":
            passed_ok.add(sid)
        else:
            aborted += 1
        entry = {
            "suite_id": sid,
            "owning_bead": mrow.owning_bead,
            "gate": mrow.gate,
            "declared_targets": mrow.targets,
            "proof_class": mrow.proof_class,
            "expected_terminal": mrow.expected_terminal,
            "disposition": disp,
            "first_attempt_disposition": row.get("first_attempt_disposition"),
            "actual_evidence_kind": row.get("evidence_kind"),
            "exit_code": row.get("exit_code"),
            "attempts_run": row.get("attempts_run"),
            "wall_ms": row.get("wall_ms"),
            "log_path": row.get("log_path"),
            "log_digest": row.get("log_digest"),
        }
        if bindings and sid in bindings:
            b = bindings[sid]
            entry.update(
                expected_evidence_kinds=list(b.expected_evidence_kinds),
                attribution_kind=b.attribution_kind,
                script_bead=b.script_bead,
            )
        log_str = row.get("log_path")
        actual_bead = None
        actual_kind = row.get("evidence_kind")
        child_verified = False
        if isinstance(log_str, str) and Path(log_str).is_file():
            try:
                child_rows, child_digest = read_records(Path(log_str), max_log)
                end = child_rows[-1]
                if end.get("kind") == "terminal":
                    term = end.get("terminal", {})
                    orphans = term.get("orphans", [])
                    if isinstance(orphans, list):
                        orphans_total += len(orphans)
                        entry["orphans_count"] = len(orphans)
                    entry["actual_terminal"] = term.get("status")
                    fields = end.get("fields") or {}
                    actual_bead = fields.get("bead")
                    entry["actual_bead"] = actual_bead
                    if fields.get("kind"):
                        actual_kind = fields.get("kind")
                        entry["actual_evidence_kind"] = actual_kind
                    child_verified = (
                        row.get("log_digest") == f"sha256:{child_digest}"
                        and term.get("status") == mrow.expected_terminal
                    )
            except (CampaignError, OSError, TypeError):
                child_verified = False
        if disp == "ok":
            binding_ok = True
            if bindings and sid in bindings:
                b = bindings[sid]
                kind_ok = actual_kind in b.expected_evidence_kinds
                if b.attribution_kind == "direct":
                    bead_ok = actual_bead == b.owning_bead
                elif b.attribution_kind == "shared":
                    bead_ok = actual_bead == b.script_bead
                else:
                    bead_ok = actual_bead is None or actual_bead == "" or actual_bead == b.owning_bead
                binding_ok = kind_ok and bead_ok
            if not (child_verified and binding_ok):
                passed_ok.discard(sid)
                aborted += 1
        suites.append(entry)
    suites.sort(key=lambda item: item["suite_id"])
    return passed_ok, suites, aborted, orphans_total


def validate_receipt(
    path,
    root,
    manifest,
    profile,
    fg_sha256=None,
    source=None,
    target=None,
    *,
    bindings=None,
    allowed_kinds_by_proof=None,
    declared_target=None,
    max_log=MAX_LOG,
    suite_results=None,
    metrics=None,
):
    """Check producer sets against the manifest, reviewed bindings, and each retained child log."""
    rows, receipt_hash = read_records(path, MAX_RECEIPT)
    first, terminal = rows[0], rows[-1]
    require(first.get("kind") == "suite_begin" and first.get("suite_profile") == profile,
            "receipt_profile")
    require(terminal.get("kind") == "suite_terminal" and
            all(r.get("kind") == "suite_script" for r in rows[1:-1]), "receipt_terminal")

    def verify_environment(row):
        env = row.get("env", {})
        if source:
            require(env.get("revision") == source and env.get("revision_dirty") is False,
                    "receipt_revision")
            require(target and env.get("target") == target and env.get("profile") == "release",
                    "receipt_target")
        elif declared_target:
            require(env.get("target") == declared_target, "receipt_target")

    for seq, row in enumerate(rows, 1):
        require(row.get("schema") == "frankengit.e2e.suite.v1" and row.get("seq") == seq
                and first.get("run_id") and row.get("run_id") == first["run_id"], "receipt_run")
        verify_environment(row)

    required_rows = {r.suite_id: r for r in manifest if r.classification == "required"}
    required = {sid: r.script_path for sid, r in required_rows.items()}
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

    collected = []
    orphans_total = 0
    aborted_attempts = 0
    for script in scripts:
        sid = script["script_id"]
        mrow = required_rows[sid]
        require(script.get("disposition") == script.get("first_attempt_disposition") == "ok"
                and script.get("exit_code") == 0 and script.get("attempts_run") == 1
                and script.get("script") == str(root / required[sid]), "receipt_script")
        log = path.parent / "scripts" / sid / "attempt-1" / "e2e.ndjson"
        require(script.get("log_path") == str(log) and log.is_file(), "child_log_missing")
        records, digest = read_records(log, max_log)
        require(script.get("log_digest") == f"sha256:{digest}", "child_log_digest")
        end = records[-1]
        summary = end.get("terminal", {})
        require(end.get("kind") == "terminal"
                and not any(r.get("kind") == "terminal" for r in records[:-1])
                and end.get("result", {}).get("status") == mrow.expected_terminal
                and summary.get("status") == summary.get("first_attempt_status") == mrow.expected_terminal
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
        if source or ((root / "AGENTS.md").exists() and (root / "Cargo.toml").exists()):
            require(end.get("script") == required[sid], "child_script")
        else:
            require(
                end.get("script")
                in {required[sid], str(root / required[sid]), Path(required[sid]).name},
                "child_script",
            )
        end_fields = end.get("fields") or {}
        actual_kind = end_fields.get("kind") or "undeclared"
        script_kind = script.get("evidence_kind") or "undeclared"
        actual_bead = end_fields.get("bead")
        orphans_count = len(summary.get("orphans", []))
        orphans_total += orphans_count
        suite_entry = {
            "suite_id": sid,
            "owning_bead": mrow.owning_bead,
            "gate": mrow.gate,
            "declared_targets": mrow.targets,
            "proof_class": mrow.proof_class,
            "expected_terminal": mrow.expected_terminal,
            "actual_terminal": summary.get("status"),
            "first_attempt_terminal": summary.get("first_attempt_status"),
            "actual_evidence_kind": actual_kind,
            "actual_bead": actual_bead,
            "passed_assertions": len(assertions),
            "assertion_ids": sorted(assertions),
            "wall_ms": script.get("wall_ms"),
            "exit_code": script.get("exit_code"),
            "attempts_run": script.get("attempts_run"),
            "cleanup_state": summary.get("cleanup_state"),
            "orphans_count": orphans_count,
            "outstanding_obligations": end.get("obligations", {}).get("outstanding"),
            "env_target": end.get("env", {}).get("target"),
            "log_path": str(log),
            "log_digest": script.get("log_digest"),
        }
        if bindings is not None and sid in bindings:
            b = bindings[sid]
            suite_entry.update(
                expected_evidence_kinds=list(b.expected_evidence_kinds),
                attribution_kind=b.attribution_kind,
                script_bead=b.script_bead,
                attribution_reason=b.attribution_reason,
                consumer=b.consumer,
            )
        if sid in NATIVE_SUITES:
            suite_entry["fg_digest"] = end_fields.get("fg_digest")
        collected.append(suite_entry)

        def fail_suite(cause):
            suite_entry["validation_error"] = cause
            if suite_results is not None:
                suite_results.clear()
                suite_results.extend(sorted(collected, key=lambda item: item["suite_id"]))
            raise CampaignError(cause)

        if script_kind != actual_kind:
            fail_suite("evidence_kind_mismatch")
        if bindings is not None:
            binding = bindings.get(sid)
            if binding is None:
                fail_suite("missing_suite_binding")
            if actual_kind not in binding.expected_evidence_kinds:
                fail_suite("evidence_kind_mismatch")
            if allowed_kinds_by_proof is not None and actual_kind not in allowed_kinds_by_proof.get(
                mrow.proof_class, ()
            ):
                fail_suite("evidence_kind_mismatch")
            if binding.attribution_kind == "direct":
                if actual_bead != binding.owning_bead:
                    fail_suite("unreviewed_shared_attribution")
            elif binding.attribution_kind == "shared":
                if actual_bead != binding.script_bead:
                    fail_suite("unreviewed_shared_attribution")
            elif binding.attribution_kind == "direct_script_unannotated":
                if not (
                    actual_bead is None or actual_bead == "" or actual_bead == binding.owning_bead
                ):
                    fail_suite("unreviewed_shared_attribution")
        if sid in NATIVE_SUITES and not (fg_sha256 and end_fields.get("fg_digest") == fg_sha256):
            fail_suite("child_candidate")

    collected.sort(key=lambda item: item["suite_id"])
    if suite_results is not None:
        suite_results.clear()
        suite_results.extend(collected)
    if metrics is not None:
        metrics["evidence_kinds"] = terminal.get("evidence_kinds", {})
        metrics["orphans_total"] = orphans_total
        metrics["aborted_attempts"] = aborted_attempts
    return receipt_hash


def verify_source(root, sha):
    head = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=root).decode().strip()
    changes = subprocess.check_output(["git", "status", "--porcelain=v1", "--untracked-files=all"],
                                      cwd=root)
    require(head == sha and not changes, "candidate_source_changed")


def resolve_lane_target_dir(root):
    """Allocate a lane-private Cargo target directory under caller CARGO_TARGET_DIR."""
    caller_target = os.environ.get("CARGO_TARGET_DIR", "").strip()
    require(bool(caller_target), "candidate_build_failed")
    base = Path(caller_target).expanduser()
    if not base.is_absolute():
        base = root / base
    lane_target = (base / "release-single-node-lane").resolve()
    try:
        lane_target.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise CampaignError("candidate_build_failed") from error
    return lane_target


def build_candidate(root, sha, lane_target_dir=None):
    # Use the same caller-host Cargo/RCH build and private snapshot as operator,
    # isolated in the single-node lane's own target directory so shared project
    # build outputs never leak into observed native-linkage checks.
    verify_source(root, sha)
    started = time.monotonic()
    build_env = os.environ.copy()
    if lane_target_dir is not None:
        build_env["CARGO_TARGET_DIR"] = str(lane_target_dir)
    result = subprocess.run(["bash", "-c", """
        set -euo pipefail
        . scripts/verify_native_tools.sh
        prepare_native_tools
        build_native_tools -p fgit-cli --bin fg --release >&2
        printf '%s\\n' "$VERIFY_NATIVE_HOST" "$VERIFY_TARGET_DIRECTORY"
        native_binary_path fg release
    """], cwd=root, env=build_env, stdout=subprocess.PIPE, text=True, check=False)
    build_ms = int((time.monotonic() - started) * 1000)
    require(result.returncode == 0, "candidate_build_failed")
    target, directory, returned = result.stdout.splitlines()
    binary = prepare(returned, directory)
    verify_source(root, sha)
    return target, binary, build_ms


def check_strict_observed_linkage(root, lane_target_dir, target, *, profile="release", log_path=None):
    """Run strict observed native-linkage constitution against the lane's own target dir."""
    check_env = os.environ.copy()
    check_env["CARGO_TARGET_DIR"] = str(lane_target_dir)
    check_env["CARGO_BUILD_TARGET"] = target
    check_env["FGIT_LINKAGE_PROFILE"] = profile
    check_env["FGIT_REQUIRE_OBSERVED_LINKAGE"] = "1"
    if log_path is not None:
        check_env["FGIT_LINKAGE_LOG_PATH"] = str(log_path)
    started = time.monotonic()
    proc = subprocess.run(
        [str(root / "scripts" / "verify.sh"), "--no-artifact", "constitution"],
        cwd=root,
        env=check_env,
        check=False,
    )
    observed_linkage_ms = int((time.monotonic() - started) * 1000)
    print(
        json.dumps(
            {
                "type": "release_lane_observed_linkage",
                "lane": "release-single-node",
                "target_dir": str(lane_target_dir),
                "target": target,
                "profile": profile,
                "observed_linkage_ms": observed_linkage_ms,
                "exit_code": proc.returncode,
            },
            sort_keys=True,
        ),
        file=sys.stderr,
    )
    require(proc.returncode == 0, "prerequisite_constitution_failed")
    return observed_linkage_ms


def candidate_identity(binary):
    require(binary.is_file() and os.access(binary, os.X_OK), "candidate_missing")
    before = identity(binary.stat())
    require(before[2] > 0, "candidate_missing")
    digest = bounded_digest(binary, MAX_EXECUTABLE_BYTES)
    require(identity(binary.stat()) == before, "candidate_changed")
    return before, digest


def execute(
    root,
    runner,
    args,
    manifest,
    sha,
    details,
    *,
    bindings=None,
    allowed_kinds_by_proof=None,
    target_check=None,
    cancel_ctrl=None,
    max_log=MAX_LOG,
):
    """Leave the first attempt intact on disk even if the driver is interrupted."""
    if cancel_ctrl is not None and cancel_ctrl.cancelled:
        details["cancelled_stage"] = cancel_ctrl.stage or "pre_execution"
        raise CampaignError("campaign_cancelled")
    base = Path(os.environ.get("VERIFY_ARTIFACT_DIR", root / "evidence/verify")).resolve()
    try:
        base.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="single-node-", dir=base))
    except OSError as error:
        raise CampaignError("receipt_storage") from error
    receipt = out / "receipt.ndjson"
    details["receipt"] = str(receipt)
    require(args.timeout > 0, "invalid_timeout")
    require(1 <= max_log <= MAX_LOG, "invalid_log_budget")
    env = os.environ.copy()
    for key in ("FG_BIN", "FG_NATIVE_BIN", "FG_MCP_BIN", "FGE_LIB", "FGE_RUN_DIR", "FGE_TARGET"):
        env.pop(key, None)
    if not env.get("FGIT_ORACLE_ROOT", "").strip():
        xdg_cache = env.get("XDG_CACHE_HOME", "").strip()
        if xdg_cache:
            env["FGIT_ORACLE_ROOT"] = str(Path(xdg_cache) / "frankengit" / "git-oracle")
        else:
            home = env.get("HOME", "").strip()
            base_home = Path(home) if home else Path.home()
            env["FGIT_ORACLE_ROOT"] = str(base_home / ".cache" / "frankengit" / "git-oracle")
    binary = None
    declared_target = target_check.declared_target if target_check is not None else None
    if args.skip_prereqs:
        if declared_target:
            env["FGE_TARGET"] = declared_target
        if args.diagnostic_fg is not None:
            binary = args.diagnostic_fg.resolve()
            require(args.diagnostic_sha256, "candidate_digest_missing")
        else:
            require(not args.diagnostic_sha256 and not any(
                r.suite_id in NATIVE_SUITES and r.classification == "required" for r in manifest
            ), "candidate_missing")
    else:
        require(not args.diagnostic_fg and not args.diagnostic_sha256, "diagnostic_candidate")
        if cancel_ctrl is not None and cancel_ctrl.cancelled:
            details["cancelled_stage"] = cancel_ctrl.stage or "pre_execution"
            raise CampaignError("campaign_cancelled")
        lane_target_dir = resolve_lane_target_dir(root)
        details["lane_target_dir"] = str(lane_target_dir)
        target, binary, build_ms = build_candidate(root, sha, lane_target_dir=lane_target_dir)
        details["build_ms"] = build_ms
        if target_check is not None:
            require(target == target_check.host_target, "incompatible_host_target")
            if target_check.is_triple:
                require(target == target_check.declared_target, "incompatible_host_target")
        # Run strict observed-linkage constitution right after the lane build
        # and BEFORE starting any suite, so an unobserved or forbidden native
        # link fails cheaply.
        linkage_log_path = out / "native_linkage.ndjson"
        details["linkage_log"] = str(linkage_log_path)
        observed_linkage_ms = check_strict_observed_linkage(
            root,
            lane_target_dir,
            target,
            profile="release",
            log_path=linkage_log_path,
        )
        details["observed_linkage_ms"] = observed_linkage_ms
        details.update(source=sha, target=target, profile="release")
        env.update(FGE_PROFILE="release", FGE_TARGET=target, FGE_REVISION_DIRTY="false")
    if binary:
        initial, digest = candidate_identity(binary)
        if args.skip_prereqs:
            require(args.diagnostic_sha256 == digest, "candidate_digest_mismatch")
        details["fg_sha256"] = digest
        details["fg_binary"] = str(binary)
        env["FG_BIN"] = str(binary)
    env["FGE_RELEASE_PROFILE"] = args.profile

    if cancel_ctrl is not None and cancel_ctrl.cancelled:
        details["cancelled_stage"] = cancel_ctrl.stage or "pre_execution"
        raise CampaignError("campaign_cancelled")

    stop = out / "stop"
    env["FGE_STOP_FILE"] = str(stop)
    stopped = None

    own_handlers = {}
    if cancel_ctrl is not None:
        cancel_ctrl.stop_path = stop
        cancel_ctrl.current_stage = "during_execution"
        if cancel_ctrl.cancelled:
            details["cancelled_stage"] = cancel_ctrl.stage or "pre_execution"
            raise CampaignError("campaign_cancelled")
    else:
        def cancel(signum, frame):
            nonlocal stopped
            if not stopped:
                stopped = "campaign_cancelled"
                stop.touch()

        own_handlers = {s: signal.signal(s, cancel) for s in (signal.SIGINT, signal.SIGTERM)}

    try:
        cmd = [str(runner), "--profile", args.profile, "--out", str(out),
               "--timeout", str(args.timeout)]
        budget = max_log
        with subprocess.Popen(cmd, cwd=root, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
            while block := child.stdout.read1(65536):
                if len(block) > budget and not stopped and not (cancel_ctrl is not None and cancel_ctrl.cancelled):
                    stopped = "log_budget"
                    stop.touch()
                if budget:
                    sys.stderr.buffer.write(block[:budget])
                    budget = max(0, budget - len(block))
        details["exit"] = child.returncode
        if receipt.is_file():
            details["receipt_sha256"] = bounded_digest(receipt, MAX_RECEIPT)
        if cancel_ctrl is not None and cancel_ctrl.cancelled and not stopped:
            stopped = "campaign_cancelled"
            details["cancelled_stage"] = cancel_ctrl.stage or "during_execution"
        if stopped:
            if receipt.is_file():
                try:
                    _, partial_suites, aborted, orphans_total = _summarize_partial_scripts(
                        receipt, manifest, bindings, max_log=max_log
                    )
                    details["suites"] = partial_suites
                    details["aborted_attempts"] = aborted
                    details["orphans_total"] = orphans_total
                except (CampaignError, OSError, TypeError):
                    pass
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
        suite_results = []
        metrics = {}
        try:
            verified = validate_receipt(
                receipt,
                root,
                manifest,
                args.profile,
                details.get("fg_sha256"),
                None if args.skip_prereqs else sha,
                details.get("target"),
                bindings=bindings,
                allowed_kinds_by_proof=allowed_kinds_by_proof,
                declared_target=declared_target if args.skip_prereqs else None,
                max_log=max_log,
                suite_results=suite_results,
                metrics=metrics,
            )
        finally:
            if suite_results:
                details["suites"] = suite_results
        details.update(metrics)
        require(verified == details["receipt_sha256"], "receipt_changed")
        if cancel_ctrl is not None and cancel_ctrl.cancelled:
            details["cancelled_stage"] = cancel_ctrl.stage or "during_execution"
            raise CampaignError("campaign_cancelled")
        if stopped:
            raise CampaignError(stopped)
    finally:
        if cancel_ctrl is not None:
            cancel_ctrl.stop_path = None
        for s, handler in own_handlers.items():
            signal.signal(s, handler)
