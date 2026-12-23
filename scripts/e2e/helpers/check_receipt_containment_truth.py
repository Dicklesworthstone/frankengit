#!/usr/bin/env python3
"""frankengit-check-receipt-containment-truth-doa10: Honest workflow CheckReceipt E2E.

Drives the real native HTTP workflow service (`fg serve-http --workflow-trusted-local`)
and `fg artifact inspect` across SHA-1 and SHA-256 for four terminal states:
  1. success: step sends 250,000 bytes over loopback TCP, burns real CPU, allocates
     real RAM, and produces an artifact + stdout log. Logs claimed vs observed values
     side by side and asserts honest `unsandboxed-trusted-host`, `unrestricted`,
     `network_bytes == "not_measured"`, real measured CPU/RSS/wall time (not 1 ms),
     and `satisfies_isolated_policy == false`.
  2. failure: failing step (exit 17) proves what is retained (diagnostic outputs/logs
     with `outcome == "failed"` and `job_success_asserted == false`).
  3. timeout: step exceeding `--workflow-attempt-timeout-secs 2` proves child reaping
     and records exactly what is retained.
  4. cancellation: live running step cancelled via `--stop-file` drain proves child
     reaping and records exactly what is retained.

Optionally runs Case 1 against `--before-fg` (pre-864a130ae binary) to confirm the
same assertion fails on the parent commit.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from workflow_http_service import Server, arguments, event_directories
from workflow_watch_continuous import (
    Campaign,
    PRINCIPAL,
    REF,
    REPOSITORY,
    TARGET,
    TENANT,
    commit,
    tree,
    write_object,
)

WORKFLOW = "ci/truth.yml"
PAYLOAD = b"honest-receipt-payload\n"
NET_TARGET_BYTES = 250_000


def private_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)


class LoopbackSink:
    """Real loopback TCP listener counting every byte sent by a workflow step."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port: int = self._sock.getsockname()[1]
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self.bytes_received = 0
        self.connections = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            with conn:
                conn.settimeout(5.0)
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    self.bytes_received += len(chunk)

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=5.0)


class TruthFixture:
    def __init__(
        self,
        campaign: Campaign,
        fmt: str,
        case: str,
        step_script: str,
    ) -> None:
        self.campaign = campaign
        self.format = fmt
        self.case = case
        self.root = campaign.root / f"{fmt}-{case}"
        self.root.mkdir(mode=0o700)
        self.source = self.root / "source"
        self.node = self.root / "node"
        self.runs = self.root / "runs"
        self.artifacts = self.root / "artifacts"
        self.runs.mkdir(mode=0o700)
        self.artifacts.mkdir(mode=0o700)
        (self.source / "refs/heads").mkdir(parents=True)
        (self.source / "HEAD").write_text(f"ref: {REF}\n", encoding="utf-8")
        (self.source / "config").write_text(
            "[core]\nbare=true\nrepositoryformatversion="
            + ("0\n" if fmt == "sha1" else "1\n[extensions]\nobjectformat=sha256\n"),
            encoding="utf-8",
        )
        definition = (
            f"name: truth-{case}\n"
            "on: push\n"
            "jobs:\n"
            "  measure:\n"
            "    runs-on: fgit-trusted-local\n"
            "    steps:\n"
            f"      - run: {step_script}\n"
        )
        blob = write_object(self.source, fmt, "blob", definition.encode())
        ci = write_object(self.source, fmt, "tree", tree([(b"100644", b"truth.yml", blob)]))
        root_tree = write_object(self.source, fmt, "tree", tree([(b"40000", b"ci", ci)]))
        self.base = write_object(self.source, fmt, "commit", commit(root_tree, None, 1, b"base\n"))
        self.tip = write_object(
            self.source, fmt, "commit", commit(root_tree, self.base, 2, f"{case}\n".encode())
        )
        (self.source / TARGET).write_text(self.base + "\n", encoding="utf-8")
        (self.source / REF).write_text(self.tip + "\n", encoding="utf-8")
        self.scope = [self.node, TENANT, REPOSITORY]
        campaign.invoke(f"{case}-init", ["init", *self.scope, fmt])
        campaign.invoke(
            f"{case}-import", ["import", *self.scope, PRINCIPAL, f"truth-import-{case}", self.source]
        )
        header = (
            campaign.invoke(
                f"{case}-inc",
                [
                    "serve-http",
                    *self.scope,
                    "127.0.0.1:0",
                    "--trusted-local",
                    "--print-credentials-header",
                ],
            )
            .decode()
            .strip()
            .split()
        )
        assert header[:3] == ["frankengit-http-credentials-v1", TENANT, REPOSITORY], header
        self.incarnation = header[3]
        campaign.invoke(
            f"{case}-pr",
            [
                "pr",
                "open",
                *self.scope,
                1,
                "--trusted-local",
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                f"truth-pr-{case}",
                "--expected-version",
                "0",
                "--source-ref",
                REF,
                "--target-ref",
                TARGET,
                "--expected-source",
                self.tip,
                "--expected-target",
                self.base,
                "--title",
                f"Truth {case}",
                "--body",
                "Honest workflow CheckReceipt verification",
                "--object-format",
                fmt,
            ],
        )
        self.token = secrets.token_hex(32)
        self.artifact_token = secrets.token_hex(32)
        self.credentials = self.root / "http-credentials"
        cred_header = f"frankengit-http-credentials-v1 {TENANT} {REPOSITORY} {self.incarnation}\n"
        grants = sorted(
            [
                (hashlib.sha256(self.token.encode()).hexdigest(), "read,pulls-read"),
                (hashlib.sha256(self.artifact_token.encode()).hexdigest(), "artifact-read"),
            ]
        )
        private_file(
            self.credentials,
            (cred_header + "".join(f"{d} {PRINCIPAL} {s}\n" for d, s in grants)).encode(),
        )


class TruthServer(Server):
    def __init__(self, fixture: TruthFixture, label: str, *, attempt: int = 30) -> None:
        self.fixture = fixture
        self.stop_file = fixture.root / f"{label}.stop"
        self.output = fixture.root / f"{label}.out"
        self.diagnostic = fixture.root / f"{label}.err"
        self.endpoint = None
        args = arguments(fixture, self.stop_file, publish=True, attempt=attempt)
        args += [
            "--artifact-root",
            fixture.artifacts,
            "--workflow-artifact-logs",
            "--workflow-artifact",
            f"{WORKFLOW}:measure:out.bin",
            "--workflow-max-artifact-mib",
            "1",
            "--workflow-max-artifact-total-mib",
            "3",
        ]
        with self.output.open("wb") as stdout, self.diagnostic.open("wb") as stderr:
            self.child = subprocess.Popen(
                [str(fixture.campaign.binary), *map(str, args)],
                stdout=stdout,
                stderr=stderr,
            )

    def __enter__(self) -> TruthServer:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.child.poll() is None:
            try:
                self.stop_file.write_text("cleanup drain\n", encoding="utf-8")
                self.child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=5)

    def settled(self, timeout_s: int = 40) -> tuple[Path, dict]:
        def complete(_) -> bool:
            entries = event_directories(self.fixture)
            return len(entries) == 1 and all(
                (entries[0] / name).is_file() for name in ("settled", "reported")
            )

        self.wait(complete, seconds=timeout_s)
        reports = list(self.fixture.runs.glob("watch-*/event-*/dispatch-*/workflow-*/report.json"))
        assert len(reports) == 1, reports
        return reports[0], json.loads(reports[0].read_bytes())

    def checks(self) -> list[dict]:
        assert self.endpoint is not None
        conn = http.client.HTTPConnection(self.endpoint.hostname, self.endpoint.port, timeout=15)
        try:
            conn.request(
                "GET",
                self.endpoint.path + "/api/v1/pulls/1/checks",
                headers={
                    "Connection": "close",
                    "Authorization": f"Bearer {self.fixture.token}",
                },
            )
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200, (resp.status, body)
            return json.loads(body)["checks"]
        finally:
            conn.close()


def inspect_artifact(fg_bin: Path, fixture: TruthFixture, artifact_id: str) -> dict:
    proc = subprocess.run(
        [
            str(fg_bin),
            "artifact",
            "inspect",
            str(fixture.artifacts),
            TENANT,
            REPOSITORY,
            fixture.incarnation,
            "--trusted-local",
            "--trust-domain",
            "trusted-workflow-local-owner",
            "--id",
            artifact_id,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"fg artifact inspect failed: {proc.stdout} {proc.stderr}"
    return json.loads(proc.stdout)


def assert_honest_trusted_host_receipt(
    inspect_doc: dict,
    observed: dict,
    expected_outcome: str,
) -> None:
    """Core doa10 acceptance assertion — MUST pass after fix and FAIL on pre-864a130ae binary."""
    receipt = inspect_doc.get("check_receipt")
    assert isinstance(receipt, dict), f"fg artifact inspect omitted check_receipt: {inspect_doc}"
    assert receipt["receipt_format"] == "v2_explicit", receipt
    assert receipt["legacy_v1_weaker_statement"] is False, receipt
    assert receipt["sandbox_profile"] == "unsandboxed-trusted-host", (
        f"receipt falsely claimed sandbox={receipt['sandbox_profile']!r}"
    )
    assert receipt["network_policy"] == "unrestricted", (
        f"receipt falsely claimed network={receipt['network_policy']!r}"
    )
    assert receipt["is_isolated"] is False, receipt
    assert receipt["satisfies_isolated_policy"] is False, receipt
    assert receipt["outcome"] == expected_outcome, receipt
    usage = receipt["usage"]
    assert usage["network_bytes"] == "not_measured", (
        f"receipt claimed network_bytes={usage['network_bytes']!r} while step sent {observed['network_bytes']} bytes"
    )
    assert usage["disk_bytes"] == "not_measured", usage
    assert usage["processes"] == "not_measured", usage
    assert isinstance(usage["cpu_micros"], int) and usage["cpu_micros"] >= 20_000, (
        f"expected real measured cpu_micros >= 20_000, got {usage['cpu_micros']!r}"
    )
    assert isinstance(usage["memory_bytes"], int) and usage["memory_bytes"] >= 4_000_000, (
        f"expected real measured memory_bytes >= 4_000_000 (not payload len), got {usage['memory_bytes']!r}"
    )
    assert isinstance(usage["wall_clock_millis"], int) and usage["wall_clock_millis"] >= 40, (
        f"expected real measured wall_clock_millis >= 40 (not constant 1 ms), got {usage['wall_clock_millis']!r}"
    )


def run_success_case(
    campaign: Campaign,
    fmt: str,
    tag: str = "success",
) -> tuple[dict, dict, dict]:
    obs_path = campaign.root / f"{fmt}-{tag}-observed.json"
    sink = LoopbackSink()
    sink.start()
    step_py = campaign.root / f"{fmt}-{tag}-step.py"
    step_py.write_text(
        f"import json, resource, socket, time\n"
        f"t0 = time.monotonic()\n"
        f"s = socket.create_connection(('127.0.0.1', {sink.port}), timeout=5)\n"
        f"s.sendall(b'X' * {NET_TARGET_BYTES})\n"
        f"s.close()\n"
        f"buf = bytearray(16 * 1024 * 1024)\n"
        f"for off in range(0, len(buf), 4096):\n"
        f"    buf[off] = 1\n"
        f"acc = 0\n"
        f"while (time.monotonic() - t0) < 0.14:\n"
        f"    acc = (acc + 1) & 0xFFFF\n"
        f"ru = resource.getrusage(resource.RUSAGE_SELF)\n"
        f"obs = {{\n"
        f"    'cpu_micros': int((ru.ru_utime + ru.ru_stime) * 1_000_000),\n"
        f"    'maxrss_bytes': int(ru.ru_maxrss * 1024),\n"
        f"    'wall_ms': int((time.monotonic() - t0) * 1000),\n"
        f"    'network_bytes': {NET_TARGET_BYTES},\n"
        f"    'acc': acc,\n"
        f"}}\n"
        f"open({str(obs_path)!r}, 'w', encoding='utf-8').write(json.dumps(obs))\n"
        f"open('out.bin', 'wb').write({PAYLOAD!r})\n"
        f"print('STEP-OK', obs['wall_ms'])\n",
        encoding="utf-8",
    )
    script = f"python3 {shlex.quote(str(step_py))}"
    fixture = TruthFixture(campaign, fmt, tag, script)
    try:
        with TruthServer(fixture, tag, attempt=30) as server:
            server.ready()
            _, report = server.settled()
            assert report["succeeded"] is True, report
            checks = server.checks()
            assert len(checks) == 1 and checks[0]["conclusion"] == "success", checks
            art_id = report["artifacts"][0]["outputs"][0]["artifact_id_sha256"]
            log_id = next(
                l["artifact_id_sha256"]
                for l in report["artifact_logs"][0]["logs"]
                if l["stream"] == "stdout"
            )
            art_inspect = inspect_artifact(campaign.binary, fixture, art_id)
            log_inspect = inspect_artifact(campaign.binary, fixture, log_id)
            server.stop(0)
    finally:
        sink.close()

    observed = json.loads(obs_path.read_text(encoding="utf-8"))
    observed["sink_bytes_received"] = sink.bytes_received
    observed["sink_connections"] = sink.connections
    assert sink.bytes_received == NET_TARGET_BYTES, (sink.bytes_received, NET_TARGET_BYTES)
    return art_inspect, log_inspect, observed


def run_failure_case(campaign: Campaign, fmt: str) -> dict:
    step_py = campaign.root / f"{fmt}-failure-step.py"
    step_py.write_text(
        "import time\n"
        "t0 = time.monotonic()\n"
        "buf = bytearray(8 * 1024 * 1024)\n"
        "for off in range(0, len(buf), 4096):\n"
        "    buf[off] = 2\n"
        "acc = 0\n"
        "while (time.monotonic() - t0) < 0.08:\n"
        "    acc = (acc + 1) & 0xFFFF\n"
        f"open('out.bin', 'wb').write({PAYLOAD!r})\n"
        "print('FAIL-DIAGNOSTIC', acc)\n"
        "raise SystemExit(17)\n",
        encoding="utf-8",
    )
    fixture = TruthFixture(campaign, fmt, "failure", f"python3 {shlex.quote(str(step_py))}")
    with TruthServer(fixture, "failure", attempt=30) as server:
        server.ready()
        _, report = server.settled()
        assert report["succeeded"] is False, report
        job = report["execution"]["jobs"][0]
        assert job["outcome"] == "failed", job
        checks = server.checks()
        assert len(checks) == 1 and checks[0]["conclusion"] == "failure", checks
        # Failed job retains diagnostic outputs and logs, with honest CheckReceipt outcome="failed".
        art_id = report["artifacts"][0]["outputs"][0]["artifact_id_sha256"]
        log_id = next(
            l["artifact_id_sha256"]
            for l in report["artifact_logs"][0]["logs"]
            if l["stream"] == "stdout"
        )
        art_inspect = inspect_artifact(campaign.binary, fixture, art_id)
        log_inspect = inspect_artifact(campaign.binary, fixture, log_id)
        server.stop(1)

    for doc in (art_inspect, log_inspect):
        rec = doc["check_receipt"]
        assert isinstance(rec, dict), doc
        assert rec["outcome"] == "failed", rec
        assert rec["sandbox_profile"] == "unsandboxed-trusted-host", rec
        assert rec["network_policy"] == "unrestricted", rec
        assert rec["usage"]["network_bytes"] == "not_measured", rec
        assert rec["satisfies_isolated_policy"] is False, rec
        assert isinstance(rec["usage"]["wall_clock_millis"], int) and rec["usage"]["wall_clock_millis"] >= 40, rec

    return {
        "job_outcome": job["outcome"],
        "check_conclusion": checks[0]["conclusion"],
        "retained": {
            "artifact_retained": True,
            "log_retained": True,
            "artifact_receipt_outcome": art_inspect["check_receipt"]["outcome"],
            "log_receipt_outcome": log_inspect["check_receipt"]["outcome"],
            "job_success_asserted": False,
        },
        "claimed_artifact_receipt": art_inspect["check_receipt"],
    }


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def run_timeout_case(campaign: Campaign, fmt: str) -> dict:
    pid_file = campaign.root / f"{fmt}-timeout-child.pid"
    script = f"sh -c 'echo $$ > {shlex.quote(str(pid_file))}; printf timeout-log\\\\n; sleep 30'"
    fixture = TruthFixture(campaign, fmt, "timeout", script)
    with TruthServer(fixture, "timeout", attempt=2) as server:
        server.ready()
        _, report = server.settled(timeout_s=30)
        assert report["succeeded"] is False, report
        job = report["execution"]["jobs"][0]
        checks = server.checks()
        assert len(checks) == 1 and checks[0]["conclusion"] in ("timed_out", "failure", "cancelled"), checks
        art_retained = bool(report.get("artifacts"))
        log_retained = bool(report.get("artifact_logs"))
        log_receipt = None
        if log_retained:
            log_id = report["artifact_logs"][0]["logs"][0]["artifact_id_sha256"]
            log_receipt = inspect_artifact(campaign.binary, fixture, log_id)["check_receipt"]
            assert log_receipt["sandbox_profile"] == "unsandboxed-trusted-host", log_receipt
            assert log_receipt["network_policy"] == "unrestricted", log_receipt
            assert log_receipt["usage"]["network_bytes"] == "not_measured", log_receipt
            assert log_receipt["satisfies_isolated_policy"] is False, log_receipt
        server.stop(1)

    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 5.0
    while pid_alive(child_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not pid_alive(child_pid), f"timed-out child PID {child_pid} leaked"
    return {
        "job_outcome": job["outcome"],
        "check_conclusion": checks[0]["conclusion"],
        "child_reaped": True,
        "retained": {
            "artifact_retained": art_retained,
            "log_retained": log_retained,
            "log_receipt_outcome": log_receipt["outcome"] if log_receipt else None,
        },
    }


def run_cancellation_case(campaign: Campaign, fmt: str) -> dict:
    pid_file = campaign.root / f"{fmt}-cancel-child.pid"
    script = f"sh -c 'echo $$ > {shlex.quote(str(pid_file))}; printf cancel-log\\\\n; sleep 30'"
    fixture = TruthFixture(campaign, fmt, "cancel", script)
    with TruthServer(fixture, "cancel", attempt=30) as server:
        server.ready()
        # Wait until the real child process starts running.
        deadline = time.monotonic() + 20.0
        while not pid_file.is_file() or not pid_file.read_text(encoding="utf-8").strip():
            assert time.monotonic() < deadline, "cancelled workflow child never started"
            time.sleep(0.05)
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Trigger real service drain cancellation while the step is live.
        server.stop_file.write_text("cancel active workflow step\n", encoding="utf-8")
        exit_code = server.child.wait(timeout=20)

    deadline = time.monotonic() + 5.0
    while pid_alive(child_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not pid_alive(child_pid), f"cancelled child PID {child_pid} leaked"
    reports = list(fixture.runs.glob("watch-*/event-*/dispatch-*/workflow-*/report.json"))
    report = json.loads(reports[0].read_bytes()) if reports else None
    art_retained = bool(report and report.get("artifacts"))
    log_retained = bool(report and report.get("artifact_logs"))
    log_receipt = None
    if log_retained and report is not None:
        log_id = report["artifact_logs"][0]["logs"][0]["artifact_id_sha256"]
        log_receipt = inspect_artifact(campaign.binary, fixture, log_id)["check_receipt"]
        assert log_receipt["sandbox_profile"] == "unsandboxed-trusted-host", log_receipt
        assert log_receipt["network_policy"] == "unrestricted", log_receipt
        assert log_receipt["usage"]["network_bytes"] == "not_measured", log_receipt
        assert log_receipt["satisfies_isolated_policy"] is False, log_receipt
    return {
        "service_exit_code": exit_code,
        "child_reaped": True,
        "report_present": report is not None,
        "job_outcome": (
            report["execution"]["jobs"][0]["outcome"]
            if report and report.get("execution", {}).get("jobs")
            else "interrupted_before_report"
        ),
        "retained": {
            "artifact_retained": art_retained,
            "log_retained": log_retained,
            "log_receipt_outcome": log_receipt["outcome"] if log_receipt else None,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--before-fg", type=Path, default=None)
    args = parser.parse_args()

    binary = args.binary.resolve(strict=True)
    assert sys.platform.startswith("linux"), "native workflow runner requires Linux"
    output = (
        args.output.resolve()
        if args.output
        else Path(tempfile.mkdtemp(prefix="fg-doa10-truth-"))
    )
    output.mkdir(parents=True, exist_ok=True)
    campaign = Campaign(binary, output)

    summary: dict = {
        "bead": "frankengit-check-receipt-containment-truth-doa10",
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "formats": {},
    }

    for fmt in ("sha1", "sha256"):
        art_inspect, log_inspect, observed = run_success_case(campaign, fmt, "success")
        assert_honest_trusted_host_receipt(art_inspect, observed, "succeeded")
        assert_honest_trusted_host_receipt(log_inspect, observed, "succeeded")

        side_by_side = {
            "observed": {
                "sandbox": "host_unsandboxed_same_uid_netns",
                "network_egress": "unrestricted_loopback_succeeded",
                "network_bytes_sent": observed["network_bytes"],
                "network_bytes_received_by_sink": observed["sink_bytes_received"],
                "cpu_micros": observed["cpu_micros"],
                "maxrss_bytes": observed["maxrss_bytes"],
                "wall_clock_millis": observed["wall_ms"],
            },
            "claimed_artifact_receipt": art_inspect["check_receipt"],
            "claimed_log_receipt": log_inspect["check_receipt"],
        }
        print(
            f"[doa10][{fmt}] SIDE-BY-SIDE claimed vs observed: "
            + json.dumps(side_by_side, sort_keys=True),
            flush=True,
        )
        campaign.record(fmt, "DOA10-001-success-claimed-vs-observed", **side_by_side)

        fail_info = run_failure_case(campaign, fmt)
        print(f"[doa10][{fmt}] FAILURE retained: {json.dumps(fail_info, sort_keys=True)}", flush=True)
        campaign.record(fmt, "DOA10-002-failure-retained-state", **fail_info)

        timeout_info = run_timeout_case(campaign, fmt)
        print(f"[doa10][{fmt}] TIMEOUT retained: {json.dumps(timeout_info, sort_keys=True)}", flush=True)
        campaign.record(fmt, "DOA10-003-timeout-retained-state", **timeout_info)

        cancel_info = run_cancellation_case(campaign, fmt)
        print(f"[doa10][{fmt}] CANCEL retained: {json.dumps(cancel_info, sort_keys=True)}", flush=True)
        campaign.record(fmt, "DOA10-004-cancellation-retained-state", **cancel_info)

        summary["formats"][fmt] = {
            "success": side_by_side,
            "failure": fail_info,
            "timeout": timeout_info,
            "cancellation": cancel_info,
        }

    if args.before_fg is not None:
        before_bin = args.before_fg.resolve(strict=True)
        before_out = output / "before-negative-control"
        before_out.mkdir(mode=0o700, exist_ok=True)
        before_campaign = Campaign(before_bin, before_out)
        b_art, _, b_obs = run_success_case(before_campaign, "sha1", "before_neg")
        failed_as_expected = False
        failure_reason = ""
        try:
            assert_honest_trusted_host_receipt(b_art, b_obs, "succeeded")
        except AssertionError as exc:
            failed_as_expected = True
            failure_reason = str(exc)
        assert failed_as_expected, (
            f"expected pre-fix binary to fail honest receipt check, but it passed: {b_art}"
        )
        summary["negative_control"] = {
            "before_binary_sha256": hashlib.sha256(before_bin.read_bytes()).hexdigest(),
            "failed_as_expected": True,
            "reason": failure_reason,
        }
        print(
            f"[doa10][negative-control] pre-fix binary failed as expected: {failure_reason}",
            flush=True,
        )

    (output / "truth_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "status": "pass",
                "binary_sha256": summary["binary_sha256"],
                "results": len(campaign.results),
                "summary": str(output / "truth_summary.json"),
            }
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
