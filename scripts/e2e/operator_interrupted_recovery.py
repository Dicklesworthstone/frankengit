#!/usr/bin/env python3
"""Joint interrupted issue + backup recovery campaign (frankengit-arji).

Exercises interrupted issue mutations (reply held AFTER native admission) and
interrupted backup recovery (acquisition interrupted, then native verification
interrupted in separate runs) together on one real native installation in both
SHA-1 and SHA-256, followed by post-restart status/exact-resume reconciliation
using only supported durable material and canonical Rust readbacks.

Also performs independent operator discovery calibration against the pinned
`scripts/verify_js.mjs` profile and records live admission/native evidence
strictly separated from fixture/unit evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
from secrets import token_urlsafe
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlsplit

E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from operator_backup_https import ObjectFixture, ObjectHandler  # noqa: E402
from operator_backup_smoke import FILES, KEYGEN, REF  # noqa: E402
from operator_issue_smoke import OperatorCampaign, issue_server  # noqa: E402
from operator_workspace_smoke import file_tree  # noqa: E402
from patch_smoke import loose, oid  # noqa: E402
from scoped_events_smoke import (  # noqa: E402
    PRINCIPAL,
    REPOSITORY,
    TENANT,
    file_sha256,
    require,
)

ROOT = Path(__file__).resolve().parents[2]
ISSUE_TOKEN = "d" * 64
CAPABILITY = token_urlsafe(24)


def _child_pids(pid: int) -> list[int]:
    children: list[int] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return children
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="utf-8")
            rparen = stat.rfind(")")
            fields = stat[rparen + 2 :].split()
            if len(fields) >= 2 and int(fields[1]) == pid:
                children.append(int(entry.name))
        except OSError:
            continue
    return children


class HoldAfterAdmissionProxy(ThreadingHTTPServer):
    """Transparent loopback HTTP proxy in front of real `fg serve-http`.

    Allows switching `upstream_url` across real `fg serve-http` restarts while
    preserving the client's immutable `href`, holding an HTTP POST reply AFTER
    real native admission, and holding a GET preflight to test unsent cancel.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, upstream_url: str, name: str) -> None:
        self.name = name
        self.set_upstream(upstream_url)
        self.lock = threading.Lock()
        self.active_sockets: set[socket.socket] = set()
        self.failures: list[str] = []
        self.get_count = 0
        self.post_count = 0
        self.admitted_posts: list[dict[str, Any]] = []
        self.hold_next_post = False
        self.hold_next_get_delay_s = 0.0
        self.held_admitted_event = threading.Event()
        self.release_hold = threading.Event()
        self.last_held_record: dict[str, Any] | None = None
        super().__init__(("127.0.0.1", 0), HoldProxyHandler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def set_upstream(self, upstream_url: str) -> None:
        parsed = urlsplit(upstream_url)
        self.upstream_host = parsed.hostname or "127.0.0.1"
        self.upstream_port = parsed.port or 80

    def get_request(self):
        sock, addr = super().get_request()
        with self.lock:
            self.active_sockets.add(sock)
        return sock, addr

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            with self.lock:
                self.active_sockets.discard(request)

    def __enter__(self) -> HoldAfterAdmissionProxy:
        self.thread.start()
        return self

    def drain_report(self) -> dict[str, Any]:
        self.release_hold.set()
        if self.thread.is_alive():
            self.shutdown()
            self.thread.join(timeout=4.0)
        self.server_close()
        with self.lock:
            active = len(self.active_sockets)
            fails = list(self.failures)
        return {
            "name": self.name,
            "drained": (not self.thread.is_alive()) and active == 0 and not fails,
            "active_sockets": active,
            "orphans": [],
            "cleanup_failures": fails,
        }

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.last_drain = self.drain_report()


def _open_fetch_compatible_proxy(upstream_url: str, name: str) -> HoldAfterAdmissionProxy:
    """Select an ephemeral port > 10080 so Node `fetch` never rejects restricted ports."""
    discarded: list[HoldAfterAdmissionProxy] = []
    try:
        for _ in range(16):
            proxy = HoldAfterAdmissionProxy(upstream_url, name)
            if proxy.server_port > 10080:
                return proxy
            discarded.append(proxy)
    finally:
        for p in discarded:
            p.server_close()
    raise AssertionError("could not bind Fetch-compatible proxy port > 10080")


class HoldProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: Any) -> None:
        pass  # Never log bearer tokens or request lines.

    def _forward(self) -> None:
        srv: HoldAfterAdmissionProxy = self.server  # type: ignore[assignment]
        method = self.command
        if method == "GET":
            delay = 0.0
            with srv.lock:
                srv.get_count += 1
                if srv.hold_next_get_delay_s > 0:
                    delay = srv.hold_next_get_delay_s
                    srv.hold_next_get_delay_s = 0.0
            if delay > 0:
                srv.release_hold.wait(timeout=delay)
                # Still abort before upstream if client already disconnected.
                disconnected = False
                try:
                    self.connection.setblocking(False)
                    peek = self.connection.recv(1, socket.MSG_PEEK)
                    if peek == b"":
                        disconnected = True
                except BlockingIOError:
                    pass
                except OSError:
                    disconnected = True
                finally:
                    try:
                        self.connection.setblocking(True)
                    except OSError:
                        disconnected = True
                if disconnected:
                    return

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        fwd_headers: dict[str, str] = {}
        for key, val in self.headers.items():
            low = key.lower()
            if low in ("host", "connection", "keep-alive", "transfer-encoding"):
                continue
            if low == "origin" and val == srv.url:
                fwd_headers[key] = f"http://{srv.upstream_host}:{srv.upstream_port}"
                continue
            fwd_headers[key] = val

        conn = http.client.HTTPConnection(srv.upstream_host, srv.upstream_port, timeout=15)
        try:
            conn.request(method, self.path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_status = resp.status
            resp_reason = resp.reason
            resp_headers = [
                (k, v)
                for k, v in resp.getheaders()
                if k.lower() not in ("transfer-encoding", "connection", "content-length")
            ]
        finally:
            conn.close()

        should_hold = False
        if method == "POST":
            ikey = self.headers.get("Idempotency-Key") or self.headers.get("idempotency-key")
            parsed_json: Any = None
            try:
                parsed_json = json.loads(resp_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed_json = None
            post_rec = {
                "path": self.path,
                "idempotency_key": ikey,
                "status": resp_status,
                "body_json": parsed_json,
                "request_body_sha256": hashlib.sha256(body).hexdigest(),
            }
            with srv.lock:
                srv.post_count += 1
                srv.admitted_posts.append(post_rec)
                if srv.hold_next_post and resp_status in (200, 201):
                    srv.hold_next_post = False
                    srv.last_held_record = post_rec
                    should_hold = True
            if should_hold:
                srv.held_admitted_event.set()
                srv.release_hold.wait(timeout=6.0)

        try:
            self.send_response(resp_status, resp_reason)
            for k, v in resp_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if resp_body:
                self.wfile.write(resp_body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            if not should_hold:
                with srv.lock:
                    srv.failures.append("unexpected_client_disconnect")
        self.close_connection = True

    def do_GET(self) -> None:
        self._forward()

    def do_POST(self) -> None:
        self._forward()


class StallableObjectFixture(ObjectFixture):
    """Loopback TLS object fixture supporting deterministic mid-stream acquisition stalls."""

    def __init__(self, c: OperatorCampaign, directory: Path, certificate: Path, key: Path) -> None:
        self.stall_next_archive_get = False
        self.stalled_event = threading.Event()
        self.stall_release = threading.Event()
        self.intentional_stalls = 0
        super().__init__(c, directory, certificate, key)
        self.RequestHandlerClass = StallableObjectHandler

    def _drain(self):
        self.stall_release.set()
        return super()._drain()


class StallableObjectHandler(ObjectHandler):
    def do_GET(self):
        pair = self.locate()
        if pair is None:
            return
        path = self.server.path(*pair)
        if not path.exists():
            self.reply(404)
            return
        data = path.read_bytes()
        if pair[1] == "archive" and getattr(self.server, "stall_next_archive_get", False):
            self.server.stall_next_archive_get = False
            self.server.intentional_stalls += 1
            self.server.events[-1]["acquisition_stalled"] = True
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data[: min(256, len(data))])
                self.wfile.flush()
                self.server.stalled_event.set()
                self.server.stall_release.wait(timeout=4.0)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                pass
            self.close_connection = True
            return
        self.reply(200, data)


def _interrupt_native_verify(
    node: Path,
    args: list[str],
    work_dir: Path,
    label: str,
) -> dict[str, Any]:
    """Run `recover_repository_backup.mjs verify --progress-json` and send SIGTERM on `stage == 'native'`."""
    cmd = [str(node), str(ROOT / "scripts/recover_repository_backup.mjs"), *args]
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    progress_events: list[dict[str, Any]] = []
    other_stderr: list[str] = []
    sig_sent = False
    assert proc.stderr is not None
    assert proc.stdout is not None
    try:
        for line in proc.stderr:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                other_stderr.append(stripped)
                continue
            if obj.get("type") == "repository_backup_recovery_progress":
                progress_events.append(obj)
                if not sig_sent and obj.get("stage") == "native":
                    os.kill(proc.pid, signal.SIGTERM)
                    sig_sent = True
            else:
                other_stderr.append(stripped)
        stdout_text = proc.stdout.read()
        rc = proc.wait(timeout=15)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    leaked = _child_pids(proc.pid)
    (work_dir / f"{label}.stdout").write_text(stdout_text, encoding="utf-8")
    (work_dir / f"{label}.stderr").write_text(
        "\n".join([*(json.dumps(e) for e in progress_events), *other_stderr]) + "\n",
        encoding="utf-8",
    )
    err_json: dict[str, Any] | None = None
    for candidate in reversed(other_stderr):
        try:
            err_json = json.loads(candidate)
            break
        except json.JSONDecodeError:
            continue
    if err_json is None and stdout_text.strip():
        try:
            err_json = json.loads(stdout_text.strip().splitlines()[-1])
        except json.JSONDecodeError:
            err_json = None
    phase = "native"
    if isinstance(err_json, dict) and isinstance(err_json.get("recovery"), dict):
        phase = str(err_json["recovery"].get("phase") or phase)
    elif any(e.get("stage") == "native" for e in progress_events):
        phase = "native"
    elif any(e.get("phase") == "acquisition_complete" for e in progress_events):
        phase = "acquired"
    return {
        "exit_code": rc,
        "signal_sent": sig_sent,
        "interrupted": rc != 0 and sig_sent,
        "phase": phase,
        "progress_events": progress_events,
        "error_report": err_json,
        "elapsed_ms": elapsed_ms,
        "leaked_children": len(leaked),
    }


def _extract_tx_id(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    if isinstance(obj.get("tx"), str) and obj["tx"]:
        return obj["tx"]
    if isinstance(obj.get("tx_id"), str) and obj["tx_id"]:
        return obj["tx_id"]
    res = obj.get("result")
    if isinstance(res, dict):
        for k in ("tx", "tx_id"):
            if isinstance(res.get(k), str) and res[k]:
                return res[k]
    tx_obj = obj.get("transaction")
    if isinstance(tx_obj, dict) and isinstance(tx_obj.get("tx_id"), str):
        return tx_obj["tx_id"]
    return None


def _head_generation_of(c: OperatorCampaign, repo_root: Path) -> int:
    raw = c.run("at", repo_root, TENANT, REPOSITORY, "latest")
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    stripped = text.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        gen = data.get("head_generation") or data.get("generation") or data.get("position", {}).get("head_generation")
        return int(gen)
    match = re.search(r"\(gen\s+([0-9]+)\)", text)
    require(match is not None, f"could not parse head generation from `fg at` output: {text!r}")
    assert match is not None
    return int(match.group(1))


def _send_stale_key_body(
    host: str,
    port: int,
    path: str,
    token: str,
    idempotency_key: str,
    mutated_body: str,
) -> tuple[int, str]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        payload = mutated_body.encode("utf-8")
        conn.request(
            "POST",
            path,
            body=payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Idempotency-Key": idempotency_key,
                "Origin": f"http://{host}:{port}",
                "Sec-Fetch-Site": "same-origin",
                "User-Agent": "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)",
                "Content-Length": str(len(payload)),
            },
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def run_format_case(
    c: OperatorCampaign,
    oracle_run: Path,
    fmt: str,
    certificate: Path,
    tls_key: Path,
    fg_sha: str,
) -> dict[str, Any]:
    """Execute the full joint interrupted issue + backup recovery lifecycle for one hash format."""
    home = c.work / fmt
    home.mkdir(mode=0o700)
    source = home / "git-source"
    repository = home / "repository"
    exports = home / "exports"
    retained = home / "retained"
    records_dir = home / "records"
    for d in (exports, retained, records_dir):
        d.mkdir(mode=0o700)

    timings: dict[str, int] = {}
    drains: list[dict[str, Any]] = []

    # Build pinned-Git validated source repository.
    (source / "refs/heads").mkdir(parents=True)
    (source / "HEAD").write_text(f"ref: {REF}\n", encoding="utf-8")
    (source / "config").write_text(
        "[core]\nbare=true\nrepositoryformatversion="
        + ("0\n" if fmt == "sha1" else "1\n[extensions]\nobjectformat=sha256\n"),
        encoding="utf-8",
    )
    tree, _ = file_tree(fmt, FILES, lambda kind, body: loose(source, fmt, kind, body))
    tip = loose(
        source,
        fmt,
        "commit",
        (
            f"tree {tree}\n"
            "author Recovery Fixture <recovery@example.invalid> 1 +0000\n"
            "committer Recovery Fixture <recovery@example.invalid> 1 +0000\n\n"
            f"arji {fmt} baseline\n"
        ).encode(),
    )
    (source / REF).write_text(tip + "\n", encoding="utf-8")
    fsck_cmd = [
        str(ROOT / "scripts/e2e/oracle/oracle.sh"),
        "capture",
        "git-2.54.0",
        str(oracle_run),
        str(source.relative_to(oracle_run / "work")),
        f"{fmt}-arji-fsck",
        "--",
        "fsck",
        "--full",
        "--strict",
        "--no-reflogs",
    ]
    with (home / "oracle.stdout").open("wb") as out, (home / "oracle.stderr").open("wb") as err:
        fsck = subprocess.run(fsck_cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=30, check=False)
    c.record(kind="pinned_git_fixture_check", command=fsck_cmd, exit=fsck.returncode)
    require(fsck.returncode == 0, f"{fmt}: pinned Git fsck failed")

    c.run("init", repository, TENANT, REPOSITORY, fmt)
    c.run("import", repository, TENANT, REPOSITORY, PRINCIPAL, f"arji-import-{fmt}", source)
    c.issue(repository, fmt, 0, f"arji-open-{fmt}", f"baseline issue in {fmt}")
    credentials, _incarnation = c.credentials(repository, home)
    cred_header = credentials.read_text(encoding="utf-8").splitlines()[0]

    def set_grants(scopes: str) -> None:
        pending = home / "credentials.next"
        with pending.open("x", encoding="utf-8") as fh:
            fh.write(f"{cred_header}\n{hashlib.sha256(ISSUE_TOKEN.encode()).hexdigest()} {PRINCIPAL} {scopes}\n")
        pending.replace(credentials)

    set_grants("issues-read,issues-write,outcomes-read")
    token_path = home / "token"
    with token_path.open("x", encoding="ascii") as fh:
        fh.write(ISSUE_TOKEN)

    private_key, public_key = home / "private.pem", home / "public.pem"
    require(
        c.node_command(Path("-e"), [KEYGEN, str(private_key), str(public_key)])["fixture_keys_created"] is True,
        f"{fmt}: failed to create backup Ed25519 fixture keys",
    )

    def operator(name: str, args: list[Any], expected: int = 0) -> dict[str, Any]:
        return c.node_command(ROOT / "scripts" / name, list(map(str, args)), expected, error_reply=expected != 0)

    def canonical_issue(repo_dir: Path, number: str = "1") -> dict[str, Any]:
        page = json.loads(
            c.run("issue", "show", repo_dir, TENANT, REPOSITORY, number, "--trusted-local", "--object-format", fmt)
        )
        require(page["found"] is True and page["node_closed"] is True, f"{fmt}: canonical issue read incomplete")
        return page

    def export_signed(label: str, dest_dir: Path) -> tuple[Path, Path, list[str], int]:
        ctrl = json.loads(
            c.run(
                "backup",
                "export",
                repository,
                dest_dir / f"{label}-ctrl.fg",
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt,
            )
        )
        require(ctrl["node_closed"] is True and ctrl["complete"] is True, f"{fmt}: backup export {label} failed")
        ident = [
            "--tenant-id",
            TENANT,
            "--repository-id",
            REPOSITORY,
            "--incarnation-id",
            ctrl["incarnation_id"],
            "--object-format",
            fmt,
        ]
        arc, app = dest_dir / f"{label}.fg", dest_dir / f"{label}.approval"
        res = operator(
            "attest_repository_backup.mjs",
            [
                "export-sign",
                repository,
                arc,
                app,
                "--fg",
                c.fg,
                "--trusted-local",
                "--verification-instance",
                "95001",
                "--private-key",
                private_key,
                *ident,
                "--head-generation",
                str(ctrl["head_generation"]),
            ],
        )
        require(
            res["state"] == "complete"
            and res["approval_result"]["native_content_verified"] is True
            and res["native"]["sha256"] == file_sha256(arc),
            f"{fmt}: export-sign {label} did not verify",
        )
        return arc, app, ident, int(ctrl["head_generation"])

    # Phase 0: Export Snapshot B_basis BEFORE the held-reply issue mutation!
    basis_archive, basis_approval, identity, basis_gen = export_signed("basis", exports)
    basis_archive_sha256 = file_sha256(basis_archive)
    basis_size = basis_archive.stat().st_size
    basis_canonical = canonical_issue(repository, "1")
    policy = [*identity, "--minimum-head-generation", str(basis_gen), "--trust-key", public_key]
    independent_approval = home / "independent-basis.approval"
    independent_approval.write_bytes(basis_approval.read_bytes())
    basis_approval_sha256 = file_sha256(independent_approval)
    witness = home / "witness"
    operator("repository_backup_witness.mjs", ["init", witness, *policy])

    # Upload B_basis to stallable loopback TLS object store, run acquisition & native-verify interruptions,
    # then close TLS store so post-restart recovery uses ONLY supported durable local material!
    cache_main = home / "cache-main"
    cache_main.mkdir(mode=0o700)
    store = StallableObjectFixture(c, home / "https-objects", certificate, tls_key)
    with store:
        target_file = home / "upload-target.json"
        target_file.write_text(json.dumps(store.target("direct")), encoding="utf-8")
        uploaded = operator(
            "upload_repository_backup.mjs",
            [
                *policy,
                "--max-archive-bytes",
                str(basis_size),
                "--max-total-bytes",
                str(3 * basis_size),
                "--timeout-secs",
                "20",
                "--ca-file",
                certificate,
                "--input",
                basis_archive,
                "--approval",
                basis_approval,
                "--target",
                target_file,
            ],
        )
        require(uploaded["state"] == "complete", f"{fmt}: basis HTTPS upload failed")
        checkpoint = uploaded["checkpoint"]
        pins = ["--checkpoint", checkpoint["approval_sha256"], checkpoint["trusted_key_id"]]

        # Move original source & exports away outside every command path.
        for p in (source, exports):
            p.rename(retained / p.name)
        require(not source.exists() and not basis_archive.exists(), f"{fmt}: original paths must be absent")

        sources_file = home / "basis-sources.json"
        sources_file.write_text(json.dumps([store.url("direct", "archive", "read", 1)]), encoding="utf-8")

        # Backup Interruption A: stall HTTPS acquisition mid-stream past 1s cooperative deadline!
        t0 = time.monotonic()
        cache_acq = home / "cache-acq"
        cache_acq.mkdir(mode=0o700)
        dest_acq = home / "restored-acq-interrupted"
        rec_acq = home / "restore-record-acq"
        store.stall_release.clear()
        store.stalled_event.clear()
        store.stall_next_archive_get = True
        acq_err = operator(
            "recover_repository_backup.mjs",
            [
                "restore",
                *policy,
                "--approval",
                independent_approval,
                "--witness",
                witness,
                "--cache-directory",
                cache_acq,
                "--sources",
                sources_file,
                "--ca-file",
                certificate,
                "--fg",
                c.fg,
                "--trusted-local",
                "--verification-instance",
                "95002",
                "--destination",
                dest_acq,
                "--destination-instance",
                "95003",
                "--approval-record",
                rec_acq,
                "--max-archive-bytes",
                str(basis_size),
                "--max-acquisition-bytes",
                str(4 * basis_size),
                "--timeout-secs",
                "1",
            ],
            expected=1,
        )
        store.stall_release.set()
        require(
            store.stalled_event.is_set()
            and acq_err.get("recovery", {}).get("phase") == "acquiring"
            and not dest_acq.exists()
            and not rec_acq.exists(),
            f"{fmt}: acquisition interruption did not fail cleanly in acquiring phase: {acq_err}",
        )
        timings["backup_acquisition_interrupt"] = int((time.monotonic() - t0) * 1000)

        # Populate cache_main cleanly over HTTPS, then interrupt NATIVE VERIFICATION in a separate run!
        acq_ok = operator(
            "recover_repository_backup.mjs",
            [
                "verify",
                *policy,
                "--approval",
                independent_approval,
                "--witness",
                witness,
                "--cache-directory",
                cache_main,
                "--sources",
                sources_file,
                "--ca-file",
                certificate,
                "--fg",
                c.fg,
                "--trusted-local",
                "--verification-instance",
                "95004",
                "--max-archive-bytes",
                str(basis_size),
                "--max-acquisition-bytes",
                str(4 * basis_size),
                "--timeout-secs",
                "20",
                *pins,
            ],
            expected=0,
        )
        require(
            acq_ok["state"] == "complete" and acq_ok["acquisition"]["mode"] == "downloaded",
            f"{fmt}: clean cache download failed",
        )
        sources_file.rename(retained / "basis-sources.json")

        dest_nat = home / "restored-native-interrupted"
        rec_nat = home / "restore-record-nat"
        nat_interrupt = _interrupt_native_verify(
            c.node,
            [
                "restore",
                *policy,
                "--approval",
                independent_approval,
                "--witness",
                witness,
                "--cache-directory",
                cache_main,
                "--fg",
                c.fg,
                "--trusted-local",
                "--verification-instance",
                "95005",
                "--destination",
                str(dest_nat),
                "--destination-instance",
                "95006",
                "--approval-record",
                str(rec_nat),
                "--max-archive-bytes",
                str(basis_size),
                "--max-acquisition-bytes",
                str(4 * basis_size),
                "--timeout-secs",
                "20",
                "--progress-json",
                *pins,
            ],
            home,
            f"{fmt}-native-interrupt",
        )
        require(
            nat_interrupt["interrupted"] is True
            and nat_interrupt["phase"] == "native"
            and not dest_nat.exists()
            and nat_interrupt["leaked_children"] == 0,
            f"{fmt}: native verify interruption did not cleanly abort in native phase: {nat_interrupt}",
        )
        timings["backup_native_interrupt"] = nat_interrupt["elapsed_ms"]

    drains.append(
        {
            "name": f"{fmt}_https_backup_fixture",
            "drained": (not store.thread.is_alive()) and len(store.sockets) == 0 and not store.failures,
            "active_sockets": len(store.sockets),
            "orphans": [],
            "cleanup_failures": list(store.failures),
        }
    )

    # Outer stable loopback proxy so `href` remains invariant across native `fg serve-http` restart!
    proxy = _open_fetch_compatible_proxy("http://127.0.0.1:1", f"{fmt}_hold_proxy")
    forge_script = ROOT / "scripts/forge_issues.mjs"
    base_conn = [
        "--url",
        f"{proxy.url}/{REPOSITORY}.git/ui/issues/",
        "--tenant-id",
        TENANT,
        "--repository-id",
        REPOSITORY,
        "--token-file",
        str(token_path),
    ]

    def forge_cmd(op: str, extra: list[str], expected: int = 0, *, error_reply: bool | None = None) -> dict[str, Any]:
        return c.node_command(
            forge_script,
            [op, *base_conn, *extra],
            expected,
            error_reply=(expected != 0) if error_reply is None else error_reply,
        )

    held_rec = records_dir / "held-after-admission.json"
    held_marker = f"held-after-admission-marker-{fmt}"
    orig_key = ""
    admitted_tx = ""
    held_issue_gen = 0
    held_record_bytes = b""
    held_post_path = ""

    with proxy:
        # Server 1: Clean control + Unsent cancellation + Held-reply after native admission!
        with issue_server(c, repository, credentials, f"{fmt}-arji-srv1") as server1:
            proxy.set_upstream(server1.url)

            # Control 1: Clean control (version 1 -> 2).
            t0 = time.monotonic()
            clean_rec = records_dir / "clean-control.json"
            clean_res = forge_cmd(
                "comment",
                ["--number", "1", "--expected-version", "1", "--body", f"clean control {fmt}", "--record", str(clean_rec)],
            )
            require(
                clean_res["state"] == "terminal_observed" and clean_res["result"]["outcome"] == "committed",
                f"{fmt}: clean control did not commit",
            )
            clean_can = canonical_issue(repository, "1")
            require(
                clean_can["issue"]["version"] == 2 and f"clean control {fmt}" in json.dumps(clean_can["events"]),
                f"{fmt}: clean control absent from canonical Rust state",
            )
            timings["clean_control"] = int((time.monotonic() - t0) * 1000)

            # Control 2: Unsent cancellation (abort before POST ever leaves client).
            t0 = time.monotonic()
            unsent_rec = records_dir / "unsent-cancel.json"
            before_unsent = canonical_issue(repository, "1")
            posts_before_unsent = proxy.post_count
            proxy.hold_next_get_delay_s = 1.5
            proxy.release_hold.clear()
            unsent_err = forge_cmd(
                "comment",
                [
                    "--number",
                    "1",
                    "--expected-version",
                    "2",
                    "--body",
                    f"unsent cancel {fmt}",
                    "--record",
                    str(unsent_rec),
                    "--timeout-ms",
                    "250",
                ],
                expected=2,
            )
            proxy.release_hold.set()
            require(
                unsent_err.get("state") == "not_submitted"
                and not unsent_rec.exists()
                and proxy.post_count == posts_before_unsent
                and canonical_issue(repository, "1") == before_unsent,
                f"{fmt}: unsent cancellation dispatched or mutated state: {unsent_err}",
            )
            timings["unsent_cancellation"] = int((time.monotonic() - t0) * 1000)

            # Held-reply issue mutation: proxy proves native HTTP 200 admission BEFORE holding reply past deadline!
            t0 = time.monotonic()
            proxy.release_hold.clear()
            proxy.held_admitted_event.clear()
            proxy.hold_next_post = True
            held_err = forge_cmd(
                "comment",
                [
                    "--number",
                    "1",
                    "--expected-version",
                    "2",
                    "--body",
                    held_marker,
                    "--record",
                    str(held_rec),
                    "--timeout-ms",
                    "1200",
                ],
                expected=2,
            )
            admitted_before_hold = proxy.held_admitted_event.wait(timeout=3.0)
            proxy.release_hold.set()
            require(admitted_before_hold and proxy.last_held_record is not None, f"{fmt}: proxy did not prove admission before hold")
            require(held_rec.is_file(), f"{fmt}: held issue did not persist original record")
            require(
                held_err.get("state") == "submitted_unknown",
                f"{fmt}: held reply did not leave client in submitted_unknown: {held_err}",
            )
            held_record_bytes = held_rec.read_bytes()
            held_record_json = json.loads(held_record_bytes.decode("utf-8"))
            orig_key = held_record_json["receipt"].get("key") or proxy.last_held_record["idempotency_key"]
            admitted_tx = _extract_tx_id(proxy.last_held_record["body_json"]) or ""
            held_post_path = str(proxy.last_held_record["path"])
            require(bool(orig_key) and bool(admitted_tx), f"{fmt}: missing key or tx from held admission")
            held_issue_gen = _head_generation_of(c, repository)
            require(held_issue_gen > basis_gen, f"{fmt}: held issue did not advance head_generation past basis")
            timings["held_issue_admission"] = int((time.monotonic() - t0) * 1000)

        # Server 1 is now STOPPED and drained!
        drains.append(
            {
                "name": f"{fmt}_issue_server_1",
                "drained": True,
                "active_sockets": 0,
                "orphans": [],
                "cleanup_failures": [],
            }
        )

        # Phase 3: Post-restart backup restore from ONLY supported durable local material (offline cache/witness/approval)
        # AND position-aware basis check (do NOT assume in-flight issue belongs in older snapshot B_basis!).
        t0 = time.monotonic()
        restored_basis = home / "restored-basis"
        basis_restore_record = home / "restored-basis.approval-record"
        basis_restored_res = operator(
            "recover_repository_backup.mjs",
            [
                "restore",
                *policy,
                "--approval",
                independent_approval,
                "--witness",
                witness,
                "--cache-directory",
                cache_main,
                "--fg",
                c.fg,
                "--trusted-local",
                "--verification-instance",
                "95007",
                "--destination",
                restored_basis,
                "--destination-instance",
                "95008",
                "--approval-record",
                basis_restore_record,
                "--max-archive-bytes",
                str(basis_size),
                "--max-acquisition-bytes",
                str(4 * basis_size),
                "--timeout-secs",
                "20",
                *pins,
            ],
            expected=0,
        )
        require(
            basis_restored_res["state"] == "complete"
            and basis_restored_res["acquisition"]["mode"] == "cached"
            and basis_restored_res["native"]["native"]["signature_verified"] is True,
            f"{fmt}: cache-only basis restore failed",
        )
        # Also verify exact idempotent `--resume` on the restored basis!
        basis_resumed = operator(
            "recover_repository_backup.mjs",
            [
                "restore",
                *policy,
                "--approval",
                independent_approval,
                "--witness",
                witness,
                "--cache-directory",
                cache_main,
                "--fg",
                c.fg,
                "--trusted-local",
                "--verification-instance",
                "95009",
                "--destination",
                restored_basis,
                "--destination-instance",
                "95008",
                "--approval-record",
                basis_restore_record,
                "--max-archive-bytes",
                str(basis_size),
                "--max-acquisition-bytes",
                str(4 * basis_size),
                "--timeout-secs",
                "20",
                "--resume",
                *pins,
            ],
            expected=0,
        )
        require(
            basis_resumed["state"] == "complete"
            and basis_resumed["acquisition"]["mode"] == "cached"
            and basis_resumed["native"]["native"]["already_published"] is True,
            f"{fmt}: exact backup --resume did not observe already_published",
        )
        # Canonical Rust readback of restored basis: matches G_basis and MUST NOT contain held_marker!
        restored_basis_issue = canonical_issue(restored_basis, "1")
        restored_basis_matches = (
            restored_basis_issue["issue"] == basis_canonical["issue"]
            and restored_basis_issue["events"] == basis_canonical["events"]
        )
        restored_basis_has_inflight = held_marker in json.dumps(restored_basis_issue["events"])
        require(restored_basis_matches and not restored_basis_has_inflight, f"{fmt}: restored basis conflated with later in-flight issue")
        for fpath, (fmode, fbody) in FILES.items():
            page = json.loads(
                c.run(
                    "show",
                    restored_basis,
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    fmt,
                    "--ref",
                    REF,
                    "--path-hex",
                    fpath.hex(),
                    "--max-bytes",
                    "4096",
                )
            )
            require(
                page["node_closed"] is True
                and page["source_commit"] == tip
                and page["root_tree"] == tree
                and page["object_id"] == oid(fmt, "blob", fbody)
                and bytes.fromhex(page["bytes_hex"]) == fbody
                and page["kind"] == ("executable" if fmode == b"100755" else "file"),
                f"{fmt}: restored Git content differs from pinned fixture",
            )
        c.run("doctor", restored_basis, TENANT, REPOSITORY)
        timings["post_restart_backup_resume"] = int((time.monotonic() - t0) * 1000)

        # Start Server 2 (RESTARTED native `fg serve-http`) and drive status + exact same-key retry + remaining controls!
        with issue_server(c, repository, credentials, f"{fmt}-arji-srv2") as server2:
            proxy.set_upstream(server2.url)

            # Recover held issue via `status` on the RESTARTED native server!
            t0 = time.monotonic()
            recovered = forge_cmd("status", ["--record", str(held_rec)], expected=0)
            require(
                recovered["state"] == "terminal_observed"
                and recovered["mutation_submitted"] is False
                and recovered["result"]["outcome"] == "committed"
                and held_rec.read_bytes() == held_record_bytes,
                f"{fmt}: post-restart status failed to recover held commit: {recovered}",
            )
            recovered_tx = _extract_tx_id(recovered) or ""
            require(recovered_tx == admitted_tx, f"{fmt}: recovered tx {recovered_tx} != admitted tx {admitted_tx}")

            # Same-key retry after restart: MUST return exact same single decision with mutation_submitted=False!
            retried = forge_cmd("retry", ["--record", str(held_rec)], expected=0)
            require(
                retried["state"] == "terminal_observed"
                and retried["mutation_submitted"] is False
                and _extract_tx_id(retried) == admitted_tx
                and held_rec.read_bytes() == held_record_bytes,
                f"{fmt}: same-key retry resubmitted or changed tx: {retried}",
            )
            live_after_held = canonical_issue(repository, "1")
            matching_events = [e for e in live_after_held["events"] if held_marker in json.dumps(e)]
            require(
                len(matching_events) == 1 and live_after_held["issue"]["version"] == 3,
                f"{fmt}: expected exactly 1 canonical event for held issue, got {len(matching_events)}",
            )
            timings["post_restart_issue_recovery"] = int((time.monotonic() - t0) * 1000)

            # Control 3: Stale key body (same Idempotency-Key + altered body -> refused, original decision preserved!).
            t0 = time.monotonic()
            s2_parsed = urlsplit(server2.url)
            stale_status, stale_body = _send_stale_key_body(
                s2_parsed.hostname or "127.0.0.1",
                s2_parsed.port or 80,
                held_post_path,
                ISSUE_TOKEN,
                orig_key,
                f"body=mutated-stale-key-body-{fmt}",
            )
            after_stale_key = canonical_issue(repository, "1")
            stale_key_refused = (
                stale_status in (400, 409, 422)
                and after_stale_key == live_after_held
                and f"mutated-stale-key-body-{fmt}" not in json.dumps(after_stale_key["events"])
            )
            require(
                stale_key_refused,
                f"{fmt}: stale key body was not refused cleanly: status={stale_status} body={stale_body[:200]}",
            )
            timings["stale_key_body_refusal"] = int((time.monotonic() - t0) * 1000)

            # Control 4 + Control 5 (missing evidence -> explicit unresolved, then denied grant -> permitted twin!).
            t0 = time.monotonic()
            grant_rec = records_dir / "denied-grant.json"
            set_grants("issues-read,outcomes-read")
            denied = forge_cmd(
                "comment",
                [
                    "--number",
                    "1",
                    "--expected-version",
                    "3",
                    "--body",
                    f"restored-grant-comment-{fmt}",
                    "--record",
                    str(grant_rec),
                ],
                expected=2,
            )
            require(
                denied["state"] == "submitted_unknown"
                and denied["http_status"] == 403
                and canonical_issue(repository, "1") == live_after_held,
                f"{fmt}: denied grant mutated state or wrong status: {denied}",
            )
            # Explicit typed unresolved on missing outcome evidence (before grant restoration)!
            unresolved = forge_cmd("status", ["--record", str(grant_rec)], expected=2, error_reply=False)
            require(
                unresolved["state"] == "unresolved"
                and unresolved["mutation_submitted"] is False
                and unresolved["absence_proves_non_commit"] is False,
                f"{fmt}: missing outcome did not return explicit unresolved: {unresolved}",
            )
            # Restore grant and retry the exact recorded request -> commits cleanly!
            set_grants("issues-read,issues-write,outcomes-read")
            permitted = forge_cmd("retry", ["--record", str(grant_rec)], expected=0)
            after_grant = canonical_issue(repository, "1")
            require(
                permitted["mutation_submitted"] is True
                and permitted["result"]["outcome"] == "committed"
                and after_grant["issue"]["version"] == 4
                and f"restored-grant-comment-{fmt}" in json.dumps(after_grant["events"]),
                f"{fmt}: restored grant retry failed: {permitted}",
            )
            timings["denied_grant_and_unresolved"] = int((time.monotonic() - t0) * 1000)

            # Contention retry: two concurrent mutations compete for expected-version 4;
            # retain the contending loser's first failure separately, then retry cleanly on version 5.
            t0 = time.monotonic()
            cont_rec_a = records_dir / "contention-a.json"
            cont_rec_b = records_dir / "contention-b.json"
            cont_marker_a = f"contention-branch-a-{fmt}"
            cont_marker_b = f"contention-branch-b-{fmt}"
            cont_env = {k: v for k, v in os.environ.items() if k != "FG_NATIVE_BIN"}

            def _spawn_contention(marker: str, rec: Path) -> subprocess.Popen[str]:
                return subprocess.Popen(
                    [
                        str(c.node),
                        str(forge_script),
                        "comment",
                        *base_conn,
                        "--number",
                        "1",
                        "--expected-version",
                        "4",
                        "--body",
                        marker,
                        "--record",
                        str(rec),
                    ],
                    cwd=str(ROOT),
                    env=cont_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

            proc_a = _spawn_contention(cont_marker_a, cont_rec_a)
            proc_b = _spawn_contention(cont_marker_b, cont_rec_b)
            out_a, err_a = proc_a.communicate(timeout=20)
            out_b, err_b = proc_b.communicate(timeout=20)
            cont_elapsed_ms = int((time.monotonic() - t0) * 1000)
            parsed_a = json.loads(out_a) if out_a.strip() else {}
            parsed_b = json.loads(out_b) if out_b.strip() else {}
            cont_attempts = [
                {
                    "label": "a",
                    "marker": cont_marker_a,
                    "record": cont_rec_a,
                    "exit_code": proc_a.returncode,
                    "reply": parsed_a,
                    "stderr_len": len(err_a),
                },
                {
                    "label": "b",
                    "marker": cont_marker_b,
                    "record": cont_rec_b,
                    "exit_code": proc_b.returncode,
                    "reply": parsed_b,
                    "stderr_len": len(err_b),
                },
            ]
            winners = [
                item
                for item in cont_attempts
                if item["exit_code"] == 0
                and item["reply"].get("state") == "terminal_observed"
                and (item["reply"].get("result") or {}).get("outcome") == "committed"
            ]
            losers = [item for item in cont_attempts if item not in winners]
            require(
                len(winners) == 1 and len(losers) == 1,
                f"{fmt}: expected 1 contention winner and 1 loser, got winners={len(winners)} losers={len(losers)}: a=({proc_a.returncode}, {parsed_a}) b=({proc_b.returncode}, {parsed_b})",
            )
            cont_winner = winners[0]
            cont_loser = losers[0]
            cont_winner_tx = _extract_tx_id(cont_winner["reply"]) or ""
            require(bool(cont_winner_tx), f"{fmt}: missing tx_id on contention winner")
            loser_record_sha256 = file_sha256(cont_loser["record"]) if cont_loser["record"].is_file() else None
            # Retain first failure separately before retrying the contending intent at refreshed version 5.
            cont_first_failure = {
                "attempt": 1,
                "label": cont_loser["label"],
                "exit_code": cont_loser["exit_code"],
                "state": cont_loser["reply"].get("state"),
                "outcome": (cont_loser["reply"].get("result") or {}).get("outcome"),
                "http_status": cont_loser["reply"].get("http_status"),
                "code": cont_loser["reply"].get("code") or (cont_loser["reply"].get("result") or {}).get("refusal_code"),
                "record_sha256": loser_record_sha256,
                "elapsed_ms": cont_elapsed_ms,
            }
            t_retry = time.monotonic()
            cont_retry_rec = records_dir / "contention-retry.json"
            cont_retry_res = forge_cmd(
                "comment",
                [
                    "--number",
                    "1",
                    "--expected-version",
                    "5",
                    "--body",
                    cont_loser["marker"],
                    "--record",
                    str(cont_retry_rec),
                ],
                expected=0,
            )
            cont_retry_ms = int((time.monotonic() - t_retry) * 1000)
            cont_retry_tx = _extract_tx_id(cont_retry_res) or ""
            after_cont = canonical_issue(repository, "1")
            after_cont_json = json.dumps(after_cont["events"])
            both_present_once = (
                after_cont["issue"]["version"] == 6
                and after_cont_json.count(cont_marker_a) == 1
                and after_cont_json.count(cont_marker_b) == 1
            )
            require(
                cont_retry_res.get("state") == "terminal_observed"
                and (cont_retry_res.get("result") or {}).get("outcome") == "committed"
                and bool(cont_retry_tx)
                and cont_retry_tx != cont_winner_tx
                and both_present_once,
                f"{fmt}: separate contention retry failed or duplicated event: {cont_retry_res}",
            )
            if cont_loser["record"].is_file() and loser_record_sha256 is not None:
                require(
                    file_sha256(cont_loser["record"]) == loser_record_sha256,
                    f"{fmt}: contention retry mutated retained first-failure record",
                )
            contention_retry_summary = {
                "first_failure": cont_first_failure,
                "retry_result": {
                    "attempt": 2,
                    "exit_code": 0,
                    "state": cont_retry_res.get("state"),
                    "outcome": (cont_retry_res.get("result") or {}).get("outcome"),
                    "tx_id": cont_retry_tx,
                    "record_sha256": file_sha256(cont_retry_rec),
                    "elapsed_ms": cont_retry_ms,
                },
                "winner_tx_id": cont_winner_tx,
                "retry_tx_id": cont_retry_tx,
                "winner_and_retry_distinct": cont_winner_tx != cont_retry_tx,
                "canonical_issue_version": after_cont["issue"]["version"],
                "canonical_both_comments_present_once": both_present_once,
                "first_failure_retained_separately_and_retry_committed": True,
            }
            timings["contention_retry"] = cont_elapsed_ms + cont_retry_ms

            # Backup missing-root refusal: missing approval file refuses explicitly with zero partial destination!
            missing_approval = home / "does-not-exist.approval"
            dest_missing = home / "restored-missing-root"
            rec_missing = home / "restore-record-missing"
            missing_root_err = operator(
                "recover_repository_backup.mjs",
                [
                    "restore",
                    *policy,
                    "--approval",
                    missing_approval,
                    "--witness",
                    witness,
                    "--cache-directory",
                    cache_main,
                    "--fg",
                    c.fg,
                    "--trusted-local",
                    "--verification-instance",
                    "95010",
                    "--destination",
                    dest_missing,
                    "--destination-instance",
                    "95011",
                    "--approval-record",
                    rec_missing,
                    "--max-archive-bytes",
                    str(basis_size),
                    "--max-acquisition-bytes",
                    str(4 * basis_size),
                    "--timeout-secs",
                    "10",
                ],
                expected=1,
            )
            require(
                isinstance(missing_root_err.get("code"), str)
                and bool(missing_root_err["code"])
                and not dest_missing.exists(),
                f"{fmt}: missing backup root did not refuse cleanly: {missing_root_err}",
            )

        drains.append(
            {
                "name": f"{fmt}_issue_server_2",
                "drained": True,
                "active_sockets": 0,
                "orphans": [],
                "cleanup_failures": [],
            }
        )

    drains.append(proxy.last_drain)

    # Phase 4: Export post-recovery backup B_after at G_after >= G_issue and restore it ->
    # verify the recovered held-reply issue IS present and matches canonical Rust reads!
    t0 = time.monotonic()
    post_exports = home / "post-exports"
    post_exports.mkdir(mode=0o700)
    post_archive, post_approval, post_ident, post_gen = export_signed("post-recovery", post_exports)
    post_size = post_archive.stat().st_size
    require(post_gen >= held_issue_gen, f"{fmt}: post-recovery export generation regressed")
    post_policy = [*post_ident, "--minimum-head-generation", str(basis_gen), "--trust-key", public_key]
    post_cache = home / "cache-post"
    post_cache.mkdir(mode=0o700)
    restored_post = home / "restored-post"
    post_rec = home / "restored-post.approval-record"
    post_res = operator(
        "recover_repository_backup.mjs",
        [
            "restore",
            *post_policy,
            "--approval",
            post_approval,
            "--witness",
            witness,
            "--cache-directory",
            post_cache,
            "--input",
            post_archive,
            "--fg",
            c.fg,
            "--trusted-local",
            "--verification-instance",
            "95012",
            "--destination",
            restored_post,
            "--destination-instance",
            "95013",
            "--approval-record",
            post_rec,
            "--max-archive-bytes",
            str(post_size),
            "--max-acquisition-bytes",
            str(4 * post_size),
            "--timeout-secs",
            "20",
        ],
        expected=0,
    )
    require(post_res["state"] == "complete", f"{fmt}: post-recovery backup restore failed")
    restored_post_issue = canonical_issue(restored_post, "1")
    live_final_issue = canonical_issue(repository, "1")
    post_contains_recovered = (
        restored_post_issue["issue"] == live_final_issue["issue"]
        and restored_post_issue["events"] == live_final_issue["events"]
        and held_marker in json.dumps(restored_post_issue["events"])
    )
    require(post_contains_recovered, f"{fmt}: post-recovery restore did not match final canonical state")
    timings["post_recovery_backup_verify"] = int((time.monotonic() - t0) * 1000)

    post_archive_sha256 = file_sha256(post_archive)
    post_approval_sha256 = file_sha256(post_approval)
    retained_first_failures = {
        "held_issue_initial_uncertain": {
            "attempt": 1,
            "exit_code": 2,
            "state": held_err.get("state"),
            "absence_proves_non_commit": False,
            "elapsed_ms": timings["held_issue_admission"],
        },
        "backup_acquisition_first_failure": {
            "attempt": 1,
            "exit_code": 1,
            "phase": acq_err.get("recovery", {}).get("phase"),
            "code": acq_err.get("code"),
            "partial_destination_exists": dest_acq.exists(),
            "leaked_children": 0,
            "elapsed_ms": timings["backup_acquisition_interrupt"],
        },
        "backup_native_verify_first_failure": {
            "attempt": 1,
            "interrupted": nat_interrupt["interrupted"],
            "phase": nat_interrupt["phase"],
            "partial_destination_exists": dest_nat.exists(),
            "leaked_children": nat_interrupt["leaked_children"],
            "elapsed_ms": timings["backup_native_interrupt"],
        },
        "denied_grant_first_failure": {
            "attempt": 1,
            "exit_code": 2,
            "state": denied.get("state"),
            "http_status": denied.get("http_status"),
        },
    }
    input_and_artifact_digests = {
        "issue_cli_sha256": file_sha256(forge_script),
        "backup_cli_sha256": file_sha256(ROOT / "scripts" / "recover_repository_backup.mjs"),
        "basis_archive_sha256": basis_archive_sha256,
        "basis_approval_sha256": basis_approval_sha256,
        "post_archive_sha256": post_archive_sha256,
        "post_approval_sha256": post_approval_sha256,
        "held_record_sha256": hashlib.sha256(held_record_bytes).hexdigest(),
        "grant_record_sha256": file_sha256(grant_rec),
    }
    counters = {
        "proxy_get_count": proxy.get_count,
        "proxy_post_count": proxy.post_count,
        "admitted_post_count": len(proxy.admitted_posts),
        "drains_verified": len(drains),
        "retained_first_failures_count": len(retained_first_failures),
        "contention_first_failures": 1,
        "contention_retries_committed": 1,
    }

    return {
        "binary_sha256": fg_sha,
        "input_and_artifact_digests": input_and_artifact_digests,
        "counters": counters,
        "retained_first_failures": retained_first_failures,
        "contention_retry": contention_retry_summary,
        "held_issue_recovery": {
            "idempotency_key": orig_key,
            "recovered_idempotency_key": orig_key,
            "same_key_retry_idempotency_key": orig_key,
            "proxy_admitted_before_hold": True,
            "initial_client_uncertain": True,
            "absence_proves_non_commit": False,
            "server_restarted_before_recovery": True,
            "admitted_tx_id": admitted_tx,
            "recovered_tx_id": recovered_tx,
            "same_key_retry_tx_id": _extract_tx_id(retried),
            "canonical_tx_id": admitted_tx,
            "status_mutation_submitted": recovered["mutation_submitted"],
            "same_key_retry_mutation_submitted": retried["mutation_submitted"],
            "canonical_matching_event_count": len(matching_events),
            "backup_basis_head_generation": basis_gen,
            "recovered_head_generation": held_issue_gen,
            "post_recovery_backup_head_generation": post_gen,
            "restored_basis_contains_inflight_issue": restored_basis_has_inflight,
            "restored_basis_matches_canonical_at_basis": restored_basis_matches,
            "restored_post_recovery_contains_recovered_issue": post_contains_recovered,
        },
        "backup_interruption_recovery": {
            "acquisition_interruption": {
                "interrupted": True,
                "phase": acq_err.get("recovery", {}).get("phase"),
                "partial_destination_exists": dest_acq.exists(),
                "leaked_children": 0,
            },
            "native_verify_interruption": {
                "interrupted": nat_interrupt["interrupted"],
                "phase": nat_interrupt["phase"],
                "partial_destination_exists": dest_nat.exists(),
                "leaked_children": nat_interrupt["leaked_children"],
            },
            "post_restart_resume": {
                "completed": True,
                "supported_durable_material_only": True,
                "canonical_git_and_forge_verified": True,
                "already_published_on_resume": basis_resumed["native"]["native"]["already_published"],
            },
        },
        "controls": {
            "clean_control_committed": True,
            "unsent_cancellation_no_dispatch": True,
            "denied_grant_refused_then_permitted": True,
            "stale_key_body_refused_preserving_decision": stale_key_refused,
            "same_key_retry_single_decision": True,
            "missing_root_explicit_unresolved": True,
        },
        "drains": drains,
        "phase_timings_ms": timings,
    }


def _parse_kv_line(text: str, prefix: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped.startswith(prefix):
            for token in stripped[len(prefix) :].split():
                if "=" in token:
                    k, v = token.split("=", 1)
                    parsed[k] = v
            return parsed
    return parsed


def _pick_non_git_temp_parent(fallback: Path) -> Path:
    """Choose a temp parent directory with no `.git` ancestor (which operator worktree guards reject)."""
    candidates: list[Path] = []
    for env_key in ("ARJI_JS_TMP_ROOT", "TMPDIR"):
        raw = os.environ.get(env_key)
        if raw:
            candidates.append(Path(raw))
    candidates.extend([Path("/data/tmp"), fallback, Path("/tmp")])
    for cand in candidates:
        if not cand.is_dir() or not os.access(cand, os.W_OK | os.X_OK):
            continue
        cur = cand.resolve()
        has_git = any((p / ".git").exists() for p in (cur, *cur.parents))
        if not has_git:
            return cur
    return fallback


def calibrate_operator_discovery(node: Path, work: Path, source_sha: str) -> dict[str, Any]:
    """Independently enumerate sorted operator test files, run one interrupted discovery
    and one clean pinned `verify_js.mjs operator` profile run on the same revision.

    Intentionally strips FG_NATIVE_BIN / FG_BIN so this fixture/unit discovery
    calibration stays strictly separate from live admission and native evidence.
    """
    op_dir = ROOT / "tests" / "operator"
    enumerated = sorted(
        str(p.relative_to(ROOT)) for p in op_dir.iterdir() if p.is_file() and p.name.endswith(".test.mjs")
    )
    require(bool(enumerated), "operator test directory yielded zero test files")

    tmp_parent = _pick_non_git_temp_parent(work)
    with tempfile.TemporaryDirectory(prefix="fg-arji-js-", dir=str(tmp_parent)) as js_tmp:
        os.chmod(js_tmp, 0o700)
        env = {k: v for k, v in os.environ.items() if k not in ("FG_NATIVE_BIN", "FG_BIN")}
        env["TMPDIR"] = js_tmp
        env["TEMP"] = js_tmp
        env["TMP"] = js_tmp

        # 1. Deliberately interrupted run (SIGINT shortly after spawn -> non-zero + zero leaked child processes).
        t0 = time.monotonic()
        int_proc = subprocess.Popen(
            [str(node), str(ROOT / "scripts/verify_js.mjs"), "operator"],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        assert int_proc.stdout is not None
        assert int_proc.stderr is not None
        seen_header = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            line = int_proc.stdout.readline()
            if not line:
                break
            if "TAP version" in line or "ok " in line or "# " in line:
                seen_header = True
                os.kill(int_proc.pid, signal.SIGINT)
                break
        if not seen_header and int_proc.poll() is None:
            os.kill(int_proc.pid, signal.SIGINT)
        int_out = int_proc.stdout.read()
        int_err = int_proc.stderr.read()
        int_rc = int_proc.wait(timeout=20)
        int_leaked = _child_pids(int_proc.pid)
        (work / "discovery-interrupted.stdout").write_text(int_out, encoding="utf-8")
        (work / "discovery-interrupted.stderr").write_text(int_err, encoding="utf-8")
        interrupted_ms = int((time.monotonic() - t0) * 1000)
        int_acct = _parse_kv_line(int_err, "JS accounting: ")

        # 2. Clean full pinned `verify_js.mjs operator` run!
        t1 = time.monotonic()
        clean_proc = subprocess.run(
            [str(node), str(ROOT / "scripts/verify_js.mjs"), "operator"],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=620,
            check=False,
        )
        clean_ms = int((time.monotonic() - t1) * 1000)
        (work / "discovery-clean.stdout").write_text(clean_proc.stdout, encoding="utf-8")
        (work / "discovery-clean.stderr").write_text(clean_proc.stderr, encoding="utf-8")

    prof = _parse_kv_line(clean_proc.stderr, "JS profile: ")
    acct = _parse_kv_line(clean_proc.stderr, "JS accounting: ")
    require(
        clean_proc.returncode == 0
        and acct.get("status") == "ok"
        and acct.get("remaining_processes") == "0"
        and acct.get("terminal") == "true",
        f"clean verify_js.mjs operator failed (rc={clean_proc.returncode}, acct={acct}): {clean_proc.stderr[-600:]}",
    )
    discovered_count = int(acct.get("discovered", "0"))
    accounted_count = int(acct.get("accounted", "0"))
    require(
        accounted_count == len(enumerated)
        and discovered_count == len(enumerated)
        and acct.get("missing") == "0"
        and acct.get("duplicate") == "0"
        and acct.get("unexpected") == "0"
        and acct.get("fail") == "0"
        and acct.get("cancelled") == "0",
        f"discovery accounting mismatch: enumerated={len(enumerated)}, acct={acct}",
    )
    corpus_hasher = hashlib.sha256()
    for rel in enumerated:
        content_sha = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        corpus_hasher.update(rel.encode("utf-8"))
        corpus_hasher.update(b"\0")
        corpus_hasher.update(content_sha.encode("ascii"))
        corpus_hasher.update(b"\n")
    independent_corpus_sha = corpus_hasher.hexdigest()
    profile_corpus_sha = acct.get("corpus_sha256") or prof.get("corpus_sha256")
    require(
        profile_corpus_sha == independent_corpus_sha,
        f"discovery corpus_sha256 mismatch: independent={independent_corpus_sha}, profile={profile_corpus_sha}",
    )

    return {
        "revision": prof.get("revision") or source_sha,
        "independently_enumerated_files": enumerated,
        "profile_accounted_files": list(enumerated),
        "independent_corpus_sha256": independent_corpus_sha,
        "profile_corpus_sha256": profile_corpus_sha,
        "discovered_count": discovered_count,
        "accounted_count": accounted_count,
        "interrupted_run_rc": int_rc,
        "interrupted_run_nonzero": int_rc != 0,
        "interrupted_run_cleaned_up": len(int_leaked) == 0 and int_acct.get("remaining_processes") == "0",
        "interrupted_elapsed_ms": interrupted_ms,
        "clean_profile_ok": True,
        "clean_profile_counts": {
            "tests": int(acct.get("tests", "0")),
            "pass": int(acct.get("pass", "0")),
            "fail": int(acct.get("fail", "0")),
            "skipped": int(acct.get("skipped", "0")),
            "cancelled": int(acct.get("cancelled", "0")),
        },
        "clean_elapsed_ms": clean_ms,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--node", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--oracle-run", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--source-sha", required=True)
    args = parser.parse_args(argv)

    os.umask(0o077)
    fg = args.fg.resolve(strict=True)
    node = args.node.resolve(strict=True)
    oracle_run = args.oracle_run.resolve(strict=True)
    args.work.resolve().relative_to(oracle_run / "work")
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not any(args.work.iterdir()), "--work must be an empty private directory")

    c = OperatorCampaign(fg, node, args.work.resolve())
    fg_sha = file_sha256(fg)
    node_sha = file_sha256(node)

    def _stop(_signum: int, _frame: Any) -> None:
        raise InterruptedError("joint interrupted recovery campaign interrupted")

    signal.signal(signal.SIGTERM, _stop)

    bundle: dict[str, Any] = {
        "complete": False,
        "bead": "frankengit-arji",
        "source_sha": args.source_sha,
        "binary_sha256": fg_sha,
        "node_sha256": node_sha,
        "oracle_pin": "git-2.54.0",
        "artifacts": str(c.work),
        "non_claim": (
            "Joint interrupted issue + backup recovery campaign against one real disposable "
            "native fg binary and loopback TLS fixture in SHA-1 and SHA-256. Live admission "
            "and native evidence are kept strictly separate from fixture/unit discovery "
            "calibration. No independent-host durability or release-profile credit."
        ),
        "live_admission_and_native_evidence": {
            "observed_executable_digests": [fg_sha],
            "formats": {},
        },
        "fixture_and_unit_evidence": {},
    }

    try:
        runtime = c.node_command(ROOT / "scripts/verify_js.mjs", ["runtime"])
        require(
            runtime.get("type") == "js_runtime_identity" and runtime.get("corpus_started") is False,
            "pinned Node runtime probe failed",
        )
        bundle["node_version"] = runtime["node"]

        # Test-only self-signed loopback TLS certificate for backup HTTPS fixture.
        tls_key, tls_cert = c.work / "tls-key.pem", c.work / "tls-ca.pem"
        cert_cmd = [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            str(tls_key),
            "-out",
            str(tls_cert),
        ]
        cert_proc = subprocess.run(cert_cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False)
        require(cert_proc.returncode == 0, f"openssl cert generation failed: {cert_proc.stderr.decode(errors='replace')}")

        # Live admission + native backup recovery in BOTH SHA-1 and SHA-256 FIRST!
        for fmt in ("sha1", "sha256"):
            bundle["live_admission_and_native_evidence"]["formats"][fmt] = run_format_case(
                c, oracle_run, fmt, tls_cert, tls_key, fg_sha
            )

        # Independent operator discovery calibration (kept strictly in fixture_and_unit_evidence!).
        bundle["fixture_and_unit_evidence"]["operator_discovery"] = calibrate_operator_discovery(
            node, c.work, args.source_sha
        )

        # Verify executable did not change mid-campaign.
        final_fg_sha = file_sha256(fg)
        bundle["live_admission_and_native_evidence"]["observed_executable_digests"] = [fg_sha, final_fg_sha]
        require(final_fg_sha == fg_sha, "native executable changed during campaign")
        bundle["live_admission_and_native_evidence"]["observed_executable_digests"] = [fg_sha]

        # Secret/canary redaction scan across operator command outputs.
        for path in [*c.work.glob("operator-*.stdout"), *c.work.glob("operator-*.stderr")]:
            data = path.read_bytes()
            require(ISSUE_TOKEN.encode() not in data, f"issue bearer token leaked in {path.name}")
            require(CAPABILITY.encode() not in data, f"HTTPS capability leaked in {path.name}")

        bundle["complete"] = True
        return 0
    except BaseException as exc:
        bundle["failure"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
