#!/usr/bin/env python3
"""Hosted serving-topology push throughput and account-isolation benchmark
(`frankengit-epic-zy8q.55`).

Reuses `scripts/bench/push_workload.py` unchanged for multi-agent stock-git
push pacing, outcome classification, oracle verification, and credential
redaction, layering on top:
1. Fail-closed `SyntheticSetGuard` refusing any foreign/non-synthetic tenant
   ID, account ID, or repository target before any network or Git I/O.
2. Ceilings artifact schema (`frankengit.push-ceilings.v1`) and validator
   binding per-account and per-listener sustained rate, p50/p99 latency,
   refusal/throttle onset, A-A noise band, isolation verdict (recorded either
   way), commit SHA, and explicit topology profile (`staging_loopback_proxy` vs
   `hosted_production_ingress`).
3. Real `fg supervise run` + `fg serve-http` multi-account placement (no mocks
   of `fg`) exercising BOTH paths per synthetic account (`direct` listener and
   `ingress` proxy/Worker+Tunnel), A-A control noise-band measurement, and
   noisy-neighbor isolation testing.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import http.client
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import push_workload as pw  # noqa: E402

CEILINGS_SCHEMA = "frankengit.push-ceilings.v1"
CEILINGS_SCHEMA_VERSION = 1

HOSTED_LOG_FIELDS = (
    "sha",
    "account_synthetic_id",
    "listener",
    "path",
    "step",
    "offered_per_min",
    "accepted_per_min",
    "latency_ms",
    "outcome",
    "refusal_cause",
    "http_status",
    "bytes_out",
    "elapsed_ms",
)

SYNTHETIC_ACCOUNT_RE = re.compile(r"^synth-[a-z0-9][a-z0-9-]{1,31}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_PATHS = ("direct", "ingress")
ALLOWED_TOPOLOGY_PROFILES = ("hosted_production_ingress", "staging_loopback_proxy")


class SyntheticSetGuardError(ValueError):
    """Typed refusal when a target falls outside the declared synthetic set."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class CeilingsSchemaError(ValueError):
    """Typed refusal when a ceilings artifact fails schema validation."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclasses.dataclass(frozen=True)
class SyntheticTarget:
    account_synthetic_id: str
    tenant_id: str
    repository_id: str
    route_path: str
    listener_id: str


class SyntheticSetGuard:
    """Fail-closed allowlist ensuring the hosted push benchmark can NEVER touch
    a real/customer account, tenant ID, or repository outside its own declared
    synthetic set."""

    def __init__(self, targets: Sequence[SyntheticTarget]) -> None:
        if not targets:
            raise SyntheticSetGuardError(
                "empty_synthetic_set", "synthetic target set cannot be empty"
            )
        self._by_account_route: dict[tuple[str, str], SyntheticTarget] = {}
        self._tenant_by_account: dict[str, str] = {}
        self._tenant_ids: set[str] = set()
        self._repo_ids: set[str] = set()
        self._routes: set[str] = set()
        for t in targets:
            if not SYNTHETIC_ACCOUNT_RE.match(t.account_synthetic_id):
                raise SyntheticSetGuardError(
                    "invalid_synthetic_account_id",
                    f"account {t.account_synthetic_id!r} must match ^synth-[a-z0-9-]+$",
                )
            if not HEX32_RE.match(t.tenant_id):
                raise SyntheticSetGuardError(
                    "invalid_tenant_id_format",
                    f"tenant_id {t.tenant_id!r} must be 32 lowercase hex characters",
                )
            if not HEX32_RE.match(t.repository_id):
                raise SyntheticSetGuardError(
                    "invalid_repository_id_format",
                    f"repository_id {t.repository_id!r} must be 32 lowercase hex characters",
                )
            expected_prefix = f"/{t.account_synthetic_id}/"
            if not t.route_path.startswith(expected_prefix) or not t.route_path.endswith(".git"):
                raise SyntheticSetGuardError(
                    "invalid_synthetic_route_path",
                    f"route {t.route_path!r} must live under {expected_prefix!r} and end in .git",
                )
            key = (t.account_synthetic_id, t.route_path)
            if key in self._by_account_route:
                raise SyntheticSetGuardError(
                    "duplicate_synthetic_route",
                    f"duplicate synthetic target {key!r}",
                )
            prev_tenant = self._tenant_by_account.get(t.account_synthetic_id)
            if prev_tenant is not None and prev_tenant != t.tenant_id:
                raise SyntheticSetGuardError(
                    "conflicting_account_tenant",
                    f"account {t.account_synthetic_id!r} declared two distinct tenant IDs",
                )
            if prev_tenant is None and t.tenant_id in self._tenant_ids:
                raise SyntheticSetGuardError(
                    "duplicate_synthetic_tenant",
                    f"duplicate synthetic tenant_id {t.tenant_id!r}",
                )
            self._by_account_route[key] = t
            self._tenant_by_account[t.account_synthetic_id] = t.tenant_id
            self._tenant_ids.add(t.tenant_id)
            self._repo_ids.add(t.repository_id)
            self._routes.add(t.route_path)

    def assert_allowed(
        self,
        *,
        account_synthetic_id: str,
        tenant_id: str,
        repository_id: str,
        target_url: str,
    ) -> SyntheticTarget:
        """Refuse any foreign account, tenant ID, repository ID, or URL path."""
        if not SYNTHETIC_ACCOUNT_RE.match(account_synthetic_id):
            raise SyntheticSetGuardError(
                "foreign_account_refused",
                f"account {account_synthetic_id!r} is outside the synthetic naming domain",
            )
        if account_synthetic_id not in self._tenant_by_account:
            raise SyntheticSetGuardError(
                "foreign_account_refused",
                f"account {account_synthetic_id!r} is not in the declared synthetic set",
            )
        expected_tenant = self._tenant_by_account[account_synthetic_id]
        if tenant_id != expected_tenant or tenant_id not in self._tenant_ids:
            raise SyntheticSetGuardError(
                "foreign_tenant_refused",
                f"tenant_id {tenant_id!r} does not match synthetic account {account_synthetic_id!r}",
            )
        parsed = urlsplit(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise SyntheticSetGuardError(
                "invalid_target_url",
                f"target URL {pw.sanitize_url(target_url)!r} must be an http/https URL",
            )
        target = self._by_account_route.get((account_synthetic_id, parsed.path))
        if target is None:
            raise SyntheticSetGuardError(
                "foreign_route_refused",
                f"URL path {parsed.path!r} is not in the declared synthetic set for {account_synthetic_id!r}",
            )
        if repository_id != target.repository_id or repository_id not in self._repo_ids:
            raise SyntheticSetGuardError(
                "foreign_repository_refused",
                f"repository_id {repository_id!r} does not match synthetic route {target.route_path!r}",
            )
        return target


def validate_ceilings_artifact(doc: dict[str, Any]) -> None:
    """Validate a `frankengit.push-ceilings.v1` artifact fail-closed."""
    if not isinstance(doc, dict):
        raise CeilingsSchemaError("invalid_root", "ceilings artifact must be a JSON object")
    if doc.get("schema") != CEILINGS_SCHEMA:
        raise CeilingsSchemaError(
            "invalid_schema", f"expected schema {CEILINGS_SCHEMA!r}, got {doc.get('schema')!r}"
        )
    if doc.get("schema_version") != CEILINGS_SCHEMA_VERSION:
        raise CeilingsSchemaError(
            "invalid_schema_version",
            f"expected schema_version {CEILINGS_SCHEMA_VERSION}, got {doc.get('schema_version')!r}",
        )
    sha = doc.get("sha", "")
    if not isinstance(sha, str) or not HEX40_RE.match(sha):
        raise CeilingsSchemaError("invalid_sha", f"sha must be 40-hex commit SHA, got {sha!r}")
    fg_sha = doc.get("fg_sha256", "")
    if not isinstance(fg_sha, str) or not SHA256_RE.match(fg_sha):
        raise CeilingsSchemaError("invalid_fg_sha256", "fg_sha256 must be 64-hex SHA-256")
    topo = doc.get("topology_profile", "")
    if topo not in ALLOWED_TOPOLOGY_PROFILES:
        raise CeilingsSchemaError(
            "invalid_topology_profile",
            f"topology_profile {topo!r} not in {ALLOWED_TOPOLOGY_PROFILES}",
        )
    if not isinstance(doc.get("non_claim"), str) or not doc["non_claim"].strip():
        raise CeilingsSchemaError("missing_non_claim", "non_claim text is required")

    accounts = doc.get("accounts")
    if not isinstance(accounts, dict) or len(accounts) < 2:
        raise CeilingsSchemaError("insufficient_accounts", "at least 2 synthetic accounts required")
    for acct_id, entry in accounts.items():
        if not SYNTHETIC_ACCOUNT_RE.match(str(acct_id)):
            raise CeilingsSchemaError(
                "foreign_account_in_artifact",
                f"artifact account {acct_id!r} violates synthetic account prefix",
            )
        if not isinstance(entry, dict):
            raise CeilingsSchemaError("invalid_account_entry", f"account {acct_id!r} must be dict")
        paths = entry.get("paths")
        if not isinstance(paths, dict):
            raise CeilingsSchemaError("missing_paths", f"account {acct_id!r} missing paths")
        for pname in ALLOWED_PATHS:
            if pname not in paths:
                raise CeilingsSchemaError(
                    "missing_path_measurement", f"account {acct_id!r} missing path {pname!r}"
                )
            pm = paths[pname]
            for num_key in ("sustained_accepted_per_min", "p50_ms", "p99_ms"):
                val = pm.get(num_key)
                if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                    raise CeilingsSchemaError(
                        "invalid_path_metric",
                        f"account {acct_id!r} path {pname!r} bad {num_key}: {val!r}",
                    )
            if "refusal_onset_per_min" not in pm or "throttle_onset_per_min" not in pm:
                raise CeilingsSchemaError(
                    "missing_onset_fields",
                    f"account {acct_id!r} path {pname!r} must declare refusal_onset_per_min and throttle_onset_per_min",
                )

    listeners = doc.get("listeners")
    if not isinstance(listeners, dict) or not listeners:
        raise CeilingsSchemaError("missing_listeners", "per-listener ceilings summary required")
    for lid, lentry in listeners.items():
        if not isinstance(lentry, dict):
            raise CeilingsSchemaError("invalid_listener", f"listener {lid!r} must be dict")
        val = lentry.get("sustained_accepted_per_min")
        if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
            raise CeilingsSchemaError("invalid_listener_rate", f"listener {lid!r} bad rate")

    iso = doc.get("isolation")
    if not isinstance(iso, dict):
        raise CeilingsSchemaError("missing_isolation", "isolation comparison block required")
    for req_key in (
        "victim_account",
        "neighbor_account",
        "aa_pass_1_p99_ms",
        "aa_pass_2_p99_ms",
        "aa_noise_band_ms",
        "neighbor_under_load_p99_ms",
        "within_aa_noise_band",
    ):
        if req_key not in iso:
            raise CeilingsSchemaError("missing_isolation_field", f"isolation missing {req_key!r}")
    if not isinstance(iso["within_aa_noise_band"], bool):
        raise CeilingsSchemaError("invalid_isolation_bool", "within_aa_noise_band must be bool")

    serialized = json.dumps(doc, sort_keys=True)
    for forbidden in ("Authorization:", "Bearer ", "ghp_", "github_pat_"):
        if forbidden in serialized:
            raise CeilingsSchemaError(
                "credential_leak_in_artifact", f"forbidden credential marker {forbidden!r} found"
            )


# ============================================================================
# Local streaming HTTP reverse proxy for staging-topology ingress separation
# ============================================================================


class StagingIngressProxy:
    """Real loopback HTTP reverse proxy fronting `fg supervise` listeners so
    staging runs measure ingress proxy overhead separately from direct listener
    cost without mocking `fg`."""

    def __init__(self, route_to_upstream: dict[str, tuple[str, int]]) -> None:
        self._routes = dict(route_to_upstream)
        self._lock = threading.Lock()
        self.forwarded_requests = 0
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _forward(self) -> None:
                path_only = urlsplit(self.path).path
                upstream = None
                for prefix, dest in proxy._routes.items():
                    if path_only == prefix or path_only.startswith(prefix + "/"):
                        upstream = dest
                        break
                if upstream is None:
                    body = b"staging ingress proxy: route not found\n"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                content_length = self.headers.get("Content-Length")
                transfer_enc = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in transfer_enc:
                    req_body = self._read_chunked()
                elif content_length is not None and content_length.isdigit():
                    req_body = self.rfile.read(int(content_length))
                else:
                    req_body = b""

                fwd_headers: dict[str, str] = {"Connection": "close"}
                for hk, hv in self.headers.items():
                    low = hk.lower()
                    if low in ("host", "connection", "transfer-encoding", "content-length"):
                        continue
                    fwd_headers[hk] = hv
                if req_body or self.command in ("POST", "PUT"):
                    fwd_headers["Content-Length"] = str(len(req_body))
                fwd_headers["X-FrankenGit-Staging-Ingress"] = "loopback-proxy-v1"

                conn = http.client.HTTPConnection(upstream[0], upstream[1], timeout=60.0)
                try:
                    conn.request(self.command, self.path, body=req_body, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    with proxy._lock:
                        proxy.forwarded_requests += 1
                    self.send_response(resp.status, resp.reason)
                    for rk, rv in resp.getheaders():
                        low = rk.lower()
                        if low in ("connection", "transfer-encoding", "content-length"):
                            continue
                        self.send_header(rk, rv)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if resp_body:
                        self.wfile.write(resp_body)
                except Exception:
                    body = b"staging ingress proxy: upstream unavailable\n"
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                finally:
                    conn.close()

            def _read_chunked(self) -> bytes:
                chunks: list[bytes] = []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    size_str = line.split(b";", 1)[0].strip()
                    size = int(size_str, 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline()
                            if trailer in (b"\r\n", b"\n", b""):
                                break
                        break
                    chunks.append(self.rfile.read(size))
                    _ = self.rfile.read(2)  # trailing CRLF
                return b"".join(chunks)

            def do_GET(self) -> None:  # noqa: N802
                self._forward()

            def do_POST(self) -> None:  # noqa: N802
                self._forward()

            def do_HEAD(self) -> None:  # noqa: N802
                self._forward()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


# ============================================================================
# Real `fg supervise run` staging launcher + benchmark driver
# ============================================================================


def _hex16(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()[:32]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _run_fg(fg_bin: Path, args: list[str], timeout: int = 120) -> str:
    proc = subprocess.run(
        [str(fg_bin), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"fg {' '.join(args[:2])} failed ({proc.returncode}): {proc.stderr.strip()[:400]}"
        )
    return proc.stdout


def _create_seeded_synthetic_repo(
    fg_bin: Path,
    accounts_root: Path,
    account_id: str,
    repo_slug: str,
    seed_bare: Path,
) -> dict[str, Any]:
    repo_dir = accounts_root / account_id / repo_slug
    storage = repo_dir / "storage"
    storage.mkdir(parents=True, exist_ok=True)
    os.chmod(storage, 0o700)

    tenant_hex = _hex16(f"zy8q55-t:{account_id}")
    repo_hex = _hex16(f"zy8q55-r:{account_id}:{repo_slug}")
    principal_hex = _hex16(f"zy8q55-p:{account_id}")

    _run_fg(fg_bin, ["init", str(storage), tenant_hex, repo_hex, "sha1"])
    _run_fg(
        fg_bin,
        [
            "import",
            str(storage),
            tenant_hex,
            repo_hex,
            principal_hex,
            f"zy8q55-seed-{account_id}-{repo_slug}",
            str(seed_bare),
        ],
    )
    header = _run_fg(
        fg_bin,
        [
            "serve-http",
            str(storage),
            tenant_hex,
            repo_hex,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ],
    ).strip()
    incarnation = header.split()[3]
    token = hashlib.sha256(f"zy8q55-tok:{account_id}:{repo_slug}".encode("utf-8")).hexdigest()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    creds_path = repo_dir / "credentials"
    pw._write_private_file(creds_path, f"{header}\n{token_hash} {principal_hex} read,receive,outcomes-read\n")

    return {
        "account_synthetic_id": account_id,
        "repo_slug": repo_slug,
        "route_path": f"/{account_id}/{repo_slug}.git",
        "storage": storage,
        "tenant_id": tenant_hex,
        "repository_id": repo_hex,
        "incarnation": incarnation,
        "creds_path": creds_path,
        "token": token,
    }


class LiveSupervisor:
    """Managed real `fg supervise run` process placing synthetic accounts onto
    dedicated `fg serve-http` listeners."""

    def __init__(
        self,
        fg_bin: Path,
        work_dir: Path,
        account_ids: Sequence[str],
        repos: Sequence[dict[str, Any]],
    ) -> None:
        self.work_dir = work_dir
        self.work_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.work_dir, 0o700)
        self.state_dir = work_dir / "state"
        self.dispatch_file = work_dir / "dispatch.json"
        self.spec_file = work_dir / "placement.spec"
        self.stop_file = work_dir / "supervisor.stop"
        self.reconcile_file = work_dir / "supervisor.reconcile"
        self.out_log = work_dir / "supervisor.out"
        self.err_log = work_dir / "supervisor.err"

        spec_lines = ["frankengit-hosted-placement-v1", "shared_max_routes 64"]
        for aid in account_ids:
            spec_lines.append(f"account {aid} dedicated 4 0 - 1024 -")
        for r in repos:
            spec_lines.append(
                f"repo {r['account_synthetic_id']} {r['route_path']} {r['storage']} "
                f"{r['tenant_id']} {r['repository_id']} {r['incarnation']} "
                f"{r['creds_path']} receive,outcomes -"
            )
        pw._write_private_file(self.spec_file, "\n".join(spec_lines) + "\n")

        self._out_fh = self.out_log.open("w", encoding="utf-8")
        self._err_fh = self.err_log.open("w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [
                str(fg_bin),
                "supervise",
                "run",
                "--spec",
                str(self.spec_file),
                "--state-dir",
                str(self.state_dir),
                "--dispatch-file",
                str(self.dispatch_file),
                "--stop-file",
                str(self.stop_file),
                "--reconcile-file",
                str(self.reconcile_file),
                "--update-mode",
                "reload",
                "--poll-ms",
                "20",
            ],
            stdin=subprocess.DEVNULL,
            stdout=self._out_fh,
            stderr=self._err_fh,
        )
        deadline = time.monotonic() + 60.0
        ready = False
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err_txt = self.err_log.read_text(encoding="utf-8", errors="replace")
                self._close_handles()
                raise RuntimeError(f"fg supervise exited early ({self.proc.returncode}): {err_txt[:500]}")
            if self.out_log.exists() and '"type":"supervisor_ready"' in self.out_log.read_text(
                encoding="utf-8", errors="replace"
            ):
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            self.stop_and_drain()
            raise RuntimeError("fg supervise readiness timeout")
        self.dispatch = json.loads(self.dispatch_file.read_text(encoding="utf-8"))

    def _close_handles(self) -> None:
        try:
            self._out_fh.close()
        except Exception:
            pass
        try:
            self._err_fh.close()
        except Exception:
            pass

    def stop_and_drain(self) -> bool:
        drained = False
        try:
            if self.proc.poll() is None:
                pw._write_private_file(self.stop_file, "stop\n")
                try:
                    rc = self.proc.wait(timeout=30)
                    drained = rc == 0
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
                    drained = False
            else:
                drained = self.proc.returncode == 0
        finally:
            self._close_handles()
        return drained


def _adapt_log_record(
    raw_rec: dict[str, Any],
    *,
    sha: str,
    account_synthetic_id: str,
    listener_id: str,
    path_kind: str,
    secrets: Sequence[str],
) -> dict[str, Any]:
    cause = raw_rec.get("refusal_cause")
    if isinstance(cause, str):
        cause = pw.redact_secrets(cause, secrets)
    return {
        "schema": "frankengit.benchmark.evidence.v1",
        "schema_version": 1,
        "sha": sha,
        "account_synthetic_id": account_synthetic_id,
        "listener": listener_id,
        "path": path_kind,
        "step": int(raw_rec["step"]),
        "offered_per_min": float(raw_rec["offered_per_min"]),
        "accepted_per_min": float(raw_rec["accepted_per_min"]),
        "latency_ms": float(raw_rec["latency_ms"]),
        "outcome": str(raw_rec["outcome"]),
        "refusal_cause": cause,
        "http_status": raw_rec.get("http_status"),
        "bytes_out": int(raw_rec["bytes_out"]),
        "elapsed_ms": int(raw_rec["elapsed_ms"]),
    }


def _summarize_pass_for_ceilings(pass_res: dict[str, Any]) -> dict[str, Any]:
    tails_ns = pass_res["tails_ns"]
    p50_ms = round(int(tails_ns["p50_ns"]) / 1_000_000.0, 3)
    p99_ms = round(int(tails_ns["p99_ns"]) / 1_000_000.0, 3)
    return {
        "sustained_accepted_per_min": round(float(pass_res["sustained_accepted_per_min"]), 3),
        "p50_ms": p50_ms,
        "p99_ms": p99_ms,
        "refusal_onset_per_min": pass_res["refusal_onset_offered_per_min"],
        "throttle_onset_per_min": pass_res["throttle_onset_offered_per_min"],
        "samples_count": len(pass_res["samples"]),
        "oracle_ok": bool(pass_res["oracle"]["oracle_ok"]),
        "step_summaries": pass_res["step_summaries"],
    }


def run_hosted_staging_benchmark(
    *,
    fg_bin: Path,
    git_bin: str,
    repo_root: Path,
    work_dir: Path,
    out_ndjson: Path,
    ceilings_out: Path,
    agents: int = 2,
    steps: Sequence[float] = (20.0, 40.0),
    step_seconds: float = 5.0,
    neighbor_rate: float = 15.0,
    victim_saturation_rate: float = 120.0,
    isolation_seconds: float = 6.0,
    ingress_base_url: str | None = None,
) -> dict[str, Any]:
    sha = pw._resolve_git_sha(repo_root, git_bin)
    fg_sha256 = _sha256_file(fg_bin)
    trace = pw.extract_trace(repo_root, pw.DEFAULT_TRACE_RANGE, git_bin=git_bin)

    work_dir.mkdir(parents=True, exist_ok=True)
    seed_dir = work_dir / "seed-wt"
    pw._seed_source_repo(seed_dir, agents=max(agents, 2), ledger_lines=100, git_bin=git_bin)
    seed_bare = work_dir / "seed.git"
    subprocess.run(
        [git_bin, "clone", "--bare", str(seed_dir), str(seed_bare)],
        env=pw._git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )

    accounts_root = work_dir / "accounts"
    acct_ids = ("synth-acct-a", "synth-acct-b")
    # Give every measurement pass its own freshly seeded synthetic repository on
    # the account's dedicated listener so prior passes' agent branches never
    # cause spurious non-fast-forward contamination.
    repo_specs = [
        ("synth-acct-a", "direct"),
        ("synth-acct-a", "ingress"),
        ("synth-acct-a", "iso-victim"),
        ("synth-acct-b", "direct"),
        ("synth-acct-b", "ingress"),
        ("synth-acct-b", "aa-1"),
        ("synth-acct-b", "aa-2"),
        ("synth-acct-b", "iso-neighbor"),
    ]
    repos_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    all_repos: list[dict[str, Any]] = []
    for aid, slug in repo_specs:
        r = _create_seeded_synthetic_repo(fg_bin, accounts_root, aid, slug, seed_bare)
        repos_by_key[(aid, slug)] = r
        all_repos.append(r)
    secrets = [r["token"] for r in all_repos]

    sup = LiveSupervisor(fg_bin, work_dir / "supervisor", acct_ids, all_repos)
    proxy: StagingIngressProxy | None = None
    ndjson_rows: list[dict[str, Any]] = []
    ndjson_lock = threading.Lock()
    try:
        route_upstreams: dict[str, tuple[str, int]] = {}
        synth_targets: list[SyntheticTarget] = []
        listener_by_route: dict[str, str] = {}
        direct_url_by_route: dict[str, str] = {}

        for r in all_repos:
            rinfo = sup.dispatch["routes"][r["route_path"]]
            base_url = str(rinfo["url"]).rstrip("/")
            parsed = urlsplit(base_url)
            full_direct_url = (
                base_url if parsed.path == r["route_path"] else f"{base_url}{r['route_path']}"
            )
            lid = str(rinfo.get("listener_id", f"acct-{r['account_synthetic_id']}"))
            listener_by_route[r["route_path"]] = lid
            direct_url_by_route[r["route_path"]] = full_direct_url
            route_upstreams[r["route_path"]] = (parsed.hostname or "127.0.0.1", int(parsed.port or 80))
            synth_targets.append(
                SyntheticTarget(
                    account_synthetic_id=r["account_synthetic_id"],
                    tenant_id=r["tenant_id"],
                    repository_id=r["repository_id"],
                    route_path=r["route_path"],
                    listener_id=lid,
                )
            )

        guard = SyntheticSetGuard(synth_targets)

        if ingress_base_url:
            topology_profile = "hosted_production_ingress"
            ingress_root = ingress_base_url.rstrip("/")
        else:
            topology_profile = "staging_loopback_proxy"
            proxy = StagingIngressProxy(route_upstreams)
            ingress_root = proxy.base_url

        accounts_summary: dict[str, Any] = {}
        listeners_summary: dict[str, Any] = {}

        # 1. Measure BOTH paths (direct and ingress) per synthetic account on clean repos.
        for aid in acct_ids:
            r_direct = repos_by_key[(aid, "direct")]
            r_ingress = repos_by_key[(aid, "ingress")]
            lid = listener_by_route[r_direct["route_path"]]
            path_results: dict[str, Any] = {}

            for path_kind, r_obj, url in (
                ("direct", r_direct, direct_url_by_route[r_direct["route_path"]]),
                ("ingress", r_ingress, f"{ingress_root}{r_ingress['route_path']}"),
            ):
                guard.assert_allowed(
                    account_synthetic_id=aid,
                    tenant_id=r_obj["tenant_id"],
                    repository_id=r_obj["repository_id"],
                    target_url=url,
                )

                def _sink(rec: dict[str, Any], *, _aid: str = aid, _lid: str = lid, _pk: str = path_kind) -> None:
                    adapted = _adapt_log_record(
                        rec,
                        sha=sha,
                        account_synthetic_id=_aid,
                        listener_id=_lid,
                        path_kind=_pk,
                        secrets=secrets,
                    )
                    with ndjson_lock:
                        ndjson_rows.append(adapted)

                p_res = pw.run_pass(
                    variant=f"{aid}_{path_kind}",
                    sha=sha,
                    target_url=url,
                    token=r_obj["token"],
                    work_dir=work_dir / f"pass-{aid}-{path_kind}",
                    agents=agents,
                    steps=steps,
                    step_seconds=step_seconds,
                    main_every=3,
                    max_retries=2,
                    trace=trace,
                    stop_on_throttle=False,
                    git_bin=git_bin,
                    log_sink=_sink,
                )
                path_results[path_kind] = _summarize_pass_for_ceilings(p_res)

            accounts_summary[aid] = {
                "listener": lid,
                "paths": path_results,
            }
            listeners_summary[lid] = {
                "account_synthetic_id": aid,
                "sustained_accepted_per_min": path_results["direct"]["sustained_accepted_per_min"],
                "ingress_sustained_accepted_per_min": path_results["ingress"]["sustained_accepted_per_min"],
            }

        # 2. A-A control on neighbor (`synth-acct-b`) at fixed moderate rate (two clean repos).
        v_id = "synth-acct-a"
        n_id = "synth-acct-b"
        aa_p99s: list[float] = []
        aa_accepted_counts: list[int] = []
        for idx, slug in ((1, "aa-1"), (2, "aa-2")):
            r_aa = repos_by_key[(n_id, slug)]
            aa_url = f"{ingress_root}{r_aa['route_path']}"
            guard.assert_allowed(
                account_synthetic_id=n_id,
                tenant_id=r_aa["tenant_id"],
                repository_id=r_aa["repository_id"],
                target_url=aa_url,
            )
            aa_res = pw.run_pass(
                variant=f"aa_neighbor_{idx}",
                sha=sha,
                target_url=aa_url,
                token=r_aa["token"],
                work_dir=work_dir / f"aa-neighbor-{idx}",
                agents=1,
                steps=(neighbor_rate,),
                step_seconds=isolation_seconds,
                main_every=4,
                max_retries=2,
                trace=trace,
                stop_on_throttle=False,
                git_bin=git_bin,
            )
            aa_p99s.append(round(int(aa_res["tails_ns"]["p99_ns"]) / 1_000_000.0, 3))
            aa_accepted_counts.append(
                sum(1 for s in aa_res["samples"] if s["outcome"] == "accepted")
            )

        aa_noise_band_ms = round(abs(aa_p99s[0] - aa_p99s[1]), 3)
        aa_upper_bound_ms = round(max(aa_p99s) + aa_noise_band_ms, 3)

        # 3. Isolation run: drive `synth-acct-a` past saturation while `synth-acct-b`
        #    holds its exact moderate rate on fresh clean repos; record honestly either way!
        r_victim = repos_by_key[(v_id, "iso-victim")]
        r_neighbor = repos_by_key[(n_id, "iso-neighbor")]
        v_url = f"{ingress_root}{r_victim['route_path']}"
        n_url = f"{ingress_root}{r_neighbor['route_path']}"
        guard.assert_allowed(
            account_synthetic_id=v_id,
            tenant_id=r_victim["tenant_id"],
            repository_id=r_victim["repository_id"],
            target_url=v_url,
        )
        guard.assert_allowed(
            account_synthetic_id=n_id,
            tenant_id=r_neighbor["tenant_id"],
            repository_id=r_neighbor["repository_id"],
            target_url=n_url,
        )

        def _run_victim() -> dict[str, Any]:
            return pw.run_pass(
                variant="isolation_victim",
                sha=sha,
                target_url=v_url,
                token=r_victim["token"],
                work_dir=work_dir / "isolation-victim",
                agents=max(agents, 3),
                steps=(victim_saturation_rate,),
                step_seconds=isolation_seconds,
                main_every=2,
                max_retries=1,
                trace=trace,
                stop_on_throttle=False,
                git_bin=git_bin,
            )

        def _run_neighbor() -> dict[str, Any]:
            return pw.run_pass(
                variant="isolation_neighbor",
                sha=sha,
                target_url=n_url,
                token=r_neighbor["token"],
                work_dir=work_dir / "isolation-neighbor",
                agents=1,
                steps=(neighbor_rate,),
                step_seconds=isolation_seconds,
                main_every=4,
                max_retries=2,
                trace=trace,
                stop_on_throttle=False,
                git_bin=git_bin,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fv = pool.submit(_run_victim)
            fn = pool.submit(_run_neighbor)
            iso_victim_res = fv.result()
            iso_neighbor_res = fn.result()

        neighbor_iso_p99_ms = round(int(iso_neighbor_res["tails_ns"]["p99_ns"]) / 1_000_000.0, 3)
        neighbor_accepted = sum(1 for s in iso_neighbor_res["samples"] if s["outcome"] == "accepted")
        victim_accepted = sum(1 for s in iso_victim_res["samples"] if s["outcome"] == "accepted")
        within_band = neighbor_iso_p99_ms <= aa_upper_bound_ms

        ceilings_doc: dict[str, Any] = {
            "schema": CEILINGS_SCHEMA,
            "schema_version": CEILINGS_SCHEMA_VERSION,
            "bead": "frankengit-epic-zy8q.55",
            "sha": sha,
            "fg_sha256": fg_sha256,
            "topology_profile": topology_profile,
            "synthetic_accounts": list(acct_ids),
            "staging_proxy_forwarded_requests": proxy.forwarded_requests if proxy else 0,
            "accounts": accounts_summary,
            "listeners": listeners_summary,
            "isolation": {
                "victim_account": v_id,
                "neighbor_account": n_id,
                "victim_offered_per_min": victim_saturation_rate,
                "neighbor_offered_per_min": neighbor_rate,
                "aa_pass_1_p99_ms": aa_p99s[0],
                "aa_pass_2_p99_ms": aa_p99s[1],
                "aa_pass_1_accepted": aa_accepted_counts[0],
                "aa_pass_2_accepted": aa_accepted_counts[1],
                "aa_noise_band_ms": aa_noise_band_ms,
                "aa_upper_bound_ms": aa_upper_bound_ms,
                "neighbor_under_load_p99_ms": neighbor_iso_p99_ms,
                "delta_vs_aa_max_ms": round(neighbor_iso_p99_ms - max(aa_p99s), 3),
                "within_aa_noise_band": within_band,
                "victim_samples": len(iso_victim_res["samples"]),
                "victim_accepted": victim_accepted,
                "neighbor_samples": len(iso_neighbor_res["samples"]),
                "neighbor_accepted": neighbor_accepted,
                "neighbor_oracle_ok": bool(iso_neighbor_res["oracle"]["oracle_ok"]),
                "victim_oracle_ok": bool(iso_victim_res["oracle"]["oracle_ok"]),
            },
            "non_claim": (
                "Measured against real fg supervise + fg serve-http listeners with synthetic "
                "accounts only. When topology_profile is staging_loopback_proxy, the ingress "
                "path traverses a real local HTTP reverse proxy on loopback rather than live "
                "Cloudflare Worker + Tunnel WAN ingress; production frankengit.com ceilings "
                "require an operator run with --ingress-base-url on production-class hardware "
                "using a release fg binary."
            ),
        }
    finally:
        if proxy is not None:
            proxy.close()
        sup_drained = sup.stop_and_drain()

    ceilings_doc["supervisor_drained"] = sup_drained
    validate_ceilings_artifact(ceilings_doc)

    out_ndjson.parent.mkdir(parents=True, exist_ok=True)
    ndjson_text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in ndjson_rows)
    ndjson_text = pw.redact_secrets(ndjson_text, secrets)
    out_ndjson.write_text(ndjson_text, encoding="utf-8")

    ceilings_out.parent.mkdir(parents=True, exist_ok=True)
    ceilings_out.write_text(json.dumps(ceilings_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return ceilings_doc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hosted serving-topology push throughput & account-isolation benchmark (frankengit-epic-zy8q.55)."
    )
    parser.add_argument("--fg", required=True, help="Path to executable fg binary.")
    parser.add_argument("--git", default="git", help="Path to stock git binary.")
    parser.add_argument("--out", required=True, help="Output NDJSON log path.")
    parser.add_argument("--ceilings-out", required=True, help="Output ceilings artifact JSON path.")
    parser.add_argument("--work-dir", default="", help="Optional empty working directory.")
    parser.add_argument("--agents", type=int, default=2)
    parser.add_argument("--steps", default="20,40")
    parser.add_argument("--step-seconds", type=float, default=5.0)
    parser.add_argument("--neighbor-rate", type=float, default=15.0)
    parser.add_argument("--victim-saturation-rate", type=float, default=120.0)
    parser.add_argument("--isolation-seconds", type=float, default=6.0)
    parser.add_argument("--ingress-base-url", default="")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    fg_bin = Path(args.fg).resolve()
    steps = pw._parse_steps(args.steps)
    ingress = args.ingress_base_url.strip() or None

    if args.work_dir:
        wdir = Path(args.work_dir).resolve()
        if wdir.exists() and any(wdir.iterdir()):
            raise RuntimeError(f"work-dir must be empty or absent: {wdir}")
        doc = run_hosted_staging_benchmark(
            fg_bin=fg_bin,
            git_bin=args.git,
            repo_root=repo_root,
            work_dir=wdir,
            out_ndjson=Path(args.out).resolve(),
            ceilings_out=Path(args.ceilings_out).resolve(),
            agents=args.agents,
            steps=steps,
            step_seconds=args.step_seconds,
            neighbor_rate=args.neighbor_rate,
            victim_saturation_rate=args.victim_saturation_rate,
            isolation_seconds=args.isolation_seconds,
            ingress_base_url=ingress,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="fg-zy8q55-") as tmp:
            doc = run_hosted_staging_benchmark(
                fg_bin=fg_bin,
                git_bin=args.git,
                repo_root=repo_root,
                work_dir=Path(tmp),
                out_ndjson=Path(args.out).resolve(),
                ceilings_out=Path(args.ceilings_out).resolve(),
                agents=args.agents,
                steps=steps,
                step_seconds=args.step_seconds,
                neighbor_rate=args.neighbor_rate,
                victim_saturation_rate=args.victim_saturation_rate,
                isolation_seconds=args.isolation_seconds,
                ingress_base_url=ingress,
            )

    if not doc.get("supervisor_drained"):
        sys.stderr.write("error: fg supervise did not drain cleanly\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
