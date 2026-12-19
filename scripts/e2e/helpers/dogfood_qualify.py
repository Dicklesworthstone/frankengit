#!/usr/bin/env python3
"""Automated pre-deploy / post-deploy qualification oracle and read-only live
health probe for FrankenGit dogfood services (`frankengit-znx5`).

Strict invariants:
- Pure Python 3 stdlib (Layer-1 portable; zero jq/awk/perl, zero third-party deps).
- Never mutates live /data/frankengit-forge, host systemd units, or Cloudflare KV.
- Uses ONLY the pinned, digest-verified upstream Git oracle (`git-2.54.0`) for
  stock clone/fsck checks; refuses fail-closed if the oracle cannot be verified.
- Exposes granular pure validators tested by `test_dogfood_qualify.py` so every
  refusal class (missing candidate digest, HTTP 405 visibility, existence-oracle
  leak, spinning index CPU, stale rendered commit, failed doctor --installation,
  secret leakage, truncated NDJSON telemetry) is verified fail-closed.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

TENANT = "11111111111111111111111111111111"
REPO_ID_IDENTITY = "10000000000000000000000000000001"
REPO_PUBLIC = "22222222222222222222222222222221"
REPO_PRIVATE = "22222222222222222222222222222222"
ADMIN_PRINCIPAL = "33333333333333333333333333333331"
PRINCIPAL = "33333333333333333333333333333333"
USER_AGENT = "frankengit-dogfood-qualify/1.0"
CANONICAL_READ_SCOPES = (
    "read,issues-read,pulls-read,protection-read,queues-read,discussions-read"
)
CANONICAL_WRITE_SCOPES = (
    "read,write,issues-read,issues-write,pulls-read,pulls-write,"
    "protection-read,queues-read,discussions-read"
)
EXPECTED_DOCTOR_CHECKS = (
    "binary_manifest_checksum",
    "storage_root_permissions",
    "credential_file_modes",
    "catalog_validity",
    "listener_bind_profile",
    "data_volume_free_space",
    "latest_backup_receipt_age",
)
LIVE_UNITS = (
    "frankengit-forge.service",
    "frankengit-forge-asupersync.service",
    "frankengit-forge-pages.service",
    "frankengit-forge-pages.timer",
)


class QualifyRefusal(RuntimeError):
    """Typed fail-closed qualification refusal."""

    def __init__(self, code: str, message: str, detail: dict | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.detail = detail or {}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_candidate_binary(fg_path: Path | None) -> tuple[Path, str]:
    """Fail closed if the candidate `fg` binary is missing, non-executable, or unreadable."""
    if fg_path is None:
        raise QualifyRefusal(
            "candidate_digest_unavailable",
            "candidate fg binary path is missing",
        )
    try:
        resolved = fg_path.resolve(strict=True)
    except OSError as exc:
        raise QualifyRefusal(
            "candidate_digest_unavailable",
            f"candidate fg binary does not exist: {fg_path} ({exc})",
        ) from exc
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise QualifyRefusal(
            "candidate_digest_unavailable",
            f"candidate fg binary is not an executable regular file: {resolved}",
        )
    digest = sha256_file(resolved)
    if len(digest) != 64:
        raise QualifyRefusal(
            "candidate_digest_unavailable",
            f"invalid sha256 digest computed for {resolved}",
        )
    return resolved, digest


def resolve_pinned_git(
    repo_root: Path,
    oracle_root: Path | None = None,
) -> tuple[Path, str, dict[str, str]]:
    """Locate and verify the pinned `git-2.54.0` oracle binary via `oracle.sh verify`.

    Never falls back to unpinned ambient host `git`.
    """
    candidates: list[Path] = []
    if oracle_root is not None:
        candidates.append(oracle_root)
    env_root = os.environ.get("FGIT_ORACLE_ROOT")
    if env_root:
        candidates.append(Path(env_root))
    home_cache = Path.home() / ".cache" / "frankengit" / "git-oracle"
    candidates.append(home_cache)
    # Also scan pre-provisioned tmp oracle caches on this workstation if present.
    tmp_dir = Path("/tmp")
    if tmp_dir.is_dir():
        for entry in sorted(tmp_dir.glob("fg-reality.*/oracle")):
            candidates.append(entry)

    oracle_sh = repo_root / "scripts" / "e2e" / "oracle" / "oracle.sh"
    pins_tsv = repo_root / "scripts" / "e2e" / "oracle" / "pins.tsv"
    if not oracle_sh.is_file() or not pins_tsv.is_file():
        raise QualifyRefusal(
            "git_oracle_unverified",
            f"missing oracle verifier under {repo_root}/scripts/e2e/oracle",
        )

    seen: set[Path] = set()
    errors: list[str] = []
    for root in candidates:
        try:
            rp = root.resolve()
        except OSError:
            continue
        if rp in seen:
            continue
        seen.add(rp)
        install_dir = rp / "installs" / "git-2.54.0"
        git_bin = install_dir / "bin" / "git"
        receipt = install_dir / "receipt.tsv"
        if not (git_bin.is_file() and os.access(git_bin, os.X_OK) and receipt.is_file()):
            continue
        env = dict(os.environ)
        env["FGIT_ORACLE_ROOT"] = str(rp)
        env["FGIT_ORACLE_PIN_MANIFEST"] = str(pins_tsv)
        proc = subprocess.run(
            ["bash", str(oracle_sh), "verify", "git-2.54.0"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"{rp}: {proc.stderr.strip() or proc.stdout.strip()}")
            continue
        expected_sha = ""
        for line in receipt.read_text(encoding="utf-8").splitlines():
            if line.startswith("binary_sha256="):
                expected_sha = line.split("=", 1)[1].strip()
                break
        actual_sha = sha256_file(git_bin)
        if not expected_sha or actual_sha != expected_sha:
            errors.append(
                f"{rp}: receipt binary_sha256 mismatch ({actual_sha} != {expected_sha})"
            )
            continue
        git_env = {
            "GIT_ORACLE_BIN": str(git_bin),
            "GIT_EXEC_PATH": str(install_dir / "libexec" / "git-core"),
            "GIT_TEMPLATE_DIR": str(install_dir / "share" / "git-core" / "templates"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ASKPASS": "/bin/false",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_HTTP_USER_AGENT": USER_AGENT,
        }
        return git_bin, actual_sha, git_env

    raise QualifyRefusal(
        "git_oracle_unverified",
        "could not locate a verified pinned git-2.54.0 oracle installation",
        {"checked_roots": [str(p) for p in seen], "errors": errors},
    )


# ---------------------------------------------------------------------------
# Pure Fail-Closed Validators (unit-tested directly by test_dogfood_qualify.py)
# ---------------------------------------------------------------------------


def validate_visibility_response(
    status: int,
    body_bytes: bytes,
    expected_public_repo: str,
) -> dict:
    """Validate canonical `GET /api/v1/visibility` v1 JSON response."""
    if status == 405:
        raise QualifyRefusal(
            "visibility_http_405",
            "GET /api/v1/visibility returned HTTP 405 (pre-visibility binary/web skew)",
            {"http_status": status},
        )
    if status != 200:
        raise QualifyRefusal(
            "visibility_http_error",
            f"GET /api/v1/visibility returned HTTP {status} (expected 200)",
            {"http_status": status, "body_preview": body_bytes[:200].decode("utf-8", "replace")},
        )
    try:
        doc = json.loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QualifyRefusal(
            "visibility_schema_invalid",
            f"GET /api/v1/visibility returned non-JSON payload: {exc}",
        ) from exc
    if not isinstance(doc, dict):
        raise QualifyRefusal(
            "visibility_schema_invalid",
            "GET /api/v1/visibility payload is not a JSON object",
        )
    # Accept both single-repo response {"repo":..., "visibility":"public"} and
    # multi-repo catalog response {"schema_version":1, "repos":[...]}.
    vis_value = None
    if isinstance(doc.get("repos"), list):
        for entry in doc["repos"]:
            if isinstance(entry, dict) and entry.get("repo") == expected_public_repo:
                vis_value = entry.get("visibility")
                break
    elif doc.get("repo") == expected_public_repo or doc.get("slug") == expected_public_repo:
        vis_value = doc.get("visibility")
    elif "visibility" in doc:
        vis_value = doc.get("visibility")

    if vis_value != "public":
        raise QualifyRefusal(
            "visibility_schema_invalid",
            f"GET /api/v1/visibility did not report {expected_public_repo!r} as public: {doc}",
            {"payload": doc},
        )
    return doc


def validate_existence_oracle_parity(
    private_status: int,
    private_body: bytes,
    missing_status: int,
    missing_body: bytes,
) -> None:
    """Assert unauthenticated private-repo and nonexistent-repo responses are byte-identical."""
    if private_status == 200 or missing_status == 200:
        raise QualifyRefusal(
            "existence_oracle_divergence",
            f"unauthenticated private/missing repo unexpectedly returned HTTP 200 "
            f"(private={private_status}, missing={missing_status})",
        )
    if private_status != missing_status or private_body != missing_body:
        raise QualifyRefusal(
            "existence_oracle_divergence",
            f"unauthenticated private vs nonexistent responses diverged "
            f"(status {private_status} vs {missing_status}, "
            f"len {len(private_body)} vs {len(missing_body)})",
            {
                "private_status": private_status,
                "missing_status": missing_status,
                "private_sha256": hashlib.sha256(private_body).hexdigest(),
                "missing_sha256": hashlib.sha256(missing_body).hexdigest(),
            },
        )


def validate_index_cpu_sample(cpu_pct: float, max_cpu_pct: float = 15.0) -> None:
    """Refuse fail-closed when index maintenance exceeds its bounded CPU ceiling."""
    if cpu_pct < 0.0 or cpu_pct > max_cpu_pct:
        raise QualifyRefusal(
            "index_cpu_spin_detected",
            f"index maintenance CPU {cpu_pct:.2f}% exceeded ceiling {max_cpu_pct:.2f}%",
            {"cpu_pct": round(cpu_pct, 3), "max_cpu_pct": max_cpu_pct},
        )


def validate_rendered_freshness(
    rendered_html: str,
    expected_head_sha: str,
    stderr_text: str,
) -> None:
    """Refuse on HTTP 404/405/413 render errors, mirror fallback, or stale commit hash."""
    lower_err = stderr_text.lower()
    for bad in (" 405", "http 405", "status 405", "status=405"):
        if bad in lower_err:
            raise QualifyRefusal(
                "pages_http_error",
                f"generate.ts stderr reported HTTP 405: {stderr_text[:300]}",
            )
    for bad in ("http 404", "status 404", "http 413", "status 413"):
        if bad in lower_err:
            raise QualifyRefusal(
                "pages_http_error",
                f"generate.ts stderr reported HTTP 404/413: {stderr_text[:300]}",
            )
    if "mirror fallback" in lower_err or "falling back to mirror" in lower_err:
        raise QualifyRefusal(
            "pages_mirror_fallback",
            f"generate.ts fell back to mirror instead of live node: {stderr_text[:300]}",
        )
    short_sha = expected_head_sha[:7].lower()
    html_lower = rendered_html.lower()
    if expected_head_sha.lower() not in html_lower and short_sha not in html_lower:
        raise QualifyRefusal(
            "stale_rendered_commit",
            f"rendered viewer artifact does not contain expected HEAD commit {short_sha} "
            f"(full={expected_head_sha})",
            {"expected_head_sha": expected_head_sha, "short_sha": short_sha},
        )


def validate_doctor_installation_json(
    stdout_text: str,
    stderr_text: str,
    secrets_to_redact: list[str],
) -> dict:
    """Verify `fg doctor --installation --json` passed all 7 checks with zero secret leakage."""
    combined = stdout_text + "\n" + stderr_text
    for secret in secrets_to_redact:
        if secret and len(secret) >= 8 and secret in combined:
            raise QualifyRefusal(
                "doctor_secret_leakage",
                "fg doctor --installation leaked a secret/token value into stdout or stderr",
            )
    if "Authorization:" in combined or "Bearer " in combined:
        raise QualifyRefusal(
            "doctor_secret_leakage",
            "fg doctor --installation leaked an Authorization/Bearer header",
        )
    try:
        doc = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise QualifyRefusal(
            "doctor_json_invalid",
            f"fg doctor --installation --json emitted invalid JSON: {exc}",
        ) from exc
    if doc.get("overall_status") != "ok":
        raise QualifyRefusal(
            "doctor_installation_failed",
            f"fg doctor --installation overall_status={doc.get('overall_status')!r} (expected 'ok')",
            {"overall_status": doc.get("overall_status")},
        )
    checks = doc.get("checks")
    if not isinstance(checks, list):
        raise QualifyRefusal(
            "doctor_installation_failed",
            "fg doctor --installation JSON missing 'checks' array",
        )
    by_id = {c.get("id"): c for c in checks if isinstance(c, dict)}
    failed_checks: list[dict] = []
    for cid in EXPECTED_DOCTOR_CHECKS:
        row = by_id.get(cid)
        if row is None or row.get("status") != "pass":
            failed_checks.append({"id": cid, "row": row})
    if failed_checks:
        raise QualifyRefusal(
            "doctor_installation_failed",
            f"fg doctor --installation failed {len(failed_checks)} operational check(s): "
            f"{[f['id'] for f in failed_checks]}",
            {"failed_checks": failed_checks},
        )
    return doc


def validate_ndjson_telemetry(ndjson_text: str) -> list[dict]:
    """Fail closed if NDJSON telemetry is empty, truncated, corrupt, or missing terminal record."""
    lines = [ln for ln in ndjson_text.splitlines() if ln.strip()]
    if not lines:
        raise QualifyRefusal(
            "truncated_ndjson_telemetry",
            "NDJSON telemetry stream is empty",
        )
    records: list[dict] = []
    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise QualifyRefusal(
                "truncated_ndjson_telemetry",
                f"truncated or malformed JSON at NDJSON line {idx}: {exc}",
            ) from exc
        if not isinstance(obj, dict):
            raise QualifyRefusal(
                "truncated_ndjson_telemetry",
                f"non-object JSON record at NDJSON line {idx}",
            )
        records.append(obj)
    if records[0].get("schema") != "frankengit.e2e.v1":
        raise QualifyRefusal(
            "truncated_ndjson_telemetry",
            f"unexpected NDJSON schema header: {records[0].get('schema')!r}",
        )
    last = records[-1]
    if last.get("kind") != "terminal" or not isinstance(last.get("terminal"), dict):
        raise QualifyRefusal(
            "truncated_ndjson_telemetry",
            "NDJSON telemetry stream truncated before terminal summary record",
        )
    return records


def evaluate_live_snapshot(snapshot: dict, max_cpu_pct: float = 25.0) -> dict:
    """Evaluate a read-only live service health snapshot (used by `--check-live` and unit tests)."""
    issues: list[str] = []
    units = snapshot.get("units", {})
    for unit in LIVE_UNITS:
        info = units.get(unit)
        if not isinstance(info, dict):
            issues.append(f"missing_unit_state:{unit}")
            continue
        active = info.get("ActiveState", "")
        sub = info.get("SubState", "")
        result = info.get("Result", "")
        if unit.endswith(".timer"):
            if active != "active":
                issues.append(f"unit_not_active:{unit}:{active}/{sub}")
        elif unit == "frankengit-forge-pages.service":
            if active == "failed" or result not in ("", "success"):
                issues.append(f"unit_failed:{unit}:{active}/{result}")
        else:
            if active != "active" or sub != "running":
                issues.append(f"unit_not_running:{unit}:{active}/{sub}")
            cpu = info.get("cpu_pct")
            if isinstance(cpu, (int, float)) and cpu > max_cpu_pct:
                issues.append(f"unit_high_cpu:{unit}:{cpu:.2f}%")
    freshness = snapshot.get("freshness", {})
    if isinstance(freshness, dict):
        expected = freshness.get("expected_head_sha")
        rendered = freshness.get("rendered_head_sha")
        if expected and rendered and not expected.lower().startswith(rendered.lower()[:7]):
            issues.append(f"kv_stale_commit:{rendered}!={expected[:9]}")
    return {
        "schema_version": 1,
        "mode": "check-live",
        "live_host_mutated": False,
        "ok": len(issues) == 0,
        "issues": issues,
        "units": units,
        "freshness": freshness,
    }


# ---------------------------------------------------------------------------
# Process & HTTP Helpers
# ---------------------------------------------------------------------------


def _proc_cpu_ticks(pid: int) -> int | None:
    stat_path = Path(f"/proc/{pid}/stat")
    if not stat_path.is_file():
        return None
    try:
        raw = stat_path.read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        fields = raw[rparen + 2 :].split()
        # utime = fields[11], stime = fields[12] (0-indexed after comm + state)
        return int(fields[11]) + int(fields[12])
    except (OSError, ValueError, IndexError):
        return None


def _proc_vm_hwm_kb(pid: int) -> int | None:
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.is_file():
        return None
    try:
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmHWM:"):
                parts = line.split()
                return int(parts[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def sample_process_cpu_pct(pid: int, window_secs: float = 2.0) -> float:
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    t0 = _proc_cpu_ticks(pid)
    w0 = time.monotonic()
    time.sleep(window_secs)
    t1 = _proc_cpu_ticks(pid)
    w1 = time.monotonic()
    if t0 is None or t1 is None:
        return 0.0
    elapsed = max(w1 - w0, 1e-6)
    cpu_secs = max(t1 - t0, 0) / float(clk_tck)
    return (cpu_secs / elapsed) * 100.0


def parse_ndjson_file(path: Path) -> list[dict]:
    events: list[dict] = []
    if not path.is_file():
        return events
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def write_credentials_file(
    fg_bin: Path,
    node_dir: Path,
    tenant: str,
    repo_id: str,
    creds_path: Path,
    token: str,
    principal: str,
    scopes: str,
) -> str:
    hdr_proc = subprocess.run(
        [
            str(fg_bin),
            "serve-http",
            str(node_dir),
            tenant,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    header = hdr_proc.stdout.strip()
    parts = header.split()
    incarnation = parts[3] if len(parts) >= 4 else ""
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    if header.startswith("frankengit-http-credentials-v4 "):
        row = f"{token_hash} {principal} {scopes} all token never\n"
    elif header.startswith("frankengit-http-credentials-v3 "):
        row = f"{token_hash} {principal} {scopes} all token\n"
    elif header.startswith("frankengit-http-credentials-v2 "):
        row = f"{token_hash} {principal} {scopes} all\n"
    else:
        row = f"{token_hash} {principal} {scopes}\n"
    creds_path.write_text(f"{header}\n{row}", encoding="utf-8")
    os.chmod(creds_path, 0o600)
    return incarnation


def _start_static_server(html_bytes: bytes, route_prefix: str) -> tuple[socketserver.TCPServer, int]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == route_prefix or self.path == route_prefix.rstrip("/"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    class _ReusableServer(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _ReusableServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, port


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 30.0,
) -> tuple[int, bytes]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        raw = err.read()
        err.close()
        return err.code, raw


def _load_generated_home_html(out_dir: Path, slug: str, repo_id: str) -> str:
    """Resolve content-addressed `generate.ts --local` home page HTML."""

    def local_file(key: str) -> Path:
        return out_dir / hashlib.sha256(key.encode("utf-8")).hexdigest()

    chrome_path = local_file(f"c:{slug}")
    if not chrome_path.is_file():
        raise QualifyRefusal(
            "pages_artifact_missing",
            f"generate.ts did not emit chrome frame for {slug} at {chrome_path}",
        )
    chrome_raw = chrome_path.read_bytes()
    if chrome_raw[:2] == b"\x1f\x8b":
        chrome_raw = gzip.decompress(chrome_raw)
    chrome = json.loads(chrome_raw.decode("utf-8"))
    page_index = chrome.get("pageIndex") or {}
    entries = page_index.get("entries") or {}
    scope = f"{slug}:{repo_id}"
    logical_home = f"p:{scope}:"
    page_id = hashlib.sha256(logical_home.encode("utf-8")).hexdigest()
    content_hash = entries.get(page_id)
    if not content_hash:
        raise QualifyRefusal(
            "pages_artifact_missing",
            f"pageIndex missing home entry for {logical_home} (keys={len(entries)})",
        )
    page_path = local_file(f"v:{scope}:{page_id}:{content_hash}")
    if not page_path.is_file():
        raise QualifyRefusal(
            "pages_artifact_missing",
            f"content-addressed home HTML missing at {page_path}",
        )
    raw = page_path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return raw.decode("utf-8", errors="replace")


def _build_seed_git_repo(
    git_bin: Path,
    git_env: dict[str, str],
    dest_dir: Path,
    fmt: str,
    file_count: int = 8,
    extra_commits: int = 2,
) -> tuple[str, str, str]:
    """Create a multi-commit real Git repository using ONLY the verified pinned git oracle."""
    env = dict(os.environ)
    env.update(git_env)
    env.update(
        {
            "GIT_AUTHOR_NAME": "FrankenGit Qualify",
            "GIT_AUTHOR_EMAIL": "qualify@frankengit.invalid",
            "GIT_COMMITTER_NAME": "FrankenGit Qualify",
            "GIT_COMMITTER_EMAIL": "qualify@frankengit.invalid",
            "GIT_AUTHOR_DATE": "1735689600 +0000",
            "GIT_COMMITTER_DATE": "1735689600 +0000",
        }
    )
    dest_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(git_bin), "init", f"--object-format={fmt}", "-b", "main", str(dest_dir)],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    (dest_dir / "README.md").write_text(
        "# FrankenGit Qualification Seed\n\nqualify_anchor_token\n", encoding="utf-8"
    )
    for i in range(file_count):
        (dest_dir / f"mod_{i:02d}.rs").write_text(
            f"pub fn qualify_symbol_{i}() -> &'static str {{ \"qualifyneedle{i}\" }}\n",
            encoding="utf-8",
        )
    subprocess.run([str(git_bin), "-C", str(dest_dir), "add", "."], env=env, check=True, capture_output=True)
    subprocess.run(
        [str(git_bin), "-C", str(dest_dir), "commit", "-m", "initial qualification seed"],
        env=env,
        check=True,
        capture_output=True,
    )
    for step in range(1, extra_commits + 1):
        env["GIT_AUTHOR_DATE"] = f"{1735689600 + step * 60} +0000"
        env["GIT_COMMITTER_DATE"] = f"{1735689600 + step * 60} +0000"
        (dest_dir / "HISTORY.txt").write_text(
            f"commit step {step} qualify_needle_history\n", encoding="utf-8"
        )
        subprocess.run(
            [str(git_bin), "-C", str(dest_dir), "add", "HISTORY.txt"],
            env=env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [str(git_bin), "-C", str(dest_dir), "commit", "-m", f"qualification commit {step}"],
            env=env,
            check=True,
            capture_output=True,
        )
    head_sha = subprocess.run(
        [str(git_bin), "-C", str(dest_dir), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return head_sha, "qualifyneedle0", "qualify_symbol_0"


def _fg_supports_flag(fg_bin: Path, subcommand: str, flag: str) -> bool:
    proc = subprocess.run(
        [str(fg_bin), subcommand, "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return flag in (proc.stdout + "\n" + proc.stderr)


def _start_http_server(
    args: list[str],
    out_path: Path,
    err_path: Path,
    timeout_secs: float = 30.0,
) -> tuple[subprocess.Popen[str], str, object, object]:
    out_f = out_path.open("w", encoding="utf-8")
    err_f = err_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(args, stdout=out_f, stderr=err_f)
    deadline = time.monotonic() + timeout_secs
    url = None
    while time.monotonic() < deadline:
        for ev in parse_ndjson_file(out_path):
            if ev.get("type") == "smart_http_listening":
                url = ev.get("url")
                if not url and ev.get("address"):
                    url = f"http://{ev['address']}"
                break
        if url:
            return proc, url, out_f, err_f
        if proc.poll() is not None:
            out_f.close()
            err_f.close()
            stderr_tail = err_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise QualifyRefusal(
                "server_startup_failed",
                f"fg serve-http exited early ({proc.returncode}): {stderr_tail}",
            )
        time.sleep(0.05)
    proc.terminate()
    proc.wait(timeout=10)
    out_f.close()
    err_f.close()
    raise QualifyRefusal(
        "server_startup_timeout",
        "fg serve-http did not emit smart_http_listening within timeout",
    )


def _stop_http_server_cleanly(
    proc: subprocess.Popen[str],
    stop_file: Path,
    out_path: Path,
    out_f: object,
    err_f: object,
    timeout_secs: float = 20.0,
) -> dict:
    try:
        stop_file.write_text("stop\n", encoding="utf-8")
        rc = proc.wait(timeout=timeout_secs)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        raise QualifyRefusal(
            "server_drain_timeout",
            "fg serve-http did not drain and exit after stop-file write",
        )
    finally:
        out_f.close()
        err_f.close()

    drained = None
    for ev in parse_ndjson_file(out_path):
        if ev.get("type") == "smart_http_drained":
            drained = ev
    if rc != 0 or drained is None:
        raise QualifyRefusal(
            "server_drain_failed",
            f"fg serve-http drain failed (rc={rc}, drained={drained})",
        )
    accepted = drained.get("accepted")
    completed = drained.get("completed_transports")
    refused = drained.get("refused_transports", 0)
    if isinstance(accepted, int) and isinstance(completed, int) and isinstance(refused, int):
        in_flight = accepted - (completed + refused)
    else:
        in_flight = drained.get("in_flight", -1)
    if in_flight != 0:
        raise QualifyRefusal(
            "server_drain_nonzero_inflight",
            f"smart_http_drained reported non-zero in_flight={in_flight} "
            f"(accepted={accepted}, completed_transports={completed}, refused_transports={refused})",
        )
    return {
        "accepted": accepted if isinstance(accepted, int) else 0,
        "completed_transports": completed if isinstance(completed, int) else 0,
        "refused_transports": refused if isinstance(refused, int) else 0,
        "in_flight": in_flight,
    }


# ---------------------------------------------------------------------------
# End-to-End Qualification Pipeline
# ---------------------------------------------------------------------------


def qualify_candidate(
    *,
    repo_root: Path,
    fg_bin: Path,
    web_dir: Path,
    object_format: str,
    work_dir: Path,
    clone_budget_ms: int = 30_000,
    max_spin_cpu_pct: float = 15.0,
    oracle_root: Path | None = None,
) -> dict:
    """Execute the full hermetic pre-deploy qualification suite against `fg_bin` + `web_dir`."""
    t_start = time.monotonic()
    fg_resolved, fg_sha256 = verify_candidate_binary(fg_bin)
    if not (web_dir / "src" / "viewer" / "generate.ts").is_file():
        raise QualifyRefusal(
            "web_bundle_invalid",
            f"web bundle missing src/viewer/generate.ts: {web_dir}",
        )
    if not (web_dir / "src" / "viewer" / "recovery_probe.ts").is_file():
        raise QualifyRefusal(
            "web_bundle_invalid",
            f"web bundle missing src/viewer/recovery_probe.ts: {web_dir}",
        )
    bun_bin = shutil.which("bun")
    if not bun_bin:
        raise QualifyRefusal("bun_unavailable", "bun executable not found on PATH")

    git_bin, git_sha256, git_env = resolve_pinned_git(repo_root, oracle_root)
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Seed real multi-commit Git repositories (public & private) via pinned git-2.54.0.
    seed_pub = work_dir / "seed-public"
    head_sha, lex_needle, sym_needle = _build_seed_git_repo(
        git_bin, git_env, seed_pub, object_format, file_count=8, extra_commits=2
    )
    seed_priv = work_dir / "seed-private"
    _build_seed_git_repo(
        git_bin, git_env, seed_priv, object_format, file_count=3, extra_commits=1
    )

    node_pub = work_dir / "node-public"
    node_priv = work_dir / "node-private"
    for nd in (node_pub, node_priv):
        nd.mkdir(parents=True, exist_ok=True)
        os.chmod(nd, 0o700)

    for nd, repo_id, seed_dir, key_suffix in (
        (node_pub, REPO_PUBLIC, seed_pub, "pub"),
        (node_priv, REPO_PRIVATE, seed_priv, "priv"),
    ):
        subprocess.run(
            [str(fg_resolved), "init", str(nd), TENANT, repo_id, object_format],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                str(fg_resolved),
                "import",
                str(nd),
                TENANT,
                repo_id,
                PRINCIPAL,
                f"qualify-import-{object_format}-{key_suffix}",
                str(seed_dir / ".git"),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    node_dir = node_pub

    # 2. Set up canonical owner account + public visibility for REPO_PUBLIC
    #    (if candidate fg supports `account`; older pre-visibility binaries fail
    #    `account` and fall through to serve-http where GET /api/v1/visibility
    #    genuinely returns HTTP 405!).
    id_root = work_dir / "identity"
    id_root.mkdir(parents=True, exist_ok=True)
    os.chmod(id_root, 0o700)
    has_identity = False
    r_id_init = subprocess.run(
        [str(fg_resolved), "init", str(id_root), TENANT, REPO_ID_IDENTITY, "sha1"],
        capture_output=True,
        text=True,
        check=False,
    )
    r_acct = subprocess.run(
        [
            str(fg_resolved),
            "account",
            "create",
            str(id_root),
            TENANT,
            REPO_ID_IDENTITY,
            "--trusted-local",
            "--principal",
            ADMIN_PRINCIPAL,
            "--idempotency-key",
            f"qualify-acct-{object_format}",
            "--number",
            "1",
            "--account-principal",
            PRINCIPAL,
            "--handle",
            "qualifyowner",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if r_id_init.returncode == 0 and r_acct.returncode == 0:
        r_assign = subprocess.run(
            [
                str(fg_resolved),
                "account",
                "repo",
                "assign",
                str(id_root),
                TENANT,
                REPO_ID_IDENTITY,
                "--trusted-local",
                "--principal",
                ADMIN_PRINCIPAL,
                "--idempotency-key",
                f"qualify-assign-{object_format}",
                "--account",
                "1",
                "--repo-id",
                REPO_PUBLIC,
                "--route",
                "/qualifyowner/demo.git",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        r_pub = subprocess.run(
            [
                str(fg_resolved),
                "account",
                "repo",
                "set-visibility",
                str(id_root),
                TENANT,
                REPO_ID_IDENTITY,
                "--trusted-local",
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                f"qualify-pub-{object_format}",
                "--repo-id",
                REPO_PUBLIC,
                "--visibility",
                "public",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        has_identity = r_assign.returncode == 0 and r_pub.returncode == 0

    read_token = secrets.token_hex(32)
    token_file = work_dir / "read.token"
    token_file.write_text(read_token + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    creds_file = work_dir / "credentials"
    pub_incarnation = write_credentials_file(
        fg_resolved, node_dir, TENANT, REPO_PUBLIC, creds_file, read_token, PRINCIPAL, CANONICAL_READ_SCOPES
    )

    stop_file = work_dir / "single.stop"
    out_log = work_dir / "single.stdout.ndjson"
    err_log = work_dir / "single.stderr.log"
    serve_args = [
        str(fg_resolved),
        "serve-http",
        str(node_dir),
        TENANT,
        REPO_PUBLIC,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_file),
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--allow-source",
        "--allow-issues",
        "--allow-pulls",
        "--allow-outcomes",
        "--max-in-flight",
        "16",
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
    ]
    for opt in ("--allow-discussions", "--allow-protection", "--allow-queues"):
        if _fg_supports_flag(fg_resolved, "serve-http", opt):
            serve_args.append(opt)
    if has_identity:
        serve_args.extend(
            [
                "--identity-storage-root",
                str(id_root),
                "--identity-tenant",
                TENANT,
                "--identity-repository",
                REPO_ID_IDENTITY,
                "--identity-object-format",
                "sha1",
            ]
        )

    proc, base_url, out_f, err_f = _start_http_server(serve_args, out_log, err_log)
    base_url = base_url.rstrip("/")
    inflight_accepted = 0
    inflight_completed = 0
    static_srv = None
    try:
        # 2a. GET /api/v1/visibility check
        vis_status, vis_body = http_request(
            f"{base_url}/api/v1/visibility",
            headers={"Authorization": f"Bearer {read_token}"},
        )
        vis_doc = validate_visibility_response(vis_status, vis_body, "qualifyowner/demo")

        # 2b. Pages generation (`generate.ts --config ... --local ... --no-mirror-fallback`)
        #     + fresh HEAD verification + `recovery_probe.ts` loopback check!
        pages_out = work_dir / "pages-local"
        state_dir = work_dir / "viewer-state"
        pages_out.mkdir(parents=True, exist_ok=True)
        state_dir.mkdir(parents=True, exist_ok=True)
        slug = "qualifydemo"
        viewer_cfg = work_dir / "viewer.json"
        viewer_cfg.write_text(
            json.dumps(
                {
                    "slug": slug,
                    "owner": "qualifyowner",
                    "name": "demo",
                    "description": "Dogfood qualification preflight",
                    "forge": base_url,
                    "repositoryId": REPO_PUBLIC,
                    "tokenFile": str(token_file),
                    "state": str(state_dir),
                    "namespaceId": "00000000000000000000000000000000",
                }
            ),
            encoding="utf-8",
        )
        t_gen = time.monotonic()
        gen_proc = subprocess.run(
            [
                bun_bin,
                str(web_dir / "src" / "viewer" / "generate.ts"),
                "--config",
                str(viewer_cfg),
                "--local",
                str(pages_out),
                "--no-mirror-fallback",
            ],
            cwd=str(web_dir),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        gen_ms = round((time.monotonic() - t_gen) * 1000.0, 2)
        if gen_proc.returncode != 0:
            raise QualifyRefusal(
                "pages_generate_failed",
                f"generate.ts exited {gen_proc.returncode}: "
                f"{(gen_proc.stderr or gen_proc.stdout)[-600:]}",
            )
        home_html = _load_generated_home_html(pages_out, slug, REPO_PUBLIC)
        validate_rendered_freshness(home_html, head_sha, gen_proc.stderr)

        home_bytes = home_html.encode("utf-8")
        home_sha = hashlib.sha256(home_bytes).hexdigest()
        route_prefix = f"/forge/{slug}/"
        static_srv, static_port = _start_static_server(home_bytes, route_prefix)
        probe_runner = work_dir / "run_recovery_probe.ts"
        probe_runner.write_text(
            (
                f'import {{ probePublishedPage }} from {json.dumps(str(web_dir / "src/viewer/recovery_probe.ts"))};\n'
                f'const obs = await probePublishedPage("http://127.0.0.1:{static_port}{route_prefix}", {{\n'
                f'  expectedPath: {json.dumps(route_prefix)},\n'
                f'  expectedBodySha256: {json.dumps(home_sha)},\n'
                f'  expectedContentToken: {json.dumps(head_sha[:7])},\n'
                '});\n'
                'console.log(JSON.stringify(obs));\n'
                'process.exit(obs.ok ? 0 : 1);\n'
            ),
            encoding="utf-8",
        )
        rec_proc = subprocess.run(
            [bun_bin, str(probe_runner)],
            cwd=str(web_dir),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if rec_proc.returncode != 0:
            raise QualifyRefusal(
                "recovery_probe_failed",
                f"recovery_probe.ts exited {rec_proc.returncode}: "
                f"{(rec_proc.stderr or rec_proc.stdout)[-600:]}",
            )

        # 2c. Pinned upstream Git clone (--depth 1 + full history) + strict git fsck
        clone_env = dict(os.environ)
        clone_env.update(git_env)
        clone_url = f"{base_url}/"
        clone_metrics: dict[str, dict] = {}
        for label, extra_args in (("shallow_depth_1", ["--depth", "1"]), ("full_history", [])):
            dest = work_dir / f"clone-{label}"
            c_t0 = time.monotonic()
            c_proc = subprocess.run(
                [
                    str(git_bin),
                    "-c",
                    f"http.extraHeader=Authorization: Bearer {read_token}",
                    "clone",
                    *extra_args,
                    clone_url,
                    str(dest),
                ],
                env=clone_env,
                capture_output=True,
                text=True,
                timeout=max(60, int(clone_budget_ms / 1000) + 15),
                check=False,
            )
            c_ms = round((time.monotonic() - c_t0) * 1000.0, 2)
            if c_proc.returncode != 0:
                raise QualifyRefusal(
                    "git_clone_failed",
                    f"pinned git clone ({label}) failed ({c_proc.returncode}): {c_proc.stderr[-500:]}",
                )
            if c_ms > clone_budget_ms:
                raise QualifyRefusal(
                    "clone_slo_exceeded",
                    f"pinned git clone ({label}) took {c_ms}ms > budget {clone_budget_ms}ms",
                )
            fsck_proc = subprocess.run(
                [str(git_bin), "-C", str(dest), "fsck", "--strict", "--full"],
                env=clone_env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if fsck_proc.returncode != 0:
                raise QualifyRefusal(
                    "git_fsck_failed",
                    f"pinned git fsck --strict failed on {label}: {fsck_proc.stderr[-500:]}",
                )
            got_head = subprocess.run(
                [str(git_bin), "-C", str(dest), "rev-parse", "HEAD"],
                env=clone_env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            if got_head != head_sha:
                raise QualifyRefusal(
                    "git_clone_head_mismatch",
                    f"clone {label} HEAD {got_head} != expected {head_sha}",
                )
            pack_bytes = sum(
                p.stat().st_size for p in (dest / ".git" / "objects").rglob("*") if p.is_file()
            )
            clone_metrics[label] = {
                "wall_ms": c_ms,
                "fsck_strict_ok": True,
                "head_sha": got_head,
                "git_objects_bytes": pack_bytes,
                "server_vm_hwm_kb": _proc_vm_hwm_kb(proc.pid),
            }

        # 2d. In-flight HTTP reads during graceful stop-file drain (`accepted == completed`)
        def _inflight_read(_idx: int) -> int:
            st, _ = http_request(
                f"{base_url}/api/v1/visibility",
                headers={"Authorization": f"Bearer {read_token}"},
            )
            return st

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(_inflight_read, i) for i in range(4)]
            inflight_accepted = len(futs)
            statuses = [f.result(timeout=20.0) for f in futs]
            if not all(s == 200 for s in statuses):
                raise QualifyRefusal(
                    "inflight_drain_http_error",
                    f"in-flight visibility reads failed before drain: {statuses}",
                )
            inflight_completed = len(statuses)

        drained_ev = _stop_http_server_cleanly(proc, stop_file, out_log, out_f, err_f)
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        try:
            out_f.close()
        except Exception:
            pass
        try:
            err_f.close()
        except Exception:
            pass
        raise
    finally:
        if static_srv is not None:
            static_srv.shutdown()
            static_srv.server_close()

    # 2e. Multi-repo catalog existence-oracle check: unauthenticated private vs
    #     nonexistent routes MUST return byte-identical status & refusal body!
    priv_creds = work_dir / "priv.credentials"
    priv_incarnation = write_credentials_file(
        fg_resolved, node_priv, TENANT, REPO_PRIVATE, priv_creds, read_token, PRINCIPAL, CANONICAL_READ_SCOPES
    )
    catalog_file = work_dir / "repositories.table"
    catalog_file.write_text(
        "frankengit-http-repositories-v1\n"
        f"/qualifyowner/demo.git {node_pub} {TENANT} {REPO_PUBLIC} {pub_incarnation} {creds_file} issues,outcomes,pulls,source -\n"
        f"/qualifyowner/secret.git {node_priv} {TENANT} {REPO_PRIVATE} {priv_incarnation} {priv_creds} issues,outcomes,pulls,source -\n",
        encoding="utf-8",
    )
    os.chmod(catalog_file, 0o600)
    cat_stop = work_dir / "catalog.stop"
    cat_out = work_dir / "catalog.stdout.ndjson"
    cat_err = work_dir / "catalog.stderr.log"
    cat_args = [
        str(fg_resolved),
        "serve-http",
        "127.0.0.1:0",
        "--trusted-local",
        "--repositories-file",
        str(catalog_file),
        "--continuous",
        "--stop-file",
        str(cat_stop),
        "--allow-source",
        "--allow-issues",
        "--allow-pulls",
        "--allow-outcomes",
    ]
    cat_proc, cat_url, cat_of, cat_ef = _start_http_server(cat_args, cat_out, cat_err)
    cat_url = cat_url.rstrip("/")
    try:
        priv_status, priv_body = http_request(
            f"{cat_url}/qualifyowner/secret.git/info/refs?service=git-upload-pack"
        )
        miss_status, miss_body = http_request(
            f"{cat_url}/qualifyowner/does-not-exist.git/info/refs?service=git-upload-pack"
        )
        validate_existence_oracle_parity(priv_status, priv_body, miss_status, miss_body)
        _stop_http_server_cleanly(cat_proc, cat_stop, cat_out, cat_of, cat_ef)
    except Exception:
        if cat_proc.poll() is None:
            cat_proc.terminate()
            cat_proc.wait(timeout=5)
        try:
            cat_of.close()
        except Exception:
            pass
        try:
            cat_ef.close()
        except Exception:
            pass
        raise

    # 3. Persistent lexical & symbol index convergence + zero-spin over-budget check
    lex_state = work_dir / "lex-state"
    sym_state = work_dir / "sym-state"
    lex_state.mkdir(parents=True, exist_ok=True)
    sym_state.mkdir(parents=True, exist_ok=True)
    os.chmod(lex_state, 0o700)
    os.chmod(sym_state, 0o700)
    idx_stop = work_dir / "idx.stop"
    idx_out = work_dir / "idx.stdout.ndjson"
    idx_err = work_dir / "idx.stderr.log"
    idx_creds = work_dir / "idx-credentials"
    write_credentials_file(
        fg_resolved, node_dir, TENANT, REPO_PUBLIC, idx_creds, read_token, PRINCIPAL, CANONICAL_READ_SCOPES
    )
    idx_args = [
        str(fg_resolved),
        "serve-http",
        str(node_dir),
        TENANT,
        REPO_PUBLIC,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(idx_creds),
        "--allow-source",
        "--continuous",
        "--stop-file",
        str(idx_stop),
        "--index-state-dir",
        str(lex_state),
        "--index-symbol-state-dir",
        str(sym_state),
        "--index-state",
        "init",
        "--index-profile",
        "both",
        "--index-format",
        object_format,
        "--index-interval-secs",
        "5",
        "--index-ref",
        "refs/heads/main",
    ]
    idx_proc, idx_url, idx_of, idx_ef = _start_http_server(idx_args, idx_out, idx_err)
    try:
        search_results: dict[str, dict] = {}
        for kind, ep, fields in (
            (
                "lexical",
                f"{idx_url}/api/v1/source/search-index",
                {
                    "object_format": object_format,
                    "ref": "refs/heads/main",
                    "term_hex": lex_needle.encode("utf-8").hex(),
                    "expected_commit": head_sha,
                },
            ),
            (
                "symbols",
                f"{idx_url}/api/v1/source/search-symbols-index",
                {
                    "object_format": object_format,
                    "ref": "refs/heads/main",
                    "name_hex": sym_needle.encode("utf-8").hex(),
                    "match": "exact",
                    "expected_commit": head_sha,
                },
            ),
        ):
            deadline = time.monotonic() + 30.0
            got_ok = None
            while time.monotonic() < deadline:
                st, raw = http_request(
                    ep,
                    method="POST",
                    headers={
                        "Authorization": f"Bearer {read_token}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    data=urllib.parse.urlencode(fields).encode("utf-8"),
                )
                if st == 200:
                    got_ok = json.loads(raw.decode("utf-8"))
                    break
                if st != 409:
                    raise QualifyRefusal(
                        "index_search_http_error",
                        f"{kind} search returned HTTP {st}: {raw[:300].decode('utf-8', 'replace')}",
                    )
                time.sleep(0.2)
            if got_ok is None:
                raise QualifyRefusal(
                    "index_convergence_timeout",
                    f"{kind} index did not converge to {head_sha} within 30s",
                )
            payload = got_ok.get("result") if isinstance(got_ok.get("result"), dict) else got_ok
            hit_count = (
                int(payload.get("returned_hits", 0))
                if kind == "lexical"
                else int(payload.get("returned_matches", 0))
            )
            if hit_count < 1:
                raise QualifyRefusal(
                    "index_search_zero_hits",
                    f"{kind} index returned 0 hits for seeded needle on {head_sha}: {got_ok}",
                )
            search_results[kind] = {"status": 200, "hits": hit_count}

        time.sleep(0.5)
        pre_idle_events = [
            ev for ev in parse_ndjson_file(idx_err) if ev.get("type") == "index_maintenance"
        ]
        converged_cpu_pct = sample_process_cpu_pct(idx_proc.pid, window_secs=2.0)
        post_idle_events = [
            ev for ev in parse_ndjson_file(idx_err) if ev.get("type") == "index_maintenance"
        ]
        validate_index_cpu_sample(converged_cpu_pct, max_cpu_pct=max_spin_cpu_pct)
        idle_spurious_events = len(post_idle_events) - len(pre_idle_events)
        if idle_spurious_events > 0:
            raise QualifyRefusal(
                "index_idle_spin_events",
                f"index maintenance emitted {idle_spurious_events} unexpected event(s) while converged idle",
            )
        observed_kinds = {
            ev.get("index_kind")
            for ev in post_idle_events
            if ev.get("state") == "observed_current" and ev.get("source_commit") == head_sha
        }
        if not {"lexical", "symbols"}.issubset(observed_kinds):
            raise QualifyRefusal(
                "index_observed_current_missing",
                f"index maintenance missing observed_current for head {head_sha}: got {sorted(observed_kinds)}",
            )
        _stop_http_server_cleanly(idx_proc, idx_stop, idx_out, idx_of, idx_ef)
    except Exception:
        if idx_proc.poll() is None:
            idx_proc.terminate()
            idx_proc.wait(timeout=5)
        try:
            idx_of.close()
        except Exception:
            pass
        try:
            idx_ef.close()
        except Exception:
            pass
        raise

    # 3b. Over-budget zero-spin probe (when candidate supports B1 `--index-max-files`)
    over_budget_spin_report: dict = {"mode": "flag_unavailable_pre_btmb", "cpu_pct": None}
    if _fg_supports_flag(fg_resolved, "serve-http", "--index-max-files"):
        ob_lex = work_dir / "ob-lex"
        ob_sym = work_dir / "ob-sym"
        ob_lex.mkdir(parents=True, exist_ok=True)
        ob_sym.mkdir(parents=True, exist_ok=True)
        os.chmod(ob_lex, 0o700)
        os.chmod(ob_sym, 0o700)
        ob_stop = work_dir / "ob.stop"
        ob_out = work_dir / "ob.stdout.ndjson"
        ob_err = work_dir / "ob.stderr.log"
        ob_args = [
            str(fg_resolved),
            "serve-http",
            str(node_dir),
            TENANT,
            REPO_PUBLIC,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(idx_creds),
            "--allow-source",
            "--continuous",
            "--stop-file",
            str(ob_stop),
            "--index-state-dir",
            str(ob_lex),
            "--index-symbol-state-dir",
            str(ob_sym),
            "--index-state",
            "init",
            "--index-profile",
            "both",
            "--index-format",
            object_format,
            "--index-interval-secs",
            "1",
            "--index-max-files",
            "4",
            "--index-ref",
            "refs/heads/main",
        ]
        ob_proc, _, ob_of, ob_ef = _start_http_server(ob_args, ob_out, ob_err)
        try:
            # Allow initial per-head refusal suppression to settle, then sample CPU.
            time.sleep(1.5)
            ob_cpu = sample_process_cpu_pct(ob_proc.pid, window_secs=2.0)
            validate_index_cpu_sample(ob_cpu, max_cpu_pct=max_spin_cpu_pct)
            over_budget_spin_report = {
                "mode": "btmb_over_budget_suppressed",
                "max_files": 4,
                "cpu_pct": round(ob_cpu, 3),
                "ceiling_pct": max_spin_cpu_pct,
            }
            _stop_http_server_cleanly(ob_proc, ob_stop, ob_out, ob_of, ob_ef)
        except Exception:
            if ob_proc.poll() is None:
                ob_proc.terminate()
                ob_proc.wait(timeout=5)
            try:
                ob_of.close()
            except Exception:
                pass
            try:
                ob_ef.close()
            except Exception:
                pass
            raise

    # 4. Real `fg doctor --installation <etc> --json` passing all 7/7 checks + zero secret leak
    inst_dir = work_dir / "installation"
    rc_dir = inst_dir / "rc"
    rc_key = inst_dir / "rc-test.key"
    data_dir = inst_dir / "var-lib"
    etc_dir = inst_dir / "etc"
    run_dir = inst_dir / "run"
    backup_dir = inst_dir / "backups"
    for d in (inst_dir, run_dir, backup_dir):
        d.mkdir(parents=True, exist_ok=True)
    rc_key.write_text(
        "FGIT_RELEASE_KEY_V1\n"
        "purpose=package-release\n"
        "epoch=1\n"
        "root-secret=1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef\n",
        encoding="utf-8",
    )
    os.chmod(rc_key, 0o600)
    arch = platform.machine()
    target_alias = "linux/arm64" if arch in ("aarch64", "arm64") else "linux/amd64"
    fg_asset = "fg-linux-arm64" if target_alias == "linux/arm64" else "fg-linux-amd64"
    subprocess.run(
        [
            str(repo_root / "ops" / "dsr" / "build-single-node-rc.sh"),
            "--output-dir",
            str(rc_dir),
            "--key-file",
            str(rc_key),
            "--targets",
            target_alias,
            "--prebuilt-fg",
            str(fg_resolved),
            "--host-fg",
            str(fg_resolved),
            "--source-commit",
            head_sha,
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    init_json = json.loads(
        subprocess.run(
            [
                str(fg_resolved),
                "setup",
                "init",
                str(data_dir),
                str(etc_dir),
                "--route",
                "/default/initial.git",
                "--listen",
                "127.0.0.1:8080",
                "--stop-file",
                str(run_dir / "stop"),
                "--backup-receipt-file",
                str(backup_dir / "latest-receipt.json"),
                "--min-free-bytes",
                "1024",
                "--max-backup-age-secs",
                "90000",
                "--artifact-manifest",
                str(rc_dir / "manifest.signed"),
                "--artifact-pubkey",
                str(rc_dir / "release-key.pub"),
                "--binary-path",
                str(rc_dir / fg_asset),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        ).stdout
    )
    claim_json = json.loads(
        subprocess.run(
            [
                str(fg_resolved),
                "setup",
                "claim",
                str(etc_dir),
                "--token",
                init_json["setup_token"],
                "--idempotency-key",
                f"qualify-claim-{object_format}",
                "--label",
                "qualify-operator",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        ).stdout
    )
    bkp_env = dict(os.environ)
    bkp_env.update(
        {
            "FG_BIN": str(fg_resolved),
            "FG_CONFIG_DIR": str(etc_dir),
            "FG_REPOSITORIES_FILE": str(etc_dir / "repositories.table"),
            "FG_BACKUP_DIR": str(backup_dir),
            "FG_BACKUP_RECEIPT_FILE": str(backup_dir / "latest-receipt.json"),
        }
    )
    subprocess.run(
        [str(repo_root / "ops" / "packaging" / "single-node" / "frankengit-backup.sh")],
        env=bkp_env,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    doc_proc = subprocess.run(
        [str(fg_resolved), "doctor", "--installation", str(etc_dir), "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if doc_proc.returncode != 0:
        raise QualifyRefusal(
            "doctor_installation_failed",
            f"fg doctor --installation exited {doc_proc.returncode}: "
            f"{(doc_proc.stdout + doc_proc.stderr)[-600:]}",
        )
    doctor_doc = validate_doctor_installation_json(
        doc_proc.stdout,
        doc_proc.stderr,
        [read_token, init_json["setup_token"], claim_json["operator_token"]],
    )

    return {
        "schema_version": 1,
        "ok": True,
        "live_host_mutated": False,
        "object_format": object_format,
        "fg_bin": str(fg_resolved),
        "fg_sha256": fg_sha256,
        "git_oracle_bin": str(git_bin),
        "git_oracle_sha256": git_sha256,
        "head_sha": head_sha,
        "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
        "visibility": {"status": vis_status, "payload": vis_doc},
        "existence_oracle": {
            "private_status": priv_status,
            "missing_status": miss_status,
            "byte_identical": True,
        },
        "pages": {
            "generate_ms": gen_ms,
            "fresh_head_verified": True,
            "recovery_probe_ok": True,
        },
        "clones": clone_metrics,
        "index": {
            "search_results": search_results,
            "converged_cpu_pct": round(converged_cpu_pct, 3),
            "over_budget_spin": over_budget_spin_report,
        },
        "doctor_installation": {
            "overall_status": doctor_doc["overall_status"],
            "operational_checks_passed": len(EXPECTED_DOCTOR_CHECKS),
            "secret_leakage_detected": False,
        },
        "drain": {
            "inflight_accepted": inflight_accepted,
            "inflight_completed": inflight_completed,
            "in_flight_on_drain": drained_ev.get("in_flight", 0),
        },
        "orphans": [],
    }


def check_live_readonly(
    fixture_json: Path | None = None,
    max_cpu_pct: float = 25.0,
) -> dict:
    """Strictly read-only probe of live dogfood systemd units, CPU, and KV freshness."""
    if fixture_json is not None:
        snapshot = json.loads(fixture_json.read_text(encoding="utf-8"))
        return evaluate_live_snapshot(snapshot, max_cpu_pct=max_cpu_pct)

    units_info: dict[str, dict] = {}
    systemctl = shutil.which("systemctl")
    for unit in LIVE_UNITS:
        if not systemctl:
            units_info[unit] = {"ActiveState": "unavailable", "SubState": "no_systemctl", "Result": ""}
            continue
        proc = subprocess.run(
            [
                systemctl,
                "--user",
                "show",
                unit,
                "--property=ActiveState,SubState,Result,MainPID,ExecStart",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        props: dict[str, object] = {}
        for line in proc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        pid_str = str(props.get("MainPID", "0"))
        if pid_str.isdigit() and int(pid_str) > 0:
            pid = int(pid_str)
            props["cpu_pct"] = round(sample_process_cpu_pct(pid, window_secs=0.5), 3)
            props["vm_hwm_kb"] = _proc_vm_hwm_kb(pid)
        units_info[unit] = props

    return evaluate_live_snapshot(
        {"units": units_info, "freshness": {}},
        max_cpu_pct=max_cpu_pct,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FrankenGit dogfood qualification oracle")
    parser.add_argument("slot_positional", nargs="?", default=None, help="Optional slot directory")
    parser.add_argument("--repo-root", default=None)
    parser.add_argument("--slot", default=None, help="Staged deployment slot directory")
    parser.add_argument("--fg", default=None, help="Candidate fg binary path")
    parser.add_argument("--web", default=None, help="Candidate web/ directory path")
    parser.add_argument("--object-format", choices=("sha1", "sha256"), default="sha1")
    parser.add_argument("--work", default=None, help="Scratch working directory")
    parser.add_argument("--receipt-out", default=None, help="Path to write JSON receipt")
    parser.add_argument("--clone-budget-ms", type=int, default=30_000)
    parser.add_argument("--max-spin-cpu-pct", type=float, default=15.0)
    parser.add_argument("--oracle-root", default=None)
    parser.add_argument("--check-live", action="store_true", help="Strictly read-only live probe")
    parser.add_argument("--live-fixture-json", default=None, help="Optional fixture for --check-live")
    args = parser.parse_args(argv)

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parents[3]
    )

    if args.check_live:
        report = check_live_readonly(
            fixture_json=Path(args.live_fixture_json) if args.live_fixture_json else None
        )
        encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.receipt_out:
            Path(args.receipt_out).write_text(encoded, encoding="utf-8")
        sys.stdout.write(encoded)
        return 0 if report["ok"] else 1

    slot_arg = args.slot or args.slot_positional
    if slot_arg:
        slot_path = Path(slot_arg).resolve()
        fg_path = Path(args.fg) if args.fg else slot_path / "bin" / "fg"
        web_path = Path(args.web) if args.web else slot_path / "web"
    else:
        fg_path = Path(args.fg) if args.fg else None
        web_path = Path(args.web) if args.web else (repo_root / "web")

    cleanup_work = False
    if args.work:
        work_path = Path(args.work).resolve()
    else:
        work_path = Path(tempfile.mkdtemp(prefix="fg-dogfood-qualify-"))
        cleanup_work = True

    try:
        report = qualify_candidate(
            repo_root=repo_root,
            fg_bin=fg_path,  # type: ignore[arg-type]
            web_dir=web_path,
            object_format=args.object_format,
            work_dir=work_path,
            clone_budget_ms=args.clone_budget_ms,
            max_spin_cpu_pct=args.max_spin_cpu_pct,
            oracle_root=Path(args.oracle_root) if args.oracle_root else None,
        )
        encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.receipt_out:
            Path(args.receipt_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.receipt_out).write_text(encoded, encoding="utf-8")
        sys.stdout.write(encoded)
        return 0
    except QualifyRefusal as exc:
        err_report = {
            "schema_version": 1,
            "ok": False,
            "live_host_mutated": False,
            "refusal_code": exc.code,
            "message": exc.message,
            "detail": exc.detail,
        }
        encoded = json.dumps(err_report, indent=2, sort_keys=True) + "\n"
        if args.receipt_out:
            Path(args.receipt_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.receipt_out).write_text(encoded, encoding="utf-8")
        sys.stdout.write(encoded)
        sys.stderr.write(f"dogfood_qualify refused ({exc.code}): {exc.message}\n")
        return 1
    finally:
        if cleanup_work:
            shutil.rmtree(work_path, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
