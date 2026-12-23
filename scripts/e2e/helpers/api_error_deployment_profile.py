#!/usr/bin/env python3
"""Live dual-hash E2E driver for frankengit-api-errors-say-hosted-cktaw.

Proves through the real `fg serve-http` binary in both SHA-1 and SHA-256:
1. Without `--serving-cell`, an API request ending in `repository_unavailable`
   emits `"deployment_profile":"embedded"` and `"allowed_operations":[]`, and
   the full JSON body is logged.
2. With `--serving-cell <32-hex>`, the same request emits
   `"deployment_profile":"hosted"` and `"allowed_operations":[]`, and the full
   JSON body is logged.
3. On `ProjectionGenerationLost` (`source_index_uninitialized`), every entry in
   `allowed_operations` is executed in that degraded state and verified to work
   (both with writes enabled and on a read-only listener where
   `canonical_authority_write` is omitted).
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any
from urllib.parse import urlsplit


TENANT_HEX = "11" * 16
REPO_HEX = "22" * 16
PRINCIPAL_HEX = "33" * 16
CELL_HEX = "44" * 16
TOKEN = "a" * 64
ALL_SCOPES = (
    "read,receive,issues-read,issues-write,outcomes-read,"
    "pulls-read,pulls-write,reviews-read,reviews-write,merges-write"
)


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(argv)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def init_and_seed_repo(
    fg: Path,
    git_bin: Path,
    root: Path,
    fmt: str,
    work_seed: Path,
) -> tuple[str, str]:
    """Initialize a FrankenGit repository and push one initial commit."""
    root.mkdir(parents=True, exist_ok=True)
    run_cmd([str(fg), "init", str(root), TENANT_HEX, REPO_HEX, fmt])

    inv = run_cmd([str(fg), "backup", "inventory", str(root), TENANT_HEX, REPO_HEX, "--trusted-local"])
    record = json.loads(inv.stdout)
    incarnation = str(record["incarnation_id"])

    creds = root.parent / f"creds-{root.name}.txt"
    token_hash = hashlib.sha256(TOKEN.encode("ascii")).hexdigest()
    creds.write_text(
        f"frankengit-http-credentials-v1 {TENANT_HEX} {REPO_HEX} {incarnation}\n"
        f"{token_hash} {PRINCIPAL_HEX} {ALL_SCOPES}\n",
        encoding="utf-8",
    )
    os.chmod(creds, 0o600)

    stop_file = root.parent / f"seed-stop-{root.name}"
    proc, addr, route = start_server(
        fg,
        root,
        creds,
        stop_file,
        extra_flags=["--allow-receive", "--allow-source"],
    )
    try:
        git_dir = work_seed / f"git-{root.name}"
        git_dir.mkdir(parents=True, exist_ok=True)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Operator",
            "GIT_AUTHOR_EMAIL": "operator@example.test",
            "GIT_COMMITTER_NAME": "Operator",
            "GIT_COMMITTER_EMAIL": "operator@example.test",
            "GIT_TERMINAL_PROMPT": "0",
        }
        init_cmd = [str(git_bin), "init", "-b", "main"]
        if fmt == "sha256":
            init_cmd.append("--object-format=sha256")
        run_cmd(init_cmd, cwd=git_dir, env=git_env)
        (git_dir / "README.md").write_text(
            "FrankenGit api error deployment profile fixture needle\n",
            encoding="utf-8",
        )
        run_cmd([str(git_bin), "add", "README.md"], cwd=git_dir, env=git_env)
        run_cmd([str(git_bin), "commit", "-m", "initial fixture"], cwd=git_dir, env=git_env)
        push_url = f"http://operator:{TOKEN}@{addr}{route}"
        run_cmd([str(git_bin), "push", push_url, "HEAD:refs/heads/main"], cwd=git_dir, env=git_env)
    finally:
        stop_server(proc, stop_file)

    return incarnation, str(creds)


def start_server(
    fg: Path,
    root: Path,
    creds: Path,
    stop_file: Path,
    *,
    extra_flags: list[str],
) -> tuple[subprocess.Popen[str], str, str]:
    if stop_file.exists():
        stop_file.unlink()
    cmd = [
        str(fg),
        "serve-http",
        str(root),
        TENANT_HEX,
        REPO_HEX,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds),
        "--continuous",
        "--stop-file",
        str(stop_file),
        *extra_flags,
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 30.0
    assert proc.stdout is not None
    addr = None
    route = None
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(
                    f"fg serve-http exited early ({proc.returncode}): {stderr}"
                )
            time.sleep(0.05)
            continue
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            continue
        if payload.get("type") == "smart_http_listening" and "url" in payload:
            parsed = urlsplit(str(payload["url"]))
            addr = parsed.netloc
            route = parsed.path
            break
    if addr is None or route is None:
        stop_server(proc, stop_file)
        raise RuntimeError("timed out waiting for fg serve-http listening line")
    return proc, addr, route


def stop_server(proc: subprocess.Popen[str], stop_file: Path) -> None:
    try:
        stop_file.write_text("stop\n", encoding="utf-8")
        proc.wait(timeout=20)
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)


def http_request(
    addr: str,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    host, port_s = addr.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port_s), timeout=30)
    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Connection": "close",
    }
    if extra_headers:
        headers.update(extra_headers)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def run_format(
    fg: Path,
    git_bin: Path,
    work_fmt: Path,
    fmt: str,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    work_fmt.mkdir(parents=True, exist_ok=True)
    results: dict[str, Any] = {"object_format": fmt}

    # 1. ProjectionGenerationLost with writes enabled (--allow-source --allow-issues)
    rw_root = work_fmt / "repo-proj-rw"
    _, rw_creds = init_and_seed_repo(fg, git_bin, rw_root, fmt, work_fmt / "seed-rw")
    rw_stop = work_fmt / "stop-rw"
    proc, addr, route = start_server(
        fg,
        rw_root,
        Path(rw_creds),
        rw_stop,
        extra_flags=["--allow-source", "--allow-issues"],
    )
    try:
        form = f"object_format={fmt}&ref=refs/heads/main&term_hex=6e6565646c65".encode("ascii")
        st, hdrs, body = http_request(
            addr,
            "POST",
            f"{route}/api/v1/source/search-index",
            body=form,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        events.append(
            {
                "object_format": fmt,
                "scenario": "projection_lost_embedded_rw",
                "status": st,
                "degradation_header": hdrs.get("x-frankengit-degradation-mode"),
                "body": body,
            }
        )
        if st != 409:
            raise AssertionError(f"[{fmt}] expected 409 on uninitialized index, got {st}: {body}")
        parsed = json.loads(body)
        if parsed["deployment_profile"] != "embedded":
            raise AssertionError(f"[{fmt}] expected embedded profile, got {parsed}")
        expected_rw_ops = [
            "canonical_authority_read",
            "canonical_authority_write",
            "derived_index_rebuild",
        ]
        if parsed["allowed_operations"] != expected_rw_ops:
            raise AssertionError(
                f"[{fmt}] expected allowed_operations={expected_rw_ops}, got {parsed['allowed_operations']}"
            )
        # Try EVERY listed operation in that degraded state:
        tree_form = f"object_format={fmt}&ref=refs/heads/main".encode("ascii")
        st_read, _, body_read = http_request(
            addr,
            "POST",
            f"{route}/api/v1/source/tree",
            body=tree_form,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if st_read != 200:
            raise AssertionError(f"[{fmt}] canonical_authority_read failed ({st_read}): {body_read}")
        issue_form = b"expected_version=0&title=DegradedWrite&body=CanonicalWriteWorks"
        st_write, _, body_write = http_request(
            addr,
            "POST",
            f"{route}/api/v1/issues/1/open",
            body=issue_form,
            extra_headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Idempotency-Key": f"cktaw-rw-{fmt}-1",
            },
        )
        if st_write not in (200, 201):
            raise AssertionError(f"[{fmt}] canonical_authority_write failed ({st_write}): {body_write}")
        run_cmd(
            [
                str(fg),
                "index",
                str(rw_root),
                TENANT_HEX,
                REPO_HEX,
                fmt,
                "refs/heads/main",
                "build",
                "genesis",
            ]
        )
        st_after, _, body_after = http_request(
            addr,
            "POST",
            f"{route}/api/v1/source/search-index",
            body=form,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if st_after != 200:
            raise AssertionError(
                f"[{fmt}] search-index failed after derived_index_rebuild ({st_after}): {body_after}"
            )
        results["projection_lost_embedded_rw"] = {
            "status": st,
            "deployment_profile": parsed["deployment_profile"],
            "allowed_operations": parsed["allowed_operations"],
            "verified_ops": ["canonical_authority_read", "canonical_authority_write", "derived_index_rebuild"],
        }
    finally:
        stop_server(proc, rw_stop)

    # 2. ProjectionGenerationLost on read-only listener (--allow-source only)
    ro_root = work_fmt / "repo-proj-ro"
    _, ro_creds = init_and_seed_repo(fg, git_bin, ro_root, fmt, work_fmt / "seed-ro")
    ro_stop = work_fmt / "stop-ro"
    proc, addr, route = start_server(
        fg,
        ro_root,
        Path(ro_creds),
        ro_stop,
        extra_flags=["--allow-source"],
    )
    try:
        form = f"object_format={fmt}&ref=refs/heads/main&term_hex=6e6565646c65".encode("ascii")
        st, hdrs, body = http_request(
            addr,
            "POST",
            f"{route}/api/v1/source/search-index",
            body=form,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        events.append(
            {
                "object_format": fmt,
                "scenario": "projection_lost_embedded_ro",
                "status": st,
                "degradation_header": hdrs.get("x-frankengit-degradation-mode"),
                "body": body,
            }
        )
        if st != 409:
            raise AssertionError(f"[{fmt}] expected 409 on read-only uninitialized index, got {st}: {body}")
        parsed = json.loads(body)
        expected_ro_ops = ["canonical_authority_read", "derived_index_rebuild"]
        if parsed["deployment_profile"] != "embedded":
            raise AssertionError(f"[{fmt}] expected embedded profile, got {parsed}")
        if parsed["allowed_operations"] != expected_ro_ops:
            raise AssertionError(
                f"[{fmt}] read-only listener must omit canonical_authority_write; got {parsed['allowed_operations']}"
            )
        tree_form = f"object_format={fmt}&ref=refs/heads/main".encode("ascii")
        st_read, _, body_read = http_request(
            addr,
            "POST",
            f"{route}/api/v1/source/tree",
            body=tree_form,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if st_read != 200:
            raise AssertionError(f"[{fmt}] read-only canonical_authority_read failed ({st_read}): {body_read}")
        run_cmd(
            [
                str(fg),
                "index",
                str(ro_root),
                TENANT_HEX,
                REPO_HEX,
                fmt,
                "refs/heads/main",
                "build",
                "genesis",
            ]
        )
        st_after, _, body_after = http_request(
            addr,
            "POST",
            f"{route}/api/v1/source/search-index",
            body=form,
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if st_after != 200:
            raise AssertionError(
                f"[{fmt}] read-only search-index failed after derived_index_rebuild ({st_after}): {body_after}"
            )
        results["projection_lost_embedded_ro"] = {
            "status": st,
            "deployment_profile": parsed["deployment_profile"],
            "allowed_operations": parsed["allowed_operations"],
        }
    finally:
        stop_server(proc, ro_stop)

    # 3 & 4. AuthorityUnavailable (503 repository_unavailable) without and with --serving-cell
    for scenario, extra, expected_profile in [
        ("authority_unavailable_embedded", ["--allow-issues", "--allow-source"], "embedded"),
        (
            "authority_unavailable_hosted",
            ["--allow-issues", "--allow-source", "--serving-cell", CELL_HEX],
            "hosted",
        ),
    ]:
        unavail_root = work_fmt / f"repo-{scenario}"
        shutil.copytree(ro_root, unavail_root)
        unavail_creds = work_fmt / f"creds-{scenario}.txt"
        shutil.copyfile(ro_creds, unavail_creds)
        os.chmod(unavail_creds, 0o600)
        unavail_stop = work_fmt / f"stop-{scenario}"
        proc, addr, route = start_server(
            fg,
            unavail_root,
            unavail_creds,
            unavail_stop,
            extra_flags=extra,
        )
        try:
            for suffix in ("authority.fsqlite", "authority.fsqlite-wal", "authority.fsqlite-shm"):
                candidate = unavail_root / suffix
                if candidate.exists():
                    candidate.unlink()

            st, hdrs, body = http_request(addr, "GET", f"{route}/api/v1/issues")
            events.append(
                {
                    "object_format": fmt,
                    "scenario": scenario,
                    "status": st,
                    "degradation_header": hdrs.get("x-frankengit-degradation-mode"),
                    "body": body,
                }
            )
            print(f"[{fmt}] {scenario} HTTP {st} body: {body}", flush=True)
            if st != 503:
                raise AssertionError(f"[{fmt}] {scenario}: expected 503, got {st}: {body}")
            parsed = json.loads(body)
            if parsed["code"] != "repository_unavailable":
                raise AssertionError(f"[{fmt}] {scenario}: wrong code: {parsed}")
            if parsed["outcome_unknown"] is not False:
                raise AssertionError(f"[{fmt}] {scenario}: wrong outcome_unknown: {parsed}")
            if parsed["deployment_profile"] != expected_profile:
                raise AssertionError(
                    f"[{fmt}] {scenario}: expected deployment_profile={expected_profile!r}, got {parsed}"
                )
            if parsed["allowed_operations"] != []:
                raise AssertionError(
                    f"[{fmt}] {scenario}: expected empty allowed_operations, got {parsed}"
                )
            # Confirm snapshot/source reads also return 503 in this state (explaining allowed_operations == []).
            tree_form = f"object_format={fmt}&ref=refs/heads/main".encode("ascii")
            st_tree, _, body_tree = http_request(
                addr,
                "POST",
                f"{route}/api/v1/source/tree",
                body=tree_form,
                extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if st_tree != 503:
                raise AssertionError(
                    f"[{fmt}] {scenario}: expected source/tree 503 while authority unavailable, got {st_tree}: {body_tree}"
                )
            results[scenario] = {
                "status": st,
                "body": parsed,
            }
        finally:
            stop_server(proc, unavail_stop)

    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    fg = Path(args.fg)
    git_bin = Path(args.git_oracle)
    work = Path(args.work)
    summary_path = Path(args.summary)
    ndjson_path = Path(args.ndjson)

    events: list[dict[str, Any]] = []
    formats_summary: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        formats_summary[fmt] = run_format(fg, git_bin, work / fmt, fmt, events)

    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(
            {
                "bead": "frankengit-api-errors-say-hosted-cktaw",
                "status": "pass",
                "formats": formats_summary,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    ndjson_path.write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in events),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
