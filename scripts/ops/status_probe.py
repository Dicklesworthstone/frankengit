#!/usr/bin/env python3
"""External synthetic status probes for FrankenGit (frankengit-epic-zy8q.66).

Runs from outside the host against a live FrankenGit listener:
  1. `git_clone_push`: stock `git clone`, probe commit on a dedicated ref,
     stock `git push`, and verification `git ls-remote` / clone tip match.
  2. `ui_shell`: fetches `/ui/` (and `/api/v1/repositories` when a bearer token
     is provided) and verifies HTTP 200 and expected shell markers.
  3. `metrics_health` (optional via `--metrics-url`): scrapes `/metrics` and
     checks `frankengit_process_uptime_seconds`.
  4. `import_queue` (optional via `--import-queue-url`): checks import queue
     health once an import-queue endpoint is configured.

Emits one NDJSON record per probe on stdout carrying all required fields:
  sha, metric_family, injected_failure, alert, probe, peer_class,
  outcome, refusal_cause, elapsed_ms.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def git_head_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def emit(
    *,
    sha: str,
    probe: str,
    outcome: str,
    elapsed_ms: int,
    peer_class: str,
    metric_family: str | None = None,
    injected_failure: str | None = None,
    alert: str | None = None,
    refusal_cause: str | None = None,
    detail: str | None = None,
) -> dict:
    rec = {
        "type": "status_probe",
        "schema_version": 1,
        "sha": sha,
        "metric_family": metric_family,
        "injected_failure": injected_failure,
        "alert": alert,
        "probe": probe,
        "peer_class": peer_class,
        "outcome": outcome,
        "refusal_cause": refusal_cause,
        "elapsed_ms": elapsed_ms,
        "detail": detail,
    }
    print(json.dumps(rec, sort_keys=True), flush=True)
    return rec


def classify_peer(url: str) -> str:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host in ("127.0.0.1", "::1", "localhost"):
        return "loopback"
    return "remote"


def http_get(url: str, *, token: str | None, timeout: float) -> tuple[int, str, str]:
    req = urllib.request.Request(url, method="GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
            return resp.status, body, ""
    except urllib.error.HTTPError as exc:
        body = exc.read(64 * 1024).decode("utf-8", errors="replace")
        return exc.code, body, f"http_{exc.code}"
    except Exception as exc:
        return 0, "", f"connect_error:{type(exc).__name__}"


def probe_git_clone_push(
    *,
    sha: str,
    repo_url: str,
    token: str | None,
    probe_ref: str,
    timeout: float,
    injected_failure: str | None,
) -> bool:
    started = time.monotonic()
    peer_class = classify_peer(repo_url)
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    git_auth = (
        ["-c", f"http.extraHeader=Authorization: Bearer {token}"] if token else []
    )

    def ms() -> int:
        return int((time.monotonic() - started) * 1000)

    try:
        with tempfile.TemporaryDirectory(prefix="fg-status-probe-") as tmp:
            work = Path(tmp)
            clone_dir = work / "clone"
            p = subprocess.run(
                ["git", *git_auth, "clone", repo_url, str(clone_dir)],
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if p.returncode != 0:
                emit(
                    sha=sha,
                    probe="git_clone_push",
                    outcome="failed",
                    elapsed_ms=ms(),
                    peer_class=peer_class,
                    metric_family="frankengit_http_requests_total",
                    injected_failure=injected_failure,
                    alert="FrankenGitListenerDown",
                    refusal_cause="git_clone_failed",
                    detail=(p.stderr or p.stdout).strip()[:240],
                )
                return False

            subprocess.run(
                ["git", "-C", str(clone_dir), "config", "user.name", "FrankenGit Status Probe"],
                env=env,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(clone_dir), "config", "user.email", "probe@localhost.invalid"],
                env=env,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(clone_dir), "checkout", "-B", "probe-branch"],
                env=env,
                check=True,
                capture_output=True,
            )
            stamp = f"probe {time.time_ns()}\n"
            (clone_dir / ".fg-status-probe").write_text(stamp, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(clone_dir), "add", ".fg-status-probe"],
                env=env,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(clone_dir), "commit", "-m", "synthetic status probe"],
                env=env,
                check=True,
                capture_output=True,
            )
            pushed_oid = subprocess.check_output(
                ["git", "-C", str(clone_dir), "rev-parse", "HEAD"],
                env=env,
                text=True,
            ).strip()

            p_push = subprocess.run(
                [
                    "git",
                    "-C",
                    str(clone_dir),
                    *git_auth,
                    "push",
                    "--force",
                    repo_url,
                    f"HEAD:{probe_ref}",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if p_push.returncode != 0:
                emit(
                    sha=sha,
                    probe="git_clone_push",
                    outcome="failed",
                    elapsed_ms=ms(),
                    peer_class=peer_class,
                    metric_family="frankengit_git_pushes_accepted_total",
                    injected_failure=injected_failure,
                    alert="FrankenGitListenerDown",
                    refusal_cause="git_push_failed",
                    detail=(p_push.stderr or p_push.stdout).strip()[:240],
                )
                return False

            p_ls = subprocess.run(
                ["git", *git_auth, "ls-remote", repo_url, probe_ref],
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if p_ls.returncode != 0 or pushed_oid not in p_ls.stdout:
                emit(
                    sha=sha,
                    probe="git_clone_push",
                    outcome="failed",
                    elapsed_ms=ms(),
                    peer_class=peer_class,
                    metric_family="frankengit_git_pushes_accepted_total",
                    injected_failure=injected_failure,
                    alert="FrankenGitListenerDown",
                    refusal_cause="git_verify_tip_mismatch",
                    detail=f"expected {pushed_oid} in ls-remote output",
                )
                return False

            emit(
                sha=sha,
                probe="git_clone_push",
                outcome="pass",
                elapsed_ms=ms(),
                peer_class=peer_class,
                metric_family="frankengit_git_pushes_accepted_total",
                injected_failure=injected_failure,
                alert=None,
                refusal_cause=None,
                detail=f"pushed_and_verified:{pushed_oid[:12]}",
            )
            return True
    except subprocess.TimeoutExpired:
        emit(
            sha=sha,
            probe="git_clone_push",
            outcome="failed",
            elapsed_ms=ms(),
            peer_class=peer_class,
            metric_family="frankengit_http_requests_total",
            injected_failure=injected_failure,
            alert="FrankenGitListenerDown",
            refusal_cause="timeout",
            detail="git probe timed out",
        )
        return False


def probe_ui_shell(
    *,
    sha: str,
    ui_url: str,
    token: str | None,
    timeout: float,
    injected_failure: str | None,
) -> bool:
    started = time.monotonic()
    peer_class = classify_peer(ui_url)
    status, body, err = http_get(ui_url, token=None, timeout=timeout)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if status != 200 or "<html" not in body.lower():
        emit(
            sha=sha,
            probe="ui_shell",
            outcome="failed",
            elapsed_ms=elapsed_ms,
            peer_class=peer_class,
            metric_family="frankengit_http_requests_total",
            injected_failure=injected_failure,
            alert="FrankenGitListenerDown",
            refusal_cause=err or f"unexpected_status_{status}",
            detail=f"GET {ui_url} returned {status}",
        )
        return False
    if token:
        parsed = urllib.parse.urlsplit(ui_url)
        cat_url = f"{parsed.scheme}://{parsed.netloc}/api/v1/repositories"
        c_status, c_body, c_err = http_get(cat_url, token=token, timeout=timeout)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        if c_status != 200 or "repository_catalog" not in c_body:
            emit(
                sha=sha,
                probe="ui_shell",
                outcome="failed",
                elapsed_ms=elapsed_ms,
                peer_class=peer_class,
                metric_family="frankengit_http_requests_total",
                injected_failure=injected_failure,
                alert="FrankenGitListenerDown",
                refusal_cause=c_err or f"catalog_status_{c_status}",
                detail=f"GET {cat_url} returned {c_status}",
            )
            return False
    emit(
        sha=sha,
        probe="ui_shell",
        outcome="pass",
        elapsed_ms=elapsed_ms,
        peer_class=peer_class,
        metric_family="frankengit_http_requests_total",
        injected_failure=injected_failure,
        alert=None,
        refusal_cause=None,
        detail="ui_ok",
    )
    return True


def probe_metrics_health(
    *,
    sha: str,
    metrics_url: str,
    token: str | None,
    timeout: float,
    injected_failure: str | None,
) -> bool:
    started = time.monotonic()
    peer_class = classify_peer(metrics_url)
    status, body, err = http_get(metrics_url, token=token, timeout=timeout)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if status != 200 or "frankengit_process_uptime_seconds" not in body:
        emit(
            sha=sha,
            probe="metrics_health",
            outcome="failed",
            elapsed_ms=elapsed_ms,
            peer_class=peer_class,
            metric_family="frankengit_process_uptime_seconds",
            injected_failure=injected_failure,
            alert="FrankenGitListenerDown",
            refusal_cause=err or f"unexpected_status_{status}",
            detail=f"GET {metrics_url} returned {status}",
        )
        return False
    emit(
        sha=sha,
        probe="metrics_health",
        outcome="pass",
        elapsed_ms=elapsed_ms,
        peer_class=peer_class,
        metric_family="frankengit_process_uptime_seconds",
        injected_failure=injected_failure,
        alert=None,
        refusal_cause=None,
        detail="metrics_ok",
    )
    return True


def probe_import_queue(
    *,
    sha: str,
    queue_url: str | None,
    token: str | None,
    timeout: float,
    injected_failure: str | None,
) -> bool:
    started = time.monotonic()
    if not queue_url:
        emit(
            sha=sha,
            probe="import_queue",
            outcome="not_configured",
            elapsed_ms=int((time.monotonic() - started) * 1000),
            peer_class="none",
            metric_family="frankengit_imports_total",
            injected_failure=injected_failure,
            alert=None,
            refusal_cause=None,
            detail="no import queue endpoint configured yet",
        )
        return True
    peer_class = classify_peer(queue_url)
    status, _, err = http_get(queue_url, token=token, timeout=timeout)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if status != 200:
        emit(
            sha=sha,
            probe="import_queue",
            outcome="failed",
            elapsed_ms=elapsed_ms,
            peer_class=peer_class,
            metric_family="frankengit_imports_total",
            injected_failure=injected_failure,
            alert="FrankenGitImportFailed",
            refusal_cause=err or f"unexpected_status_{status}",
            detail=f"GET {queue_url} returned {status}",
        )
        return False
    emit(
        sha=sha,
        probe="import_queue",
        outcome="pass",
        elapsed_ms=elapsed_ms,
        peer_class=peer_class,
        metric_family="frankengit_imports_total",
        injected_failure=injected_failure,
        alert=None,
        refusal_cause=None,
        detail="import_queue_ok",
    )
    return True


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="External synthetic status probes for FrankenGit (NDJSON output)."
    )
    parser.add_argument("--repo-url", required=True, help="Probe repository Smart HTTP URL")
    parser.add_argument("--ui-url", default=None, help="Root UI URL (default: <origin>/ui/)")
    parser.add_argument("--metrics-url", default=None, help="Optional /metrics URL to probe")
    parser.add_argument(
        "--import-queue-url",
        default=None,
        help="Optional import-queue health URL (omitted emits not_configured)",
    )
    parser.add_argument("--token", default=None, help="Bearer token for authenticated probes")
    parser.add_argument("--token-file", default=None, help="Path to file containing 64-hex bearer token")
    parser.add_argument("--probe-ref", default="refs/heads/status-probe", help="Git ref updated by push probe")
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-probe timeout seconds")
    parser.add_argument("--sha", default=None, help="Override commit SHA emitted in NDJSON")
    parser.add_argument("--injected-failure", default=None, help="Optional injected-failure tag for tests")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    sha = args.sha or git_head_sha()
    token = args.token
    if not token and args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()

    ui_url = args.ui_url
    if not ui_url:
        parts = urllib.parse.urlsplit(args.repo_url)
        ui_url = f"{parts.scheme}://{parts.netloc}/ui/"

    ok = True
    ok = probe_git_clone_push(
        sha=sha,
        repo_url=args.repo_url,
        token=token,
        probe_ref=args.probe_ref,
        timeout=args.timeout,
        injected_failure=args.injected_failure,
    ) and ok
    ok = probe_ui_shell(
        sha=sha,
        ui_url=ui_url,
        token=token,
        timeout=args.timeout,
        injected_failure=args.injected_failure,
    ) and ok
    if args.metrics_url:
        ok = probe_metrics_health(
            sha=sha,
            metrics_url=args.metrics_url,
            token=token if classify_peer(args.metrics_url) != "loopback" else None,
            timeout=args.timeout,
            injected_failure=args.injected_failure,
        ) and ok
    ok = probe_import_queue(
        sha=sha,
        queue_url=args.import_queue_url,
        token=token,
        timeout=args.timeout,
        injected_failure=args.injected_failure,
    ) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
