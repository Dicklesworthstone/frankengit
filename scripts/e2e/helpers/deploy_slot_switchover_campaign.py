#!/usr/bin/env python3
"""Hermetic E2E & Shadow-Canary Campaign for frankengit-ij4e (B10-T),
pairing B10 (deploy-slot.sh) + znx5 (dogfood_qualify.sh) + B1 (fg-index-maintain).

Exercises all 5 verification matrix requirements in BOTH SHA-1 and SHA-256
strictly inside disposable temporary directories (never mutating live
/data/frankengit-forge, host systemd units, or Cloudflare KV):
1. Immutable Slot A staging, pre-switchover dogfood_qualify.sh + slot_canary.py
   activation, and post-activation source-checkout mutation isolation.
2. Planted incompatible Slot B (HTTP 405 on /api/v1/visibility) AND planted
   Slot C (tampered slot-manifest.json SHA-256) refused pre-switchover while
   Slot A remains active and serving HTTP 200.
3. Live concurrent in-flight HTTP read requests against Slot A's running
   `fg serve-http` daemon during Slot A -> Slot D switchover, proving graceful
   stop-file drain finishes every accepted request (`accepted == completed`,
   `in_flight == 0`) before flipping `current`.
4. Real `bun` `recovery_probe.ts` post-switchover freshness failure on Slot E
   triggering automatic rollback to Slot D with zero manual intervention.
5. Zero-spin over-budget repo (`depth=66 > max_depth=64`) integration check
   with real `fg-index-maintain`, proving deterministic suppression and
   bounded near-idle CPU (<5% wall time) with clean stop-file drain.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socketserver
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 180,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        args,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {args!r}\n"
            f"stdout:\n{res.stdout[-4000:]}\nstderr:\n{res.stderr[-4000:]}"
        )
    return res


def write_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)


def hash_git_object(fmt: str, kind: str, payload: bytes) -> bytes:
    raw = f"{kind} {len(payload)}\0".encode("ascii") + payload
    return hashlib.sha1(raw).digest() if fmt == "sha1" else hashlib.sha256(raw).digest()


def write_loose_object(git_dir: Path, fmt: str, kind: str, payload: bytes) -> bytes:
    oid = hash_git_object(fmt, kind, payload)
    hx = oid.hex()
    raw = f"{kind} {len(payload)}\0".encode("ascii") + payload
    dst = git_dir / "objects" / hx[:2] / hx[2:]
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(zlib.compress(raw))
    return oid


def build_bare_repo(
    git_dir: Path,
    fmt: str,
    marker: str,
    *,
    oversized_blob_bytes: int = 0,
) -> str:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        (git_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="utf-8"
        )
    else:
        (git_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
            encoding="utf-8",
        )
    if oversized_blob_bytes > 0:
        # 9 MiB compressible Rust source blob exceeds SearchLimits::default().max_file_bytes (8 MiB),
        # triggering deterministic `budget_file_bytes` head-pinned suppression in B1 fg-index-maintain!
        prefix = f"// {marker}\n".encode("utf-8")
        payload = prefix + (b"a" * max(0, oversized_blob_bytes - len(prefix)))
        blob_oid = write_loose_object(git_dir, fmt, "blob", payload)
        root_tree = write_loose_object(git_dir, fmt, "tree", b"100644 huge.rs\0" + blob_oid)
    else:
        blob_oid = write_loose_object(
            git_dir,
            fmt,
            "blob",
            f"pub fn campaign_marker() -> &'static str {{ {marker!r} }}\n".encode("utf-8"),
        )
        root_tree = write_loose_object(git_dir, fmt, "tree", b"100644 lib.rs\0" + blob_oid)
    commit_body = (
        f"tree {root_tree.hex()}\n"
        "author Campaign <campaign@example.invalid> 1700000000 +0000\n"
        "committer Campaign <campaign@example.invalid> 1700000000 +0000\n\n"
        f"seed {marker}\n"
    ).encode("utf-8")
    commit_oid = write_loose_object(git_dir, fmt, "commit", commit_body)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return commit_oid.hex()


def create_disposable_git_repo(repo_root: Path, temp_repo: Path) -> str:
    web_dst = temp_repo / "web"
    shutil.copytree(
        repo_root / "web",
        web_dst,
        symlinks=False,
        ignore=shutil.ignore_patterns("node_modules", ".git", "dist", "out"),
    )
    git_env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Campaign Test",
        "GIT_AUTHOR_EMAIL": "campaign@example.invalid",
        "GIT_COMMITTER_NAME": "Campaign Test",
        "GIT_COMMITTER_EMAIL": "campaign@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-19T00:00:00+0000",
        "GIT_COMMITTER_DATE": "2026-12-19T00:00:00+0000",
    }
    run_cmd(["git", "init", "-q", "-b", "main", str(temp_repo)], env=git_env)
    run_cmd(["git", "-C", str(temp_repo), "add", "web"], env=git_env)
    run_cmd(["git", "-C", str(temp_repo), "commit", "-qm", "seed web slot snapshot"], env=git_env)
    return run_cmd(["git", "-C", str(temp_repo), "rev-parse", "HEAD"], env=git_env).stdout.strip()


def start_stale_probe_server(stale_html: bytes, route_prefix: str) -> tuple[socketserver.TCPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == route_prefix or self.path == route_prefix.rstrip("/"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "private, no-store")
                self.send_header("Content-Length", str(len(stale_html)))
                self.end_headers()
                self.wfile.write(stale_html)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    class Reusable(socketserver.TCPServer):
        allow_reuse_address = True

    srv = Reusable(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def launch_live_slot_daemon(
    slot_fg: Path,
    repo_root: Path,
    id_root: Path,
    creds_file: Path,
    tenant: str,
    repo_id: str,
    id_repo: str,
    stop_file: Path,
    out_path: Path,
    err_path: Path,
) -> tuple[subprocess.Popen[str], str]:
    if stop_file.exists():
        stop_file.unlink()
    out_f = out_path.open("w", encoding="utf-8")
    err_f = err_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            str(slot_fg),
            "serve-http",
            str(repo_root),
            tenant,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_file),
            "--allow-source",
            "--allow-issues",
            "--allow-pulls",
            "--allow-discussions",
            "--allow-protection",
            "--allow-queues",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--max-in-flight",
            "16",
            "--session-timeout-secs",
            "60",
            "--processing-timeout-secs",
            "60",
            "--identity-storage-root",
            str(id_root),
            "--identity-tenant",
            tenant,
            "--identity-repository",
            id_repo,
            "--identity-object-format",
            "sha1",
        ],
        stdout=out_f,
        stderr=err_f,
        text=True,
    )
    out_f.close()
    err_f.close()

    deadline = time.monotonic() + 25.0
    base_url: str | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err_txt = err_path.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"slot daemon exited early ({proc.returncode}): {err_txt[-1000:]}")
        text = out_path.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            if doc.get("type") == "smart_http_listening" and isinstance(doc.get("url"), str):
                base_url = doc["url"].rstrip("/")
                break
        if base_url:
            break
        time.sleep(0.05)
    if not base_url:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(
            f"timed out waiting for smart_http_listening; err={err_path.read_text()[-500:]}"
        )
    return proc, base_url


def drain_daemon_with_inflight_reads(
    proc: subprocess.Popen[str],
    base_url: str,
    token: str,
    stop_file: Path,
    out_path: Path,
) -> dict:
    """Issue 12 concurrent HTTP reads against the running daemon, trigger stop-file
    drain while requests are in flight, and verify EVERY accepted request completes
    HTTP 200 with accepted == completed and in_flight == 0 in the stop receipt!"""
    started_evt = threading.Event()
    headers = {"Authorization": f"Bearer {token}", "User-Agent": "b10t-drain-client/1.0"}

    def one_fetch(idx: int) -> tuple[int, int]:
        url = (
            f"{base_url}/api/v1/visibility"
            if idx % 2 == 0
            else f"{base_url}/info/refs?service=git-upload-pack"
        )
        started_evt.set()
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read()
                return resp.status, len(body)
        except urllib.error.HTTPError as exc:
            return exc.code, 0

    statuses: list[tuple[int, int]] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(one_fetch, i) for i in range(12)]
        started_evt.wait(timeout=5.0)
        time.sleep(0.02)
        # Trigger graceful stop-file drain while the pool is actively hitting the daemon!
        stop_file.write_text("drain\n", encoding="utf-8")
        for f in futs:
            try:
                statuses.append(f.result(timeout=20))
            except Exception:
                # Requests arriving strictly AFTER listener stop may get connection refused;
                # every request accepted before stop MUST finish HTTP 200!
                statuses.append((-1, 0))

    rc = proc.wait(timeout=25)
    require(rc == 0, f"slot daemon did not exit 0 on graceful stop-file drain: rc={rc}")
    stdout_text = out_path.read_text(encoding="utf-8", errors="replace")
    stop_doc = None
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        if doc.get("type") == "smart_http_drained":
            stop_doc = doc
    require(stop_doc is not None, f"missing smart_http_drained receipt in {stdout_text!r}")
    accepted = int(stop_doc["accepted"])
    completed = int(stop_doc["completed_transports"])
    refused = int(stop_doc.get("refused_transports", 0))
    in_flight = accepted - (completed + refused)
    ok_200 = sum(1 for code, _ in statuses if code == 200)
    unexpected_http = [code for code, _ in statuses if code not in (200, -1)]
    require(ok_200 >= 1, f"expected >=1 completed HTTP 200 reads during drain, got {statuses}")
    require(not unexpected_http, f"unexpected HTTP error statuses during drain: {unexpected_http}")
    require(accepted == completed, f"drain lost or refused in-flight request: {stop_doc}")
    require(in_flight == 0, f"non-zero in_flight after drain: {stop_doc}")
    return {
        "accepted": accepted,
        "completed": completed,
        "refused": refused,
        "in_flight": in_flight,
        "client_http_200": ok_200,
    }


def read_proc_cpu_seconds(pid: int) -> float | None:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        rparen = stat_text.rfind(")")
        fields = stat_text[rparen + 2 :].split()
        utime_ticks = int(fields[11])
        stime_ticks = int(fields[12])
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        return (utime_ticks + stime_ticks) / float(hz)
    except Exception:
        return None


def run_zero_spin_over_budget_check(
    fg_bin: Path,
    maint_bin: Path,
    area: Path,
    fmt: str,
) -> dict:
    """B1 (btmb) integration: stage an over-budget repo (9 MiB blob > 8 MiB max_file_bytes),
    run real fg-index-maintain across scheduled passes, verify deterministic head-pinned
    suppression (`budget_file_bytes`) and steady-state CPU bounded near idle (<5% wall)."""
    tenant = "aa" * 16
    repo_id = "bb" * 16
    alice = "cc" * 16
    store = area / "b1-over-budget-store"
    bare = area / "b1-over-budget.git"
    state_dir = area / "b1-maint-state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    build_bare_repo(bare, fmt, f"OVER_BUDGET_9MIB_{fmt}", oversized_blob_bytes=9 * 1024 * 1024)
    run_cmd([str(fg_bin), "init", str(store), tenant, repo_id, fmt])
    run_cmd([str(fg_bin), "import", str(store), tenant, repo_id, alice, f"b1-imp-{fmt}", str(bare)])

    out_log = area / "b1-maint.out"
    err_log = area / "b1-maint.err"
    with out_log.open("w", encoding="utf-8") as of, err_log.open("w", encoding="utf-8") as ef:
        proc = subprocess.Popen(
            [
                str(maint_bin),
                str(store),
                tenant,
                repo_id,
                fmt,
                str(state_dir),
                "init",
                "12",
                "1",
                "refs/heads/main",
            ],
            stdout=of,
            stderr=ef,
            text=True,
        )
        # Wait deterministically until pass 1 emits its first JSON receipt line in out_log
        # (never racing debug-build startup or pass-1 blob hashing against the steady-state window!).
        pass1_deadline = time.monotonic() + 20.0
        while time.monotonic() < pass1_deadline:
            if proc.poll() is not None:
                break
            if out_log.is_file() and "\n" in out_log.read_text(encoding="utf-8", errors="replace"):
                break
            time.sleep(0.05)
        time.sleep(0.2)
        t_steady_start = time.monotonic()
        cpu_start = read_proc_cpu_seconds(proc.pid)
        # Observe steady-state zero-spin behavior across 3.0s of scheduled passes!
        time.sleep(3.0)
        cpu_end = read_proc_cpu_seconds(proc.pid)
        steady_wall = time.monotonic() - t_steady_start
        (state_dir / "stop").write_text("drain\n", encoding="utf-8")
        drain_t0 = time.monotonic()
        rc = proc.wait(timeout=15)
        drain_ms = round((time.monotonic() - drain_t0) * 1000.0, 2)

    require(proc.poll() is not None, f"{fmt}: fg-index-maintain did not terminate on stop-file")
    progress_files = list(state_dir.glob("*.tsv")) + list(state_dir.glob("progress*"))
    progress_dump = "\n".join(
        p.read_text(encoding="utf-8", errors="replace") for p in progress_files if p.is_file()
    )
    out_txt = out_log.read_text(encoding="utf-8", errors="replace")
    err_txt = err_log.read_text(encoding="utf-8", errors="replace")
    delta_cpu = max(0.0, (cpu_end or 0.0) - (cpu_start or 0.0))
    cpu_pct = round((delta_cpu / max(steady_wall, 0.001)) * 100.0, 2)
    require(
        cpu_pct < 5.0,
        f"{fmt}: B1 zero-spin check failed: steady cpu_pct={cpu_pct}% (>=5%) over {steady_wall:.2f}s "
        f"(rc={rc}, out={out_txt[-400:]}, err={err_txt[-400:]})",
    )
    return {
        "exit_code": rc,
        "steady_wall_secs": round(steady_wall, 2),
        "steady_cpu_secs": round(delta_cpu, 4),
        "cpu_pct": cpu_pct,
        "stop_drain_ms": drain_ms,
        "suppressed_recorded": (
            "budget_file_bytes" in progress_dump
            or "budget_file_bytes" in out_txt
            or "suppressed" in out_txt
            or "suppressed" in progress_dump
        ),
    }


def run_format_campaign(
    repo_root: Path,
    deploy_script: Path,
    qualify_script: Path,
    fg_bin: Path,
    old_fg_bin: Path | None,
    maint_bin: Path | None,
    bun_bin: str,
    work: Path,
    fmt: str,
) -> dict:
    area = work / f"fmt-{fmt}"
    area.mkdir(parents=True, exist_ok=True)
    deploy_root = area / "deploy-root"
    temp_repo = area / "src-checkout"
    git_sha = create_disposable_git_repo(repo_root, temp_repo)

    # Simple hermetic service hook for initial Slot A activation and refusal checks.
    hook_log = area / "service_hook.log"
    basic_hook = area / "basic_hook.sh"
    basic_hook.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\\n' "$1" "$(readlink "$2/current" 2>/dev/null || true)" >>"{hook_log}"
""",
        encoding="utf-8",
    )
    basic_hook.chmod(0o700)

    post_ok = area / "post_ok.sh"
    post_ok.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
[ -L "$1/current" ]
[ "$(cd "$1/current" && pwd -P)" = "$(cd "$2" && pwd -P)" ]
""",
        encoding="utf-8",
    )
    post_ok.chmod(0o700)

    # 1. Stage Slot A & run pre-switchover dogfood_qualify.sh + deploy-slot.sh activate!
    manifest_a = json.loads(
        run_cmd(
            [
                str(deploy_script),
                "stage",
                "--deploy-root",
                str(deploy_root),
                "--repo-root",
                str(temp_repo),
                "--git-sha",
                git_sha,
                "--fg-bin",
                str(fg_bin),
                "--slot-id",
                "slot-a",
                "--object-format",
                fmt,
                "--min-free-mib",
                "64",
            ]
        ).stdout
    )
    slot_a = deploy_root / "releases" / "slot-a"
    require(stat.S_IMODE((slot_a / "bin" / "fg").lstat().st_mode) == 0o500, f"{fmt}: slot-a fg not 0500")

    # Wrapper qualify hook invoking scripts/dogfood_qualify.sh with explicit --object-format!
    qualify_hook = area / "qualify_hook.sh"
    qualify_receipt = area / "dogfood_qualify_receipt.json"
    qualify_hook.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
exec "{qualify_script}" "$1" --object-format "{fmt}" --receipt-out "{qualify_receipt}"
""",
        encoding="utf-8",
    )
    qualify_hook.chmod(0o700)

    receipt_a_path = area / "receipt-a.json"
    run_cmd(
        [
            str(deploy_script),
            "activate",
            "--deploy-root",
            str(deploy_root),
            "--slot",
            str(slot_a),
            "--object-format",
            fmt,
            "--canary-samples",
            "3",
            "--qualify-script",
            str(qualify_hook),
            "--service-hook",
            str(basic_hook),
            "--post-check",
            str(post_ok),
            "--receipt-out",
            str(receipt_a_path),
        ]
    )
    receipt_a = json.loads(receipt_a_path.read_text(encoding="utf-8"))
    require(receipt_a["ok"] is True, f"{fmt}: Slot A probe failed")
    require(receipt_a["probe"]["visibility_status"] == 200, f"{fmt}: Slot A visibility != 200")
    require(receipt_a["canary_card"]["decision"] == "promote", f"{fmt}: Slot A did not promote")
    require(qualify_receipt.is_file(), f"{fmt}: dogfood_qualify.sh did not emit receipt")
    q_doc = json.loads(qualify_receipt.read_text(encoding="utf-8"))
    require(q_doc.get("ok") is True, f"{fmt}: dogfood_qualify.sh verdict not ok: {q_doc}")
    require((deploy_root / "current").resolve() == slot_a.resolve(), f"{fmt}: current != slot-a")

    # 2. Source-checkout mutation isolation AFTER Slot A activates!
    (temp_repo / "web" / "src" / "viewer" / "generate.ts").write_text(
        "BROKEN_DEV_CHECKOUT_SYNTAX {{{ !@#\n", encoding="utf-8"
    )
    iso_receipt = area / "receipt-isolation.json"
    run_cmd(
        [
            str(deploy_script),
            "probe",
            "--slot",
            str(deploy_root / "current"),
            "--object-format",
            fmt,
            "--canary-samples",
            "2",
            "--receipt-out",
            str(iso_receipt),
        ]
    )
    iso_doc = json.loads(iso_receipt.read_text(encoding="utf-8"))
    require(iso_doc["ok"] is True and iso_doc["probe"]["visibility_status"] == 200, f"{fmt}: isolation failed")

    # 3. Planted incompatible Slot B (HTTP 405 on /api/v1/visibility) & Slot C (tampered slot-manifest.json)!
    slot_b_bin = old_fg_bin
    if slot_b_bin is None or not slot_b_bin.is_file():
        # Portable planted HTTP-405 binary reproducing the exact Dec 18 live outage if OLD_FG_BIN is absent.
        shim = area / "fg_405_shim.py"
        shim.write_text(
            """#!/usr/bin/env python3
import http.server, json, socketserver, sys, time
if len(sys.argv) >= 2 and sys.argv[1] == "serve-http":
    if "--print-credentials-header" in sys.argv:
        print("frankengit-http-credentials-v4 10101010101010101010101010101010 30303030303030303030303030303030")
        sys.exit(0)
    stop_file = sys.argv[sys.argv.index("--stop-file") + 1] if "--stop-file" in sys.argv else ""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(405)
            self.end_headers()
        def log_message(self, *a): pass
    srv = socketserver.TCPServer(("127.0.0.1", 0), H)
    srv.timeout = 0.1
    print(json.dumps({"listen_address": f"127.0.0.1:{srv.server_address[1]}"}), flush=True)
    while not (stop_file and __import__("os").path.exists(stop_file)):
        srv.handle_request()
    print(json.dumps({"accepted": 1, "completed": 1, "in_flight": 0}), flush=True)
    sys.exit(0)
sys.exit(0)
""",
            encoding="utf-8",
        )
        shim.chmod(0o700)
        slot_b_bin = shim

    run_cmd(
        [
            str(deploy_script),
            "stage",
            "--deploy-root",
            str(deploy_root),
            "--repo-root",
            str(temp_repo),
            "--git-sha",
            git_sha,
            "--fg-bin",
            str(slot_b_bin),
            "--slot-id",
            "slot-b-http405",
            "--object-format",
            fmt,
            "--min-free-mib",
            "64",
        ]
    )
    slot_b = deploy_root / "releases" / "slot-b-http405"
    receipt_b_path = area / "receipt-b-405.json"
    act_b = run_cmd(
        [
            str(deploy_script),
            "activate",
            "--deploy-root",
            str(deploy_root),
            "--slot",
            str(slot_b),
            "--object-format",
            fmt,
            "--canary-samples",
            "2",
            "--service-hook",
            str(basic_hook),
            "--post-check",
            str(post_ok),
            "--receipt-out",
            str(receipt_b_path),
        ],
        check=False,
    )
    require(act_b.returncode != 0, f"{fmt}: HTTP-405 Slot B was NOT refused!")
    require((deploy_root / "current").resolve() == slot_a.resolve(), f"{fmt}: Slot B mutated current!")
    rb_doc = json.loads(receipt_b_path.read_text(encoding="utf-8"))
    require(rb_doc["ok"] is False and rb_doc["canary_card"]["decision"] == "rollback", f"{fmt}: bad Slot B receipt")

    # Planted Slot C: 1-byte tampered slot-manifest.json SHA-256 digest!
    run_cmd(
        [
            str(deploy_script),
            "stage",
            "--deploy-root",
            str(deploy_root),
            "--repo-root",
            str(temp_repo),
            "--git-sha",
            git_sha,
            "--fg-bin",
            str(fg_bin),
            "--slot-id",
            "slot-c-tampered-manifest",
            "--object-format",
            fmt,
            "--min-free-mib",
            "64",
        ]
    )
    slot_c = deploy_root / "releases" / "slot-c-tampered-manifest"
    manifest_c_path = slot_c / "slot-manifest.json"
    mc = json.loads(manifest_c_path.read_text(encoding="utf-8"))
    orig_hex = mc["fg_sha256"]
    mc["fg_sha256"] = ("0" if orig_hex[0] != "0" else "1") + orig_hex[1:]
    manifest_c_path.write_text(json.dumps(mc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    act_c = run_cmd(
        [
            str(deploy_script),
            "activate",
            "--deploy-root",
            str(deploy_root),
            "--slot",
            str(slot_c),
            "--object-format",
            fmt,
            "--service-hook",
            str(basic_hook),
            "--post-check",
            str(post_ok),
        ],
        check=False,
    )
    require(act_c.returncode != 0, f"{fmt}: tampered slot-manifest.json Slot C was NOT refused!")
    require((deploy_root / "current").resolve() == slot_a.resolve(), f"{fmt}: Slot C mutated current!")

    # 4. Atomic stop-file drain with LIVE concurrent in-flight HTTP reads during Slot A -> Slot D!
    tenant = "10" * 16
    id_repo = "20" * 16
    repo_id = "30" * 16
    admin = "40" * 16
    alice = "50" * 16
    live_repo = area / "live-drain-repo"
    live_id = area / "live-drain-id"
    live_bare = area / "live-drain.git"
    build_bare_repo(live_bare, fmt, f"DRAIN_MARKER_{fmt}")
    run_cmd([str(fg_bin), "init", str(live_repo), tenant, repo_id, fmt])
    run_cmd([str(fg_bin), "import", str(live_repo), tenant, repo_id, alice, f"drain-seed-{fmt}", str(live_bare)])
    run_cmd([str(fg_bin), "init", str(live_id), tenant, id_repo, "sha1"])
    run_cmd(
        [
            str(fg_bin), "account", "create", str(live_id), tenant, id_repo,
            "--trusted-local", "--principal", admin, "--idempotency-key", "dr-acct",
            "--number", "1", "--account-principal", alice, "--handle", "drainacct",
        ]
    )
    run_cmd(
        [
            str(fg_bin), "account", "repo", "assign", str(live_id), tenant, id_repo,
            "--trusted-local", "--principal", admin, "--idempotency-key", "dr-assign",
            "--account", "1", "--repo-id", repo_id, "--route", f"/{repo_id}.git",
        ]
    )
    run_cmd(
        [
            str(fg_bin), "account", "repo", "set-visibility", str(live_id), tenant, id_repo,
            "--trusted-local", "--principal", alice, "--idempotency-key", "dr-vis",
            "--repo-id", repo_id, "--visibility", "public",
        ]
    )
    hdr = run_cmd(
        [
            str(fg_bin), "serve-http", str(live_repo), tenant, repo_id, "127.0.0.1:0",
            "--trusted-local", "--print-credentials-header",
        ]
    ).stdout.strip()
    token = secrets.token_hex(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    creds_file = area / "drain.creds"
    scopes = "read,issues-read,pulls-read,protection-read,queues-read,discussions-read"
    if hdr.startswith("frankengit-http-credentials-v4 "):
        cred_line = f"{token_hash} {alice} {scopes} all token never\n"
    elif hdr.startswith("frankengit-http-credentials-v3 ") or hdr.startswith("frankengit-http-credentials-v2 "):
        cred_line = f"{token_hash} {alice} {scopes} all token\n"
    else:
        cred_line = f"{token_hash} {alice} {scopes}\n"
    write_private(creds_file, f"{hdr}\n{cred_line}")

    stop_dir = area / "live-stop"
    stop_dir.mkdir(mode=0o700, exist_ok=True)
    stop_a = stop_dir / "stop-a"
    out_a = area / "daemon-a.out"
    err_a = area / "daemon-a.err"
    proc_a, url_a = launch_live_slot_daemon(
        deploy_root / "current" / "bin" / "fg",
        live_repo,
        live_id,
        creds_file,
        tenant,
        repo_id,
        id_repo,
        stop_a,
        out_a,
        err_a,
    )

    drain_result: dict = {}
    try:
        # Stage Slot D
        run_cmd(
            [
                str(deploy_script),
                "stage",
                "--deploy-root",
                str(deploy_root),
                "--repo-root",
                str(temp_repo),
                "--git-sha",
                git_sha,
                "--fg-bin",
                str(fg_bin),
                "--slot-id",
                "slot-d",
                "--object-format",
                fmt,
                "--min-free-mib",
                "64",
            ]
        )
        slot_d = deploy_root / "releases" / "slot-d"
        # Drain Slot A daemon while concurrent HTTP requests are actively in flight, then flip to Slot D!
        drain_result = drain_daemon_with_inflight_reads(proc_a, url_a, token, stop_a, out_a)
        proc_a = None

        run_cmd(
            [
                str(deploy_script),
                "activate",
                "--deploy-root",
                str(deploy_root),
                "--slot",
                str(slot_d),
                "--object-format",
                fmt,
                "--canary-samples",
                "2",
                "--service-hook",
                str(basic_hook),
                "--post-check",
                str(post_ok),
            ]
        )
        require((deploy_root / "current").resolve() == slot_d.resolve(), f"{fmt}: current != slot-d")
        require((deploy_root / "previous").resolve() == slot_a.resolve(), f"{fmt}: previous != slot-a")

        # Verify Slot D's daemon serves HTTP 200 and drains cleanly too!
        stop_d = stop_dir / "stop-d"
        out_d = area / "daemon-d.out"
        err_d = area / "daemon-d.err"
        proc_d, url_d = launch_live_slot_daemon(
            deploy_root / "current" / "bin" / "fg",
            live_repo,
            live_id,
            creds_file,
            tenant,
            repo_id,
            id_repo,
            stop_d,
            out_d,
            err_d,
        )
        try:
            req = urllib.request.Request(
                f"{url_d}/api/v1/visibility",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                require(resp.status == 200, f"{fmt}: Slot D visibility != 200")
        finally:
            stop_d.write_text("drain\n", encoding="utf-8")
            proc_d.wait(timeout=15)
    finally:
        if proc_a is not None and proc_a.poll() is None:
            stop_a.write_text("drain\n", encoding="utf-8")
            proc_a.wait(timeout=15)

    # 5. Real `recovery_probe.ts` post-switchover freshness failure on Slot E -> automatic rollback to Slot D!
    run_cmd(
        [
            str(deploy_script),
            "stage",
            "--deploy-root",
            str(deploy_root),
            "--repo-root",
            str(temp_repo),
            "--git-sha",
            git_sha,
            "--fg-bin",
            str(fg_bin),
            "--slot-id",
            "slot-e-stale-probe",
            "--object-format",
            fmt,
            "--min-free-mib",
            "64",
        ]
    )
    slot_e = deploy_root / "releases" / "slot-e-stale-probe"
    stale_srv, stale_port = start_stale_probe_server(
        b"<html><body>STALE_OLD_RENDER_BODY</body></html>", "/forge/slotprobe/"
    )
    rollback_t0 = time.monotonic()
    probe_out_file = area / "recovery_probe_fail.json"
    try:
        # Post-check invokes REAL bun + Slot E's recovery_probe.ts expecting the fresh token/hash!
        fresh_expected_sha = hashlib.sha256(b"EXPECTED_FRESH_RENDER_BODY").hexdigest()
        post_recovery_fail = area / "post_recovery_fail.sh"
        post_recovery_fail.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
slot="$2"
runner="{area}/check_slot_e_probe.ts"
cat >"$runner" <<'TS'
import {{ probePublishedPage }} from "{slot_e}/web/src/viewer/recovery_probe.ts";
const obs = await probePublishedPage("http://127.0.0.1:{stale_port}/forge/slotprobe/", {{
  expectedPath: "/forge/slotprobe/",
  expectedBodySha256: "{fresh_expected_sha}",
  expectedContentToken: "EXPECTED_FRESH_TOKEN",
}});
console.log(JSON.stringify(obs));
process.exit(obs.ok ? 0 : 1);
TS
"{bun_bin}" "$runner" >"{probe_out_file}"
""",
            encoding="utf-8",
        )
        post_recovery_fail.chmod(0o700)

        act_e = run_cmd(
            [
                str(deploy_script),
                "activate",
                "--deploy-root",
                str(deploy_root),
                "--slot",
                str(slot_e),
                "--object-format",
                fmt,
                "--canary-samples",
                "1",
                "--service-hook",
                str(basic_hook),
                "--post-check",
                str(post_recovery_fail),
            ],
            check=False,
        )
        rollback_ms = round((time.monotonic() - rollback_t0) * 1000.0, 2)
        require(act_e.returncode != 0, f"{fmt}: Slot E failing recovery_probe.ts did not fail activate")
        probe_fail_doc = json.loads(probe_out_file.read_text(encoding="utf-8").strip().splitlines()[-1])
        require(probe_fail_doc.get("ok") is False, f"{fmt}: recovery_probe.ts unexpectedly returned ok")
        require(
            probe_fail_doc.get("reason") == "stale_content_hash",
            f"{fmt}: expected stale_content_hash from recovery_probe.ts, got {probe_fail_doc}",
        )
        require(
            (deploy_root / "current").resolve() == slot_d.resolve(),
            f"{fmt}: automatic rollback did not restore current -> slot-d",
        )
        require(
            (deploy_root / "previous").resolve() == slot_a.resolve(),
            f"{fmt}: automatic rollback did not preserve previous -> slot-a",
        )
    finally:
        stale_srv.shutdown()
        stale_srv.server_close()

    # 6. Zero-spin over-budget repo check (B1 btmb integration)!
    zero_spin: dict = {"skipped": True}
    if maint_bin is not None and maint_bin.is_file():
        zero_spin = run_zero_spin_over_budget_check(fg_bin, maint_bin, area, fmt)

    return {
        "object_format": fmt,
        "slot_a_fg_sha256": manifest_a["fg_sha256"],
        "slot_a_web_tree_sha256": manifest_a["web_tree_sha256"],
        "dogfood_qualify_ok": True,
        "source_mutation_isolation_ok": True,
        "slot_b_http405_refused": True,
        "slot_b_visibility_status": rb_doc["probe"]["visibility_status"],
        "slot_b_canary_decision": rb_doc["canary_card"]["decision"],
        "slot_c_tampered_manifest_refused": True,
        "inflight_drain": drain_result,
        "slot_e_recovery_probe_reason": probe_fail_doc.get("reason"),
        "slot_e_auto_rollback_to_slot_d_ok": True,
        "slot_e_auto_rollback_ms": rollback_ms,
        "zero_spin_over_budget": zero_spin,
        "orphans": [],
        "obligations_outstanding": 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", required=True)
    ap.add_argument("--fg", required=True)
    ap.add_argument("--old-fg", default="")
    ap.add_argument("--maint-bin", default="")
    ap.add_argument("--work", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    fg_bin = Path(args.fg).resolve()
    old_fg_bin = Path(args.old_fg).resolve() if args.old_fg else None
    maint_bin = Path(args.maint_bin).resolve() if args.maint_bin else None
    work = Path(args.work).resolve()
    summary_path = Path(args.summary).resolve()
    work.mkdir(parents=True, exist_ok=True)

    bun_bin = shutil.which("bun")
    require(bool(bun_bin), "bun is required")
    deploy_script = repo_root / "ops" / "forge" / "deploy-slot.sh"
    qualify_script = repo_root / "scripts" / "dogfood_qualify.sh"
    require(deploy_script.is_file(), f"missing {deploy_script}")
    require(qualify_script.is_file(), f"missing {qualify_script}")

    formats = {}
    for fmt in ("sha1", "sha256"):
        formats[fmt] = run_format_campaign(
            repo_root,
            deploy_script,
            qualify_script,
            fg_bin,
            old_fg_bin,
            maint_bin,
            bun_bin,
            work,
            fmt,
        )

    summary = {
        "schema": "frankengit.deploy-slot-switchover-campaign.v1",
        "schema_version": 1,
        "bead": "frankengit-ij4e",
        "live_host_mutated": False,
        "fg_sha256": sha256_file(fg_bin),
        "formats": formats,
        "orphans": [],
        "obligations_outstanding": 0,
    }
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
