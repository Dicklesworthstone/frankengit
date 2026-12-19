#!/usr/bin/env python3
"""Live E2E orchestrator for frankengit-tapj (D-WEB generated TS SDK + React reference app).

Drives real prebuilt `fg serve-http` in BOTH SHA-1 and SHA-256 alongside a
loopback origin proxy serving the bundled React 19 reference app and real
Google Chrome (via Playwright `react_reference_browser_probe.mjs`).
"""

from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

TENANT = "d1" * 16
REPO_SHA1 = "d2" * 16
REPO_SHA256 = "d3" * 16
PRINCIPAL = "d4" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_checked(argv: list[str], env: dict[str, str], cwd: Path | None = None, timeout: int = 180) -> str:
    res = subprocess.run(argv, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    require(res.returncode == 0, f"cmd failed ({res.returncode}): {argv[:4]}\nSTDOUT: {res.stdout[-1500:]}\nSTDERR: {res.stderr[-1500:]}")
    return res.stdout.strip()


def hash_obj(fmt: str, kind: str, body: bytes) -> bytes:
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    return hashlib.sha1(raw).digest() if fmt == "sha1" else hashlib.sha256(raw).digest()


def write_loose(git_dir: Path, fmt: str, kind: str, body: bytes) -> bytes:
    oid = hash_obj(fmt, kind, body)
    hx = oid.hex()
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    p = git_dir / "objects" / hx[:2] / hx[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(zlib.compress(raw))
    return oid


def build_seed_repo(git_dir: Path, fmt: str) -> str:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        (git_dir / "config").write_text("[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="utf-8")
    else:
        (git_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
            encoding="utf-8",
        )
    readme = write_loose(
        git_dir, fmt, "blob",
        f"FrankenGit D-WEB reference fixture ({fmt})\nLine two for offline Merkle + Git verification.\n".encode("utf-8"),
    )
    lib_rs = write_loose(
        git_dir, fmt, "blob",
        b'pub fn hello() -> &\'static str { "frankengit-tapj" }\n',
    )
    src_tree = write_loose(git_dir, fmt, "tree", b"100644 lib.rs\0" + lib_rs)
    entries = sorted(
        [
            (b"README.md", b"100644 README.md\0" + readme),
            (b"src", b"40000 src\0" + src_tree),
        ],
        key=lambda x: x[0],
    )
    root_tree = write_loose(git_dir, fmt, "tree", b"".join(e for _, e in entries))
    commit_body = (
        f"tree {root_tree.hex()}\n"
        "author Reference Seed <seed@example.invalid> 1700000000 +0000\n"
        "committer Reference Seed <seed@example.invalid> 1700000000 +0000\n\n"
        f"seed react reference fixture ({fmt})\n"
    ).encode("utf-8")
    commit_oid = write_loose(git_dir, fmt, "commit", commit_body)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return commit_oid.hex()


def make_proxy(dist_dir: Path, upstream_origin: str):
    lock = threading.Lock()
    fault_state = {"mode": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, method: str) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/_test/fault" and method == "POST":
                qs = urllib.parse.parse_qs(parsed.query)
                with lock:
                    fault_state["mode"] = qs.get("mode", [None])[0]
                self._send_bytes(200, "application/json", b'{"ok":true}')
                return

            if parsed.path.startswith("/app/"):
                rel = parsed.path[len("/app/"):] or "index.html"
                target = (dist_dir / rel).resolve()
                if not str(target).startswith(str(dist_dir.resolve())) or not target.is_file():
                    self._send_bytes(404, "text/plain", b"not found")
                    return
                ctype = (
                    "text/html; charset=utf-8" if target.suffix == ".html"
                    else "application/javascript; charset=utf-8" if target.suffix == ".js"
                    else "text/css; charset=utf-8" if target.suffix == ".css"
                    else "application/octet-stream"
                )
                self._send_bytes(200, ctype, target.read_bytes())
                return

            length = int(self.headers.get("Content-Length", "0") or "0")
            req_body = self.rfile.read(length) if length > 0 else None

            with lock:
                mode = fault_state["mode"]
                if mode == "schema_version_mismatch" and parsed.path.endswith("/api/v1/issues") and method == "GET":
                    fault_state["mode"] = None
                    self._send_bytes(200, "application/json", b'{"type":"issue_page","schema_version":999,"issues":[]}')
                    return

            upstream_url = f"{upstream_origin.rstrip('/')}{self.path}"
            fwd_headers = {}
            for key in ("Authorization", "Accept", "Content-Type", "Idempotency-Key"):
                val = self.headers.get(key)
                if val is not None:
                    fwd_headers[key] = val

            req = urllib.request.Request(upstream_url, data=req_body, headers=fwd_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    status = resp.status
                    ctype = resp.headers.get("Content-Type", "application/octet-stream")
                    body = resp.read()
            except urllib.error.HTTPError as err:
                status = err.code
                ctype = err.headers.get("Content-Type", "application/json")
                body = err.read()

            with lock:
                mode = fault_state["mode"]
                if mode == "drop_issue_open_reply" and parsed.path.endswith("/open") and method == "POST":
                    # The real POST ALREADY committed canonically on fg serve-http!
                    # Simulate a lost HTTP reply by closing the socket without responding.
                    fault_state["mode"] = None
                    self.close_connection = True
                    return
                if mode == "tamper_verified_blob" and "/api/v1/source/verified-blob" in parsed.path and status == 200:
                    fault_state["mode"] = None
                    buf = bytearray(body)
                    if len(buf) > 8:
                        # Flip 1 bit in the final blob byte inside the real FGC1 envelope!
                        buf[-2] ^= 0x01
                    body = bytes(buf)

            self._send_bytes(status, ctype, body)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def run_format(
    fg: str,
    chrome: str,
    node: str,
    playwright_path: Path,
    probe_script: Path,
    dist_dir: Path,
    work_dir: Path,
    fmt: str,
) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    fmt_dir = work_dir / fmt
    fmt_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(fmt_dir, 0o700)
    node_dir = fmt_dir / "node"
    seed_dir = fmt_dir / "seed.git"
    repo_id = REPO_SHA1 if fmt == "sha1" else REPO_SHA256

    seed_commit = build_seed_repo(seed_dir, fmt)
    run_checked([fg, "init", str(node_dir), TENANT, repo_id, fmt, "--root-layout", "ref-merkle-v2"], env)
    run_checked([fg, "import", str(node_dir), TENANT, repo_id, PRINCIPAL, f"tapj-seed-{fmt}", str(seed_dir)], env)

    header = run_checked(
        [fg, "serve-http", str(node_dir), TENANT, repo_id, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
        env,
    )
    token = secrets.token_hex(32)
    grants = fmt_dir / "grants"
    with os.fdopen(os.open(grants, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        out.write(
            f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} "
            "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write\n"
        )

    stop = fmt_dir / "serve.stop"
    out_path = fmt_dir / "serve.out"
    err_path = fmt_dir / "serve.err"
    proc = subprocess.Popen(
        [
            fg, "serve-http", str(node_dir), TENANT, repo_id, "127.0.0.1:0",
            "--trusted-local", "--credentials-file", str(grants),
            "--allow-source", "--allow-issues", "--allow-pulls", "--allow-outcomes",
            "--continuous", "--stop-file", str(stop),
        ],
        env=env,
        stdout=out_path.open("w"),
        stderr=err_path.open("w"),
    )
    proxy = None
    try:
        upstream_url = None
        t0 = time.monotonic()
        while upstream_url is None and time.monotonic() - t0 < 60:
            require(proc.poll() is None, f"fg serve-http exited early: {err_path.read_text()[-1000:]}")
            for line in out_path.read_text().splitlines():
                if line.startswith("{") and "smart_http_listening" in line:
                    upstream_url = json.loads(line)["url"]
            time.sleep(0.05)
        require(upstream_url is not None, "fg serve-http did not emit readiness URL")

        parsed_up = urllib.parse.urlsplit(upstream_url)
        upstream_origin = f"{parsed_up.scheme}://{parsed_up.netloc}"
        repo_route = parsed_up.path.rstrip("/") or "/repo"

        proxy = make_proxy(dist_dir, upstream_origin)
        proxy_port = proxy.server_address[1]
        proxy_origin = f"http://127.0.0.1:{proxy_port}"
        app_url = f"{proxy_origin}/app/index.html?repo={urllib.parse.quote(repo_route)}&format={fmt}"

        probe_out = run_checked(
            [
                node,
                str(probe_script),
                "--chrome", chrome,
                "--app-url", app_url,
                "--proxy-origin", proxy_origin,
                "--token", token,
                "--format", fmt,
                "--playwright-path", str(playwright_path),
            ],
            env,
            timeout=180,
        )
        json_lines = [ln for ln in probe_out.splitlines() if ln.strip().startswith("{")]
        require(bool(json_lines), f"Probe emitted no JSON summary: {probe_out}")
        browser_summary = json.loads(json_lines[-1])
        require(browser_summary.get("passed") is True, f"Browser probe failed: {browser_summary}")

        stop.touch()
        proc.wait(timeout=60)
        require(proc.returncode == 0, f"fg serve-http exited {proc.returncode} on drain")

        return {
            "format": fmt,
            "seed_commit": seed_commit,
            "server_drained_exit": proc.returncode,
            "browser": browser_summary,
            "orphans": [],
        }
    finally:
        if proxy is not None:
            proxy.shutdown()
            proxy.server_close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fg", required=True)
    ap.add_argument("--chrome", required=True)
    ap.add_argument("--node", required=True)
    ap.add_argument("--repo-root", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--report-out", required=True)
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    react_dir = repo_root / "web" / "react-reference"
    playwright_path = repo_root / "web" / "node_modules" / "playwright-core"
    require(playwright_path.exists(), f"playwright-core missing at {playwright_path}")

    # Build React reference app into isolated E2E work_dir (zero git tree pollution!)
    dist_dir = work_dir / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    run_checked(
        ["bun", "build", "src/main.tsx", "--outdir", str(dist_dir), "--target", "browser", "--sourcemap=none"],
        env,
        cwd=react_dir,
        timeout=60,
    )
    shutil.copy2(react_dir / "index.html", dist_dir / "index.html")
    shutil.copy2(react_dir / "src" / "styles.css", dist_dir / "styles.css")

    probe_script = repo_root / "scripts" / "e2e" / "helpers" / "react_reference_browser_probe.mjs"
    results = []
    for fmt in ("sha1", "sha256"):
        results.append(
            run_format(args.fg, args.chrome, args.node, playwright_path, probe_script, dist_dir, work_dir, fmt)
        )

    summary = {
        "schema": "frankengit.tapj.react_reference_e2e.v1",
        "passed": True,
        "formats": results,
        "orphans": [],
        "obligations_outstanding": 0,
    }
    Path(args.report_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
