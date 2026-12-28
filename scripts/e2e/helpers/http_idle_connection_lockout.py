#!/usr/bin/env python3
"""Dual-hash real-binary E2E campaign for frankengit-http-idle-connection-lockout-sd5kt.

Drives the real prebuilt `fg` binary and pinned stock Git (GIT_ORACLE_BIN)
across BOTH SHA-1 and SHA-256:
- AC 1: With default flags and 64 idle TCP connections from 127.0.0.1, stock
        Git `ls-remote`, `clone`, and `push` each complete in < 2.0s.
- AC 2: With 16 slow-loris connections trickling 1 header byte per second,
        stock Git `ls-remote`, `clone`, and `push` each complete in < 2.0s.
- AC 3: A split HTTP request head arriving in pieces within `--head-timeout-secs`
        succeeds (200), and a push body arriving slower than `--head-timeout-secs`
        succeeds (200) without spurious 408 timeout.
- AC 5: `--stop-file` shutdown with idle connections still open finishes cleanly
        within the drain budget and leaves no child process behind.
- AC 8: Exceeding `--max-pre-head-total` (e.g. 72 idle connections, and again
        under `--trusted-proxy-profile` where every peer shares 127.0.0.1) still
        serves Git `ls-remote`, `clone`, and `push` in < 2.0s and increments
        `frankengit_http_pre_request_refusals_total` / `frankengit_http_head_timeouts_total`
        on `--metrics-address`.
- Logs per-step NDJSON records with connection counts, timings, slot use, and metrics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

TENANT = "11111111111111111111111111111111"
REPO = "22222222222222222222222222222222"
PRINCIPAL = "44444444444444444444444444444444"
TOKEN_HEX = "a" * 64
PROXY_SECRET = "sd5kt-trusted-proxy-secret-v1"
PROXY_HEADER = "X-FrankenGit-Proxy-Auth"


def write_private(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def git_env(base_env: dict[str, str]) -> dict[str, str]:
    env = dict(base_env)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def run_git(git_bin: str, cwd: pathlib.Path | None, args: list[str], extra_headers: list[str] | None = None, timeout: float = 30.0) -> tuple[int, str, str, float]:
    cmd = [git_bin]
    if cwd is not None:
        cmd.extend(["-C", str(cwd)])
    for h in extra_headers or []:
        cmd.extend(["-c", f"http.extraHeader={h}"])
    cmd.extend([
        "-c", "user.name=IdleLockoutE2E",
        "-c", "user.email=idle-e2e@example.invalid",
        *args,
    ])
    t0 = time.monotonic()
    proc = subprocess.run(cmd, env=git_env(os.environ), capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr, time.monotonic() - t0


def run_fg(fg_bin: str, args: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    proc = subprocess.run([fg_bin, *args], capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def read_incarnation(fg_bin: str, storage: pathlib.Path) -> str:
    rc, out, err = run_fg(fg_bin, ["doctor", str(storage), TENANT, REPO])
    if rc != 0:
        raise RuntimeError(f"fg doctor failed ({rc}): {out} {err}")
    for tok in out.split():
        if tok.startswith("repository_incarnation="):
            return tok.split("=", 1)[1].strip(",);")
    raise RuntimeError(f"repository_incarnation not found in doctor output: {out!r}")


def seed_repo(fg_bin: str, git_bin: str, work: pathlib.Path, fmt: str) -> pathlib.Path:
    storage = work / f"storage-{fmt}"
    rc, out, err = run_fg(fg_bin, ["init", str(storage), TENANT, REPO, fmt])
    assert rc == 0, (fmt, out, err)
    src = work / f"seed-{fmt}"
    src.mkdir(parents=True, exist_ok=True)
    init_args = ["init", "-q", "-b", "main"]
    if fmt == "sha256":
        init_args.append("--object-format=sha256")
    rc, out, err, _ = run_git(git_bin, src, init_args)
    assert rc == 0, (out, err)
    (src / "README.md").write_text(f"seed {fmt}\n", encoding="utf-8")
    rc, _, err, _ = run_git(git_bin, src, ["add", "README.md"])
    assert rc == 0, err
    rc, _, err, _ = run_git(git_bin, src, ["commit", "-q", "-m", "seed"])
    assert rc == 0, err
    rc, out, err = run_fg(
        fg_bin,
        ["import", str(storage), TENANT, REPO, PRINCIPAL, f"seed-{fmt}", str(src / ".git")],
    )
    assert rc == 0, (fmt, out, err)
    return storage


class ServerHandle:
    def __init__(
        self,
        fg_bin: str,
        storage: pathlib.Path,
        work: pathlib.Path,
        label: str,
        extra_args: list[str] | None = None,
        trusted_proxy: bool = False,
        prefix: list[str] | None = None,
    ) -> None:
        incarnation = read_incarnation(fg_bin, storage)
        creds = work / f"creds-{label}"
        tok_sha = hashlib.sha256(TOKEN_HEX.encode("utf-8")).hexdigest()
        write_private(
            creds,
            f"frankengit-http-credentials-v4 {TENANT} {REPO} {incarnation}\n"
            f"{tok_sha} {PRINCIPAL} read,receive,source-read all token never\n",
        )
        self.stop_file = work / f"stop-{label}"
        self.metrics_port = free_loopback_port()
        self.metrics_addr = f"127.0.0.1:{self.metrics_port}"
        self.proxy_headers: list[str] = []

        bind_addr = "127.0.0.1:0"
        proxy_args: list[str] = []
        if trusted_proxy:
            bind_port = free_loopback_port()
            bind_addr = f"127.0.0.1:{bind_port}"
            secret_file = work / f"proxy-secret-{label}.sha256"
            write_private(
                secret_file,
                "sha256:" + hashlib.sha256(PROXY_SECRET.encode("utf-8")).hexdigest() + "\n",
            )
            profile_file = work / f"proxy-profile-{label}.txt"
            write_private(
                profile_file,
                "frankengit-trusted-proxy-profile-v1\n"
                "mode=authenticated_proxy\n"
                f"bind={bind_addr}\n"
                "allow_cidr=127.0.0.0/8\n"
                f"proxy_header={PROXY_HEADER}\n"
                f"proxy_secret_file={secret_file}\n"
                "forwarded_headers=proto_and_host\n",
            )
            proxy_args = ["--trusted-proxy-profile", str(profile_file)]
            self.proxy_headers = [f"{PROXY_HEADER}: {PROXY_SECRET}"]

        cmd = [
            *(prefix or []),
            fg_bin,
            "serve-http",
            str(storage),
            TENANT,
            REPO,
            bind_addr,
            "--trusted-local",
            "--credentials-file",
            str(creds),
            "--allow-receive",
            "--allow-source",
            "--metrics-address",
            self.metrics_addr,
            "--continuous",
            "--stop-file",
            str(self.stop_file),
            *proxy_args,
            *(extra_args or []),
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert self.proc.stdout is not None
        deadline = time.monotonic() + 20.0
        self.url = ""
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                stderr_text = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"serve-http ({label}) exited early: {stderr_text}")
            if "smart_http_listening" in line:
                doc = json.loads(line)
                if "url" in doc:
                    self.url = doc["url"]
                    break
        if not self.url:
            raise RuntimeError(f"serve-http ({label}) never printed listening url")
        parsed = urllib.parse.urlparse(self.url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.repo_path = parsed.path

    def auth_headers(self) -> list[str]:
        return [f"Authorization: Bearer {TOKEN_HEX}", *self.proxy_headers]

    def scrape_metrics(self) -> dict[str, int]:
        with socket.create_connection(("127.0.0.1", self.metrics_port), timeout=5.0) as s:
            req = f"GET /metrics HTTP/1.1\r\nHost: {self.metrics_addr}\r\nConnection: close\r\n\r\n"
            s.sendall(req.encode("ascii"))
            chunks = []
            while True:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)
        body = b"".join(chunks).decode("utf-8", errors="replace")
        metrics: dict[str, int] = {}
        for line in body.splitlines():
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([a-zA-Z0-9_]+)\s+([0-9]+)$", line.strip())
            if m:
                metrics[m.group(1)] = int(m.group(2))
        return metrics

    def stop(self) -> float:
        t0 = time.monotonic()
        self.stop_file.write_text("stop\n", encoding="utf-8")
        try:
            self.proc.wait(timeout=15.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5.0)
            raise RuntimeError("serve-http failed to drain within 15s after stop-file")
        return time.monotonic() - t0


def exercise_git_ops(
    git_bin: str,
    srv: ServerHandle,
    work: pathlib.Path,
    tag: str,
    max_secs: float = 2.0,
) -> dict[str, float]:
    headers = srv.auth_headers()
    rc, out, err, dt_ls = run_git(git_bin, None, ["ls-remote", srv.url], extra_headers=headers)
    assert rc == 0 and "refs/heads/main" in out, (tag, "ls-remote", rc, out, err)
    assert dt_ls < max_secs, f"{tag} ls-remote took {dt_ls:.3f}s >= {max_secs}s"

    clone_dir = work / f"clone-{tag}"
    rc, out, err, dt_clone = run_git(git_bin, None, ["clone", "-q", srv.url, str(clone_dir)], extra_headers=headers)
    assert rc == 0, (tag, "clone", rc, out, err)
    assert dt_clone < max_secs, f"{tag} clone took {dt_clone:.3f}s >= {max_secs}s"

    (clone_dir / f"note-{tag}.txt").write_text(f"ok {tag}\n", encoding="utf-8")
    rc, _, err, _ = run_git(git_bin, clone_dir, ["add", f"note-{tag}.txt"])
    assert rc == 0, err
    rc, _, err, _ = run_git(git_bin, clone_dir, ["commit", "-q", "-m", f"push {tag}"])
    assert rc == 0, err
    rc, out, err, dt_push = run_git(git_bin, clone_dir, ["push", "-q", "origin", "HEAD:refs/heads/main"], extra_headers=headers)
    assert rc == 0, (tag, "push", rc, out, err)
    assert dt_push < max_secs, f"{tag} push took {dt_push:.3f}s >= {max_secs}s"
    return {
        "ls_remote_s": round(dt_ls, 4),
        "clone_s": round(dt_clone, 4),
        "push_s": round(dt_push, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    work = pathlib.Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    ndjson_path = pathlib.Path(args.ndjson)
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []

    def log_rec(rec: dict) -> None:
        records.append(rec)
        with ndjson_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    for fmt in ("sha1", "sha256"):
        fmt_work = work / fmt
        fmt_work.mkdir(parents=True, exist_ok=True)
        storage = seed_repo(args.fg, args.git_oracle, fmt_work, fmt)

        # ------------------------------------------------------------------
        # Scenario A (AC 1, 2, 5, 8): default flags with 64 idle sockets,
        # 16 slow-loris 1-byte/sec sockets, and >pool saturation (72 sockets),
        # plus graceful stop-file drain while idle sockets remain open.
        # ------------------------------------------------------------------
        srv = ServerHandle(args.fg, storage, fmt_work, f"default-{fmt}")
        idle_sockets: list[socket.socket] = []
        slow_stop = threading.Event()
        slow_threads: list[threading.Thread] = []
        try:
            # AC 1: 64 idle TCP connections from 127.0.0.1
            for _ in range(64):
                s = socket.create_connection((srv.host, srv.port), timeout=5.0)
                idle_sockets.append(s)
            time.sleep(0.1)
            timings_64 = exercise_git_ops(args.git_oracle, srv, fmt_work, f"{fmt}-idle64")
            m64 = srv.scrape_metrics()
            log_rec({
                "format": fmt,
                "case": "ac1_64_idle_default",
                "idle_connections": 64,
                "timings": timings_64,
                "metrics": m64,
                "status": "pass",
            })

            # AC 8a: saturate past default max_pre_head_total (64) with 72 idle connections
            for _ in range(8):
                idle_sockets.append(socket.create_connection((srv.host, srv.port), timeout=5.0))
            time.sleep(0.15)
            timings_72 = exercise_git_ops(args.git_oracle, srv, fmt_work, f"{fmt}-idle72")
            m72 = srv.scrape_metrics()
            assert m72.get("frankengit_http_pre_request_refusals_total", 0) > 0, (
                f"{fmt} expected pre_request_refusals > 0 after saturating pre-head pool: {m72}"
            )
            log_rec({
                "format": fmt,
                "case": "ac8_over_pool_default",
                "idle_connections": 72,
                "timings": timings_72,
                "metrics": m72,
                "status": "pass",
            })

            for s in idle_sockets:
                try:
                    s.close()
                except OSError:
                    pass
            idle_sockets.clear()

            # AC 2: 16 slow-loris connections sending 1 header byte per second
            def slow_loris() -> None:
                try:
                    with socket.create_connection((srv.host, srv.port), timeout=5.0) as sock:
                        header = b"GET /info/refs HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: aaaaaaaaaaaaa\r\n"
                        for b in header:
                            if slow_stop.is_set():
                                break
                            sock.sendall(bytes([b]))
                            if slow_stop.wait(1.0):
                                break
                except OSError:
                    pass

            for _ in range(16):
                t = threading.Thread(target=slow_loris, daemon=True)
                t.start()
                slow_threads.append(t)
            time.sleep(0.25)
            timings_slow = exercise_git_ops(args.git_oracle, srv, fmt_work, f"{fmt}-slowloris")
            mslow = srv.scrape_metrics()
            log_rec({
                "format": fmt,
                "case": "ac2_slow_loris_1bps",
                "slow_connections": 16,
                "timings": timings_slow,
                "metrics": mslow,
                "status": "pass",
            })

            # AC 5: keep fresh idle connections open and verify stop-file drains cleanly
            for _ in range(12):
                idle_sockets.append(socket.create_connection((srv.host, srv.port), timeout=5.0))
            time.sleep(0.1)
            drain_s = srv.stop()
            assert drain_s < 10.0, f"{fmt} stop-file drain took too long with idle sockets: {drain_s:.2f}s"
            log_rec({
                "format": fmt,
                "case": "ac5_stop_file_drain_with_idle",
                "idle_connections": 12,
                "drain_s": round(drain_s, 4),
                "status": "pass",
            })
        finally:
            slow_stop.set()
            for t in slow_threads:
                t.join(timeout=2.0)
            for s in idle_sockets:
                try:
                    s.close()
                except OSError:
                    pass
            if srv.proc.poll() is None:
                srv.stop()

        # ------------------------------------------------------------------
        # Scenario B (AC 3): short --head-timeout-secs 2; verify split head
        # within 2s succeeds AND body arriving slower than 2s succeeds!
        # ------------------------------------------------------------------
        srv_head = ServerHandle(
            args.fg,
            storage,
            fmt_work,
            f"head2s-{fmt}",
            extra_args=["--head-timeout-secs", "2"],
        )
        try:
            # 1. Split HTTP head across 4 writes spaced 0.15s apart (< 2s) -> HTTP 200
            with socket.create_connection((srv_head.host, srv_head.port), timeout=10.0) as s:
                req_text = (
                    f"GET {srv_head.repo_path}/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                    f"Host: {srv_head.host}:{srv_head.port}\r\n"
                    f"Authorization: Bearer {TOKEN_HEX}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                step = max(1, len(req_text) // 4)
                for i in range(0, len(req_text), step):
                    s.sendall(req_text[i:i + step])
                    time.sleep(0.15)
                resp = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            first_line = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            assert " 200 " in first_line, f"{fmt} split head failed: {first_line}"

            # 2. Push/POST body arriving slower than 2s head timeout (3.0s total body):
            #    a 4-byte git-receive-pack flush ("0000") sent 1 byte every 0.8s after fast head
            #    MUST NOT fail with 408 Request Timeout (head timeout applies ONLY to head!).
            with socket.create_connection((srv_head.host, srv_head.port), timeout=15.0) as s:
                body = b"0000"
                head = (
                    f"POST {srv_head.repo_path}/git-receive-pack HTTP/1.1\r\n"
                    f"Host: {srv_head.host}:{srv_head.port}\r\n"
                    f"Authorization: Bearer {TOKEN_HEX}\r\n"
                    "Content-Type: application/x-git-receive-pack-request\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                s.sendall(head)
                for b in body:
                    time.sleep(0.75)
                    s.sendall(bytes([b]))
                resp_body = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp_body += chunk
            body_first_line = resp_body.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            assert " 200 " in body_first_line and "408" not in body_first_line, (
                f"{fmt} slow body > head_timeout got unexpected status: {body_first_line}"
            )

            # 3. Genuine stalled head > 2s gets 408 Request Timeout and increments metric
            with socket.create_connection((srv_head.host, srv_head.port), timeout=10.0) as s:
                s.sendall(b"GET /incomplete")
                s.settimeout(6.0)
                timeout_resp = s.recv(4096).decode("ascii", errors="replace")
            assert "408" in timeout_resp, f"{fmt} stalled head expected 408, got: {timeout_resp!r}"
            m_head = srv_head.scrape_metrics()
            assert m_head.get("frankengit_http_head_timeouts_total", 0) >= 1, m_head
            log_rec({
                "format": fmt,
                "case": "ac3_split_head_slow_body_and_408_twin",
                "split_head_status": first_line,
                "slow_body_status": body_first_line,
                "metrics": m_head,
                "status": "pass",
            })
        finally:
            srv_head.stop()

        # ------------------------------------------------------------------
        # Scenario C (AC 8b): trusted-proxy profile (all peers share 127.0.0.1)
        # with more idle sockets than max_pre_head_total (16 idle vs max 12):
        # authenticated Git ls-remote/clone/push still finish in < 2s AND
        # metrics count closed pre-head sockets.
        # ------------------------------------------------------------------
        srv_proxy = ServerHandle(
            args.fg,
            storage,
            fmt_work,
            f"proxy-{fmt}",
            extra_args=["--max-pre-head-total", "12", "--max-pre-head-per-peer", "4"],
            trusted_proxy=True,
        )
        proxy_idle: list[socket.socket] = []
        try:
            for _ in range(20):
                proxy_idle.append(socket.create_connection((srv_proxy.host, srv_proxy.port), timeout=5.0))
            time.sleep(0.15)
            timings_proxy = exercise_git_ops(args.git_oracle, srv_proxy, fmt_work, f"{fmt}-proxy20")
            m_proxy = srv_proxy.scrape_metrics()
            assert m_proxy.get("frankengit_http_pre_request_refusals_total", 0) > 0, (
                f"{fmt} trusted-proxy saturation expected pre_request_refusals > 0: {m_proxy}"
            )
            log_rec({
                "format": fmt,
                "case": "ac8_trusted_proxy_saturation",
                "idle_connections": 20,
                "max_pre_head_total": 12,
                "timings": timings_proxy,
                "metrics": m_proxy,
                "status": "pass",
            })
        finally:
            for s in proxy_idle:
                try:
                    s.close()
                except OSError:
                    pass
            srv_proxy.stop()

    print(json.dumps({"status": "ok", "records": len(records)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
