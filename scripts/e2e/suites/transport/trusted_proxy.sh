#!/usr/bin/env bash
# End-to-end verification of the FrankenGit trusted-proxy serving profile
# (frankengit-epic-zy8q.58): real non-loopback private listener, CIDR accept
# gating, constant-time proxy credential check, origin-only forwarded headers,
# forged identity non-authentication, atomic secret rotation + fail-closed
# corrupt replacement, isolation-only startup warning, and stock git clone+push
# for SHA-1 and SHA-256 repositories through a real reverse proxy.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/transport/trusted_proxy.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init transport-trusted-proxy
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.58"
fge_context evidence_class "e2e_binary_trusted_proxy"
fge_context non_claim "Exercises real fg serve-http bound to a real non-loopback private numeric address with stock git SHA-1 and SHA-256 clone/push through a local reverse proxy, in-range vs out-of-range source IPs, secret rotation, and isolation-only mode; does not exercise cloud-provider ALB/NLB/IAP control planes or TLS termination inside fg."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd TP-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"

WORK="$(fge_tempdir transport-trusted-proxy)"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 FG_BIN="$FG_BIN" WORK_DIR="$WORK" SUMMARY_JSON="$SUMMARY_JSON" \
python3 - <<'PY' >"$DRIVER_LOG" 2>&1
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import select
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

FG_BIN = os.environ["FG_BIN"]
WORK = Path(os.environ["WORK_DIR"])
SUMMARY_PATH = Path(os.environ["SUMMARY_JSON"])

TENANT = "11" * 16
REPO_SHA1 = "22" * 16
REPO_SHA256 = "44" * 16
PRINCIPAL = "33" * 16
TOKEN_SHA1 = "a" * 64
TOKEN_SHA256 = "b" * 64
PROXY_HEADER = "X-FrankenGit-Proxy-Auth"
SECRET_V1 = "trusted-proxy-secret-v1-alpha"
SECRET_V2 = "trusted-proxy-secret-v2-beta"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_private(path: Path, text: str) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}"
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def is_admitted_private_non_loopback(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_private or ip.is_link_local or ip in ipaddress.ip_network("100.64.0.0/10")


def discover_non_loopback_pair():
    """Find a real non-loopback private bind IPv4 and two distinct reachable
    source IPv4 peers (in_range, out_of_range) on this host without root."""
    out = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True)
    addrs = []
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            idx = parts.index("inet")
            ip_str = parts[idx + 1].split("/")[0]
            if ip_str not in addrs:
                addrs.append(ip_str)
    private_binds = [ip for ip in addrs if is_admitted_private_non_loopback(ip)]
    for bind_ip in private_binds:
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind((bind_ip, 0))
            srv.listen(8)
            port = srv.getsockname()[1]
        except OSError:
            continue
        observed_peers = {}
        try:
            for src_ip in addrs:
                if src_ip.startswith("127."):
                    continue
                c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    c.bind((src_ip, 0))
                    c.settimeout(1.0)
                    c.connect((bind_ip, port))
                    conn, peer = srv.accept()
                    conn.close()
                    peer_ip = peer[0]
                    if peer_ip not in observed_peers:
                        observed_peers[peer_ip] = src_ip
                except OSError:
                    pass
                finally:
                    c.close()
        finally:
            srv.close()
        if len(observed_peers) >= 2:
            peers = sorted(observed_peers.items())
            (in_peer, in_bind), (out_peer, out_bind) = peers[0], peers[1]
            return {
                "bind_ip": bind_ip,
                "in_range_bind": in_bind,
                "in_range_peer": in_peer,
                "out_range_bind": out_bind,
                "out_range_peer": out_peer,
            }
    return None


def run_fg(args, check=True):
    return subprocess.run(
        [FG_BIN, *args],
        capture_output=True,
        text=True,
        check=check,
    )


def init_seeded_repo(name: str, repo_id: str, fmt: str, token: str):
    root = WORK / f"storage-{name}"
    root.mkdir(parents=True, mode=0o700)
    run_fg(["init", str(root), TENANT, repo_id, fmt])

    src = WORK / f"seed-{name}"
    src.mkdir(parents=True)
    env = {
        "GIT_AUTHOR_NAME": "Proxy Test",
        "GIT_AUTHOR_EMAIL": "proxy@example.invalid",
        "GIT_COMMITTER_NAME": "Proxy Test",
        "GIT_COMMITTER_EMAIL": "proxy@example.invalid",
        "PATH": os.environ["PATH"],
    }
    init_cmd = ["git", "init", "-b", "main", str(src)]
    if fmt == "sha256":
        init_cmd = ["git", "init", "--object-format=sha256", "-b", "main", str(src)]
    subprocess.run(init_cmd, check=True, env=env, stdout=subprocess.DEVNULL)
    (src / "README.txt").write_text(f"seeded {name} ({fmt})\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(src), "add", "README.txt"], check=True, env=env)
    subprocess.run(["git", "-C", str(src), "commit", "-q", "-m", f"seed {name}"], check=True, env=env)
    imp = run_fg(["import", str(root), TENANT, repo_id, PRINCIPAL, f"seed-{name}", str(src), "--json"])
    incarnation = json.loads(imp.stdout.strip())["repository_incarnation_id"]

    creds = WORK / f"creds-{name}.txt"
    write_private(
        creds,
        f"frankengit-http-credentials-v1 {TENANT} {repo_id} {incarnation}\n"
        f"{sha256_hex(token)} {PRINCIPAL} read,receive\n",
    )
    return root, incarnation, creds


def start_fg_catalog(bind_ip: str, catalog_path: Path, stop_file: Path, profile_path: Path):
    proc = subprocess.Popen(
        [
            FG_BIN,
            "serve-http",
            f"{bind_ip}:0",
            "--trusted-local",
            "--repositories-file",
            str(catalog_path),
            "--trusted-proxy-profile",
            str(profile_path),
            "--allow-receive",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--max-in-flight",
            "4",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready_line = None
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        r, _, _ = select.select([proc.stdout], [], [], 0.2)
        if r:
            line = proc.stdout.readline()
            if line:
                if "smart_http_listening" in line:
                    ready_line = json.loads(line)
                    break
        if proc.poll() is not None:
            break
    if ready_line is None:
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"fg serve-http failed to become ready (rc={proc.poll()}): {err}")
    return proc, ready_line["address"]


def stop_fg(proc: subprocess.Popen, stop_file: Path):
    stop_file.write_text("stop\n", encoding="utf-8")
    stdout, stderr = proc.communicate(timeout=20)
    return proc.returncode, stdout, stderr


def raw_http_request(src_bind: str, target_host: str, target_port: int, raw: bytes):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((src_bind, 0))
    sock.settimeout(5.0)
    try:
        sock.connect((target_host, target_port))
        try:
            sock.sendall(raw)
        except OSError:
            return b""
        chunks = []
        while True:
            try:
                data = sock.recv(8192)
                if not data:
                    break
                chunks.append(data)
            except (ConnectionResetError, BrokenPipeError, OSError):
                break
        return b"".join(chunks)
    finally:
        sock.close()


class ReverseProxyServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_reverse_proxy(upstream_host: str, upstream_port: int, src_bind: str, secret_holder: dict):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _forward(self):
            body = b""
            te = self.headers.get("Transfer-Encoding", "")
            if "chunked" in te.lower():
                buf = bytearray()
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    size = int(line.split(b";", 1)[0].strip(), 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline()
                            if not trailer or trailer in (b"\r\n", b"\n"):
                                break
                        break
                    buf.extend(self.rfile.read(size))
                    self.rfile.read(2)
                body = bytes(buf)
            elif "Content-Length" in self.headers:
                body = self.rfile.read(int(self.headers["Content-Length"]))

            conn = http.client.HTTPConnection(
                upstream_host,
                upstream_port,
                timeout=30,
                source_address=(src_bind, 0),
            )
            fwd_headers = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in ("connection", "transfer-encoding", "content-length", PROXY_HEADER.lower()):
                    continue
                fwd_headers[k] = v
            fwd_headers["Connection"] = "close"
            fwd_headers["Content-Length"] = str(len(body))
            fwd_headers["Forwarded"] = "proto=https;host=git.example.com"
            fwd_headers["X-Forwarded-Proto"] = "https"
            if secret_holder.get("secret") is not None:
                fwd_headers[PROXY_HEADER] = secret_holder["secret"]
            try:
                conn.request(self.command, self.path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status, resp.reason)
                for hk, hv in resp.getheaders():
                    hkl = hk.lower()
                    if hkl in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)
            finally:
                conn.close()

        def do_GET(self):
            self._forward()

        def do_POST(self):
            self._forward()

    srv = ReverseProxyServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def verify_stock_git_clone_and_push(proxy_port: int, route: str, token: str, fmt: str, label: str):
    env = {
        "GIT_AUTHOR_NAME": "Stock Client",
        "GIT_AUTHOR_EMAIL": "stock@example.invalid",
        "GIT_COMMITTER_NAME": "Stock Client",
        "GIT_COMMITTER_EMAIL": "stock@example.invalid",
        "GIT_TERMINAL_PROMPT": "0",
        "PATH": os.environ["PATH"],
    }
    url = f"http://127.0.0.1:{proxy_port}{route}"
    auth_cfg = f"http.extraHeader=Authorization: Bearer {token}"
    c1 = WORK / f"clone1-{label}"
    subprocess.run(["git", "-c", auth_cfg, "clone", "-q", url, str(c1)], check=True, env=env)
    subprocess.run(["git", "-C", str(c1), "fsck", "--full", "--strict"], check=True, env=env, stdout=subprocess.DEVNULL)
    (c1 / f"pushed-{label}.txt").write_text(f"pushed via trusted proxy ({fmt})\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(c1), "add", f"pushed-{label}.txt"], check=True, env=env)
    subprocess.run(["git", "-C", str(c1), "commit", "-q", "-m", f"push {label}"], check=True, env=env)
    pushed_sha = subprocess.check_output(["git", "-C", str(c1), "rev-parse", "HEAD"], text=True, env=env).strip()
    subprocess.run(["git", "-C", str(c1), "-c", auth_cfg, "push", "-q", "origin", "main"], check=True, env=env)

    c2 = WORK / f"clone2-{label}"
    subprocess.run(["git", "-c", auth_cfg, "clone", "-q", url, str(c2)], check=True, env=env)
    subprocess.run(["git", "-C", str(c2), "fsck", "--full", "--strict"], check=True, env=env, stdout=subprocess.DEVNULL)
    pulled_sha = subprocess.check_output(["git", "-C", str(c2), "rev-parse", "HEAD"], text=True, env=env).strip()
    return pushed_sha == pulled_sha and len(pushed_sha) == (64 if fmt == "sha256" else 40)


def main():
    net = discover_non_loopback_pair()
    if net is None:
        SUMMARY_PATH.write_text(json.dumps({"skipped": True, "reason": "host has no non-loopback private IPv4 with two distinct local source peers"}), encoding="utf-8")
        sys.exit(0)

    bind_ip = net["bind_ip"]
    in_bind = net["in_range_bind"]
    in_peer = net["in_range_peer"]
    out_bind = net["out_range_bind"]

    root1, inc1, creds1 = init_seeded_repo("sha1", REPO_SHA1, "sha1", TOKEN_SHA1)
    root2, inc2, creds2 = init_seeded_repo("sha256", REPO_SHA256, "sha256", TOKEN_SHA256)

    catalog = WORK / "catalog.tsv"
    write_private(
        catalog,
        "frankengit-http-repositories-v1\n"
        f"/t/sha1.git {root1} {TENANT} {REPO_SHA1} {inc1} {creds1} receive -\n"
        f"/t/sha256.git {root2} {TENANT} {REPO_SHA256} {inc2} {creds2} receive -\n",
    )

    facts = {"net": net}

    # TP-002: Non-loopback without profile refuses; unratified mode refuses.
    no_prof = run_fg(
        ["serve-http", f"{bind_ip}:0", "--trusted-local", "--repositories-file", str(catalog)],
        check=False,
    )
    facts["non_loopback_without_profile_refused"] = (
        no_prof.returncode != 0
        and "refuses non-loopback plaintext listeners" in (no_prof.stderr + no_prof.stdout)
    )

    unratified = WORK / "unratified.profile"
    write_private(
        unratified,
        "frankengit-trusted-proxy-profile-v1\n"
        "mode=trust_identity_headers\n"
        f"bind={bind_ip}:0\n"
        f"allow_cidr={in_peer}/32\n"
        "forwarded_headers=proto_and_host\n",
    )
    bad_mode = run_fg(
        [
            "serve-http",
            f"{bind_ip}:0",
            "--trusted-local",
            "--repositories-file",
            str(catalog),
            "--trusted-proxy-profile",
            str(unratified),
        ],
        check=False,
    )
    facts["unratified_mode_refused"] = (
        bad_mode.returncode != 0 and "not ratified" in (bad_mode.stderr + bad_mode.stdout)
    )

    # Start authenticated_proxy listener on private non-loopback interface.
    secret_file = WORK / "proxy-secret.sha256"
    write_private(secret_file, f"sha256:{sha256_hex(SECRET_V1)}\n")
    auth_profile = WORK / "auth.profile"
    write_private(
        auth_profile,
        "frankengit-trusted-proxy-profile-v1\n"
        "mode=authenticated_proxy\n"
        f"bind={bind_ip}:0\n"
        f"allow_cidr={in_peer}/32\n"
        f"proxy_header={PROXY_HEADER}\n"
        f"proxy_secret_file={secret_file}\n"
        "forwarded_headers=proto_and_host\n",
    )
    stop1 = WORK / "fg1.stop"
    proc1, addr1 = start_fg_catalog(bind_ip, catalog, stop1, auth_profile)
    fg_host, fg_port_s = addr1.rsplit(":", 1)
    fg_port = int(fg_port_s)
    facts["auth_proxy_started_on_private_ip"] = (fg_host == bind_ip and fg_port > 0)

    try:
        # TP-003 (AC1): Out-of-range peer closed at accept with zero bytes read/sent.
        out_resp = raw_http_request(
            out_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                f"Forwarded: proto=https;host=git.example.com\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        facts["out_of_range_closed_at_accept_no_bytes"] = (len(out_resp) == 0)

        # TP-004 (AC2): In-range without proxy cred & with wrong proxy cred -> 403 (no WWW-Authenticate);
        # same request with right proxy cred -> 200 OK.
        missing_resp = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Forwarded: proto=https;host=spoof.example\r\n"
                "X-Forwarded-Proto: https\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        wrong_resp = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: wrong-secret-value\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        ok_resp = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        facts["in_range_missing_proxy_cred_403"] = (
            missing_resp.startswith(b"HTTP/1.1 403 Forbidden")
            and b"WWW-Authenticate" not in missing_resp
        )
        facts["in_range_wrong_proxy_cred_403"] = (
            wrong_resp.startswith(b"HTTP/1.1 403 Forbidden")
            and b"WWW-Authenticate" not in wrong_resp
        )
        facts["in_range_valid_proxy_cred_200"] = ok_resp.startswith(b"HTTP/1.1 200 OK")

        # TP-005 (AC3): Forged identity header after passing both proxy checks still gets 401 (no fg token).
        forged_id_resp = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                "X-Forwarded-User: admin\r\n"
                "Remote-User: root\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        facts["forged_identity_header_does_not_authenticate"] = forged_id_resp.startswith(
            b"HTTP/1.1 401 Unauthorized"
        )

        # TP-006 (AC3): Forwarded proto/host honored for browser Origin check when proxy auth passes;
        # matching Origin -> 200 OK on probe, mismatched Origin -> 403 cross-site.
        origin_ok_resp = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"POST /t/sha1.git/git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Content-Type: application/x-git-upload-pack-request\r\n"
                "Forwarded: proto=https;host=git.example.com\r\n"
                "Origin: https://git.example.com\r\n"
                "Content-Length: 4\r\n"
                "Connection: close\r\n\r\n"
                "0000"
            ).encode(),
        )
        origin_bad_resp = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"POST /t/sha1.git/git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Content-Type: application/x-git-upload-pack-request\r\n"
                "Forwarded: proto=https;host=git.example.com\r\n"
                "Origin: https://evil.example\r\n"
                "Content-Length: 4\r\n"
                "Connection: close\r\n\r\n"
                "0000"
            ).encode(),
        )
        facts["forwarded_origin_honored_for_browser_origin_check"] = (
            origin_ok_resp.startswith(b"HTTP/1.1 200 OK")
            and origin_bad_resp.startswith(b"HTTP/1.1 403 Forbidden")
            and b"cross-site request refused" in origin_bad_resp
        )

        # TP-007 & TP-008 (AC4): Stock git clone + push through real reverse proxy (SHA-1 and SHA-256).
        holder = {"secret": SECRET_V1}
        proxy_srv, proxy_port = start_reverse_proxy(fg_host, fg_port, in_bind, holder)
        try:
            facts["stock_git_sha1_clone_push_ok"] = verify_stock_git_clone_and_push(
                proxy_port, "/t/sha1.git", TOKEN_SHA1, "sha1", "sha1"
            )
            facts["stock_git_sha256_clone_push_ok"] = verify_stock_git_clone_and_push(
                proxy_port, "/t/sha256.git", TOKEN_SHA256, "sha256", "sha256"
            )
        finally:
            proxy_srv.shutdown()
            proxy_srv.server_close()

        # TP-009 (AC6): Live atomic rotation to SECRET_V2 without restart.
        write_private(secret_file, f"sha256:{sha256_hex(SECRET_V2)}\n")
        old_after_rot = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        new_after_rot = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V2}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        facts["rotation_refuses_old_accepts_new"] = (
            old_after_rot.startswith(b"HTTP/1.1 403 Forbidden")
            and new_after_rot.startswith(b"HTTP/1.1 200 OK")
        )

        # TP-010 (AC6): Corrupt replacement refuses ALL secrets with zero fallback.
        write_private(secret_file, "corrupt-not-sha256\n")
        corrupt_v2 = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V2}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        corrupt_v1 = raw_http_request(
            in_bind,
            fg_host,
            fg_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr1}\r\n"
                f"{PROXY_HEADER}: {SECRET_V1}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        facts["corrupt_replacement_refuses_all"] = (
            corrupt_v2.startswith(b"HTTP/1.1 403 Forbidden")
            and corrupt_v1.startswith(b"HTTP/1.1 403 Forbidden")
        )
    finally:
        rc1, out1, err1 = stop_fg(proc1, stop1)

    facts["auth_proxy_drained_0"] = (rc1 == 0 and "smart_http_drained" in out1)

    # TP-011 (AC5): Isolation-only mode emits warn-level startup log, enforces CIDR,
    # serves in-range with fg token (no proxy header), refuses forged identity header.
    iso_profile = WORK / "iso.profile"
    write_private(
        iso_profile,
        "frankengit-trusted-proxy-profile-v1\n"
        "mode=isolation_only\n"
        f"bind={bind_ip}:0\n"
        f"allow_cidr={in_peer}/32\n"
        "forwarded_headers=proto_and_host\n",
    )
    stop2 = WORK / "fg2.stop"
    proc2, addr2 = start_fg_catalog(bind_ip, catalog, stop2, iso_profile)
    iso_host, iso_port_s = addr2.rsplit(":", 1)
    iso_port = int(iso_port_s)
    try:
        iso_out = raw_http_request(
            out_bind,
            iso_host,
            iso_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr2}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        iso_forged = raw_http_request(
            in_bind,
            iso_host,
            iso_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr2}\r\n"
                "X-Forwarded-User: admin\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
        iso_ok = raw_http_request(
            in_bind,
            iso_host,
            iso_port,
            (
                f"GET /t/sha1.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                f"Host: {addr2}\r\n"
                f"Authorization: Bearer {TOKEN_SHA1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode(),
        )
    finally:
        rc2, out2, err2 = stop_fg(proc2, stop2)

    iso_events = [json.loads(l) for l in err2.splitlines() if l.strip().startswith("{")]
    has_iso_warn = any(
        e.get("type") == "smart_http_trusted_proxy_warning"
        and e.get("level") == "warn"
        and e.get("mode") == "isolation_only"
        for e in iso_events
    )
    facts["isolation_only_warn_and_enforcement_ok"] = (
        has_iso_warn
        and len(iso_out) == 0
        and iso_forged.startswith(b"HTTP/1.1 401 Unauthorized")
        and iso_ok.startswith(b"HTTP/1.1 200 OK")
        and rc2 == 0
        and "smart_http_drained" in out2
    )

    # TP-012: Verify structured log fields & zero secret leakage across both runs.
    all_stderr = err1 + "\n" + err2
    no_secret_leak = (
        SECRET_V1 not in all_stderr
        and SECRET_V2 not in all_stderr
        and TOKEN_SHA1 not in all_stderr
        and TOKEN_SHA256 not in all_stderr
    )
    tp_events = [
        json.loads(l)
        for l in all_stderr.splitlines()
        if l.strip().startswith("{") and '"smart_http_trusted_proxy"' in l
    ]
    required_keys = {
        "sha",
        "listener",
        "peer_class",
        "stage",
        "credential_check",
        "outcome",
        "refusal_cause",
        "elapsed_ms",
    }
    logs_have_schema = len(tp_events) >= 10 and all(required_keys.issubset(e.keys()) for e in tp_events)
    failed_proxy_ignored_fwd = any(
        e.get("stage") == "proxy_auth"
        and e.get("outcome") == "refused"
        and e.get("forwarded_proto") is None
        and e.get("forwarded_host") is None
        for e in tp_events
    )
    saw_accept_refusal = any(
        e.get("stage") == "accept"
        and e.get("peer_class") == "out_of_range"
        and e.get("outcome") == "refused"
        and e.get("refusal_cause") == "peer_not_in_allowed_cidr"
        for e in tp_events
    )
    saw_secret_error = any(
        e.get("stage") == "proxy_auth"
        and e.get("credential_check") == "secret_error"
        and e.get("refusal_cause") == "proxy_secret_unavailable"
        for e in tp_events
    )
    facts["structured_logs_complete_and_no_secret_leak"] = (
        no_secret_leak
        and logs_have_schema
        and failed_proxy_ignored_fwd
        and saw_accept_refusal
        and saw_secret_error
    )

    all_passed = all(v is True for k, v in facts.items() if k != "net")
    SUMMARY_PATH.write_text(
        json.dumps(
            {
                "skipped": False,
                "all_passed": all_passed,
                "tp_event_count": len(tp_events),
                "facts": facts,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    if not all_passed:
        print(json.dumps(facts, indent=2, sort_keys=True))
        sys.exit(1)


if __name__ == "__main__":
    main()
PY
DRIVER_RC=$?
set -e

if [[ -f "$SUMMARY_JSON" ]] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("skipped") else 1)' "$SUMMARY_JSON"; then
  SKIP_REASON="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("reason",""))' "$SUMMARY_JSON")"
  fge_skip TP-002 "Host lacks non-loopback private test pair ($SKIP_REASON)"
  fge_phase teardown
  exit 0
fi

fge_assert_exit TP-002 0 "$DRIVER_RC" "trusted-proxy driver completed with all checks passing"

assert_fact() {
  local id=$1
  local key=$2
  local desc=$3
  local val="missing"
  if [[ -f "$SUMMARY_JSON" ]]; then
    val="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("facts",{}).get(sys.argv[2]) is True else "false")' "$SUMMARY_JSON" "$key")"
  fi
  fge_assert_eq "$id" "true" "$val" "$desc"
}

assert_fact TP-003 non_loopback_without_profile_refused "non-loopback bind without --trusted-proxy-profile refuses startup"
assert_fact TP-004 unratified_mode_refused "unratified mode refuses startup fail-closed"
assert_fact TP-005 out_of_range_closed_at_accept_no_bytes "out-of-range peer closed at accept before reading any byte"
assert_fact TP-006 in_range_missing_proxy_cred_403 "in-range request without proxy credential refused 403 without WWW-Authenticate"
assert_fact TP-007 in_range_wrong_proxy_cred_403 "in-range request with wrong proxy credential refused 403 without WWW-Authenticate"
assert_fact TP-008 in_range_valid_proxy_cred_200 "in-range request with valid proxy credential and fg token served 200 OK"
assert_fact TP-009 forged_identity_header_does_not_authenticate "forged X-Forwarded-User/Remote-User after valid proxy auth still gets 401"
assert_fact TP-010 forwarded_origin_honored_for_browser_origin_check "Forwarded proto/host honored for browser Origin check only after proxy auth passes"
assert_fact TP-011 stock_git_sha1_clone_push_ok "stock git clone + push through reverse proxy succeeds for SHA-1 repository"
assert_fact TP-012 stock_git_sha256_clone_push_ok "stock git clone + push through reverse proxy succeeds for SHA-256 repository"
assert_fact TP-013 rotation_refuses_old_accepts_new "atomic secret rotation refuses old secret and accepts new secret without restart"
assert_fact TP-014 corrupt_replacement_refuses_all "corrupt secret replacement refuses all requests fail-closed with zero fallback"
assert_fact TP-015 isolation_only_warn_and_enforcement_ok "isolation_only emits warn startup log, enforces CIDR, and refuses forged identity headers"
assert_fact TP-016 structured_logs_complete_and_no_secret_leak "structured trusted-proxy JSON logs contain every required field and zero secrets"
assert_fact TP-017 auth_proxy_drained_0 "authenticated_proxy fg listener drains cleanly with exit 0"

if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "work/transport-trusted-proxy/summary.json" trusted-proxy-summary
fi
fge_phase teardown
