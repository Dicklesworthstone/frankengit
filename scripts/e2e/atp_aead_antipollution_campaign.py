#!/usr/bin/env python3
"""Real-binary E2E campaign for authenticated Noise_IK / XChaCha20-Poly1305 AEAD
ATP-Git transport, per-symbol Ed25519+SHA-256 Merkle anti-pollution, non-loopback
plaintext refusal, pure-Rust Git Smart HTTP v2 fallback, and SIGINT cancellation
containment (frankengit-h12z).

Drives the real compiled `fg` binary (`fg serve-atp`, `fg fetch-atp`,
`fg serve-http`, `fg bundle export`) plus pinned stock `git` (`git fsck --strict`)
across BOTH SHA-1 and SHA-256 repositories. Zero mocks, zero cargo-test wrappers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from oracle.git_capture import GitOracle
from pull_request_smoke import TENANT, REPOSITORY, PRINCIPAL, fixture, document, require
from full_bundle_smoke import invoke

# RFC 7748 §6.1 Alice/Bob static X25519 keypairs for explicit CLI key pinning.
RFC7748_SERVER_PRIV = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
RFC7748_SERVER_PUB = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
RFC7748_CLIENT_PRIV = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
RFC7748_CLIENT_PUB = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
ROGUE_CLIENT_PRIV = "11" * 32


def parse_host_port(addr: str) -> tuple[str, int]:
    host, port_str = addr.rsplit(":", 1)
    return host, int(port_str)


class MitmBitflipProxy:
    """Real loopback TCP MITM proxy that passes connections < corrupt_from_conn
    (1-indexed) and flips 1 ciphertext byte in the server->client Noise stream
    on connection >= corrupt_from_conn."""

    def __init__(self, target_addr: str, corrupt_from_conn: int = 2) -> None:
        self._target = parse_host_port(target_addr)
        self._corrupt_from = corrupt_from_conn
        self._stop = threading.Event()
        self._conn_count = 0
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.addr = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self._threads: list[threading.Thread] = []
        self._accept = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._conn_count += 1
                should_corrupt = self._conn_count >= self._corrupt_from
            t = threading.Thread(
                target=self._handle, args=(client, should_corrupt), daemon=True
            )
            t.start()
            self._threads.append(t)

    def _handle(self, client: socket.socket, should_corrupt: bool) -> None:
        upstream: socket.socket | None = None
        try:
            upstream = socket.create_connection(self._target, timeout=5.0)
            client.settimeout(5.0)
            upstream.settimeout(5.0)

            def c2s() -> None:
                try:
                    while not self._stop.is_set():
                        data = client.recv(65536)
                        if not data:
                            break
                        upstream.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        upstream.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t = threading.Thread(target=c2s, daemon=True)
            t.start()
            total_s2c = 0
            flipped = False
            while not self._stop.is_set():
                data = upstream.recv(65536)
                if not data:
                    break
                buf = bytearray(data)
                if should_corrupt and not flipped and total_s2c + len(buf) > 120:
                    idx = min(max(0, 120 - total_s2c), len(buf) - 1)
                    buf[idx] ^= 0x01
                    flipped = True
                total_s2c += len(buf)
                client.sendall(buf)
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            t.join(timeout=2.0)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=1.0)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("unexpected EOF")
        out.extend(chunk)
    return bytes(out)


def poison_fountain_wire_symbols(raw: bytearray, num: int, den: int) -> int:
    if len(raw) < 12 or raw[:8] != b"FGATPF01" or den <= 0:
        return 0
    pos = 8
    (block_count,) = struct.unpack_from(">I", raw, pos)
    pos += 4
    poisoned = 0
    for _ in range(block_count):
        if pos + 4 > len(raw):
            break
        (manifest_len,) = struct.unpack_from(">I", raw, pos)
        pos += 4 + manifest_len
        if pos + 4 > len(raw):
            break
        (frame_count,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        for f_idx in range(frame_count):
            if pos + 4 > len(raw):
                return poisoned
            (frame_len,) = struct.unpack_from(">I", raw, pos)
            pos += 4
            if pos + frame_len > len(raw):
                return poisoned
            if (f_idx % den) < num and frame_len > 30:
                raw[pos + frame_len - 1] ^= 0xA5
                poisoned += 1
            pos += frame_len
    return poisoned


class FountainPollutionProxy:
    """Real loopback TCP swarm relay that passes Probe cleanly and poisons
    `num / den` of AuthenticatedSymbolFrame payloads in every FGATPF01
    REQ_EXPORT_FOUNTAIN response, recomputing the outer FGATPN01 frame checksum
    so poisoned symbols reach MerkleGuardedRaptorDecoder verbatim."""

    def __init__(self, target_addr: str, num: int = 3, den: int = 4) -> None:
        self._target = parse_host_port(target_addr)
        self._num = num
        self._den = den
        self._stop = threading.Event()
        self.poisoned_symbols_injected = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.addr = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self._threads: list[threading.Thread] = []
        self._accept = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(client,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(5.0)
            req_hdr = recv_exact(client, 45)
            if req_hdr[:8] != b"FGATPN01":
                return
            req_kind = req_hdr[8]
            (req_len,) = struct.unpack_from(">I", req_hdr, 41)
            req_rest = recv_exact(client, req_len + 32)
            upstream = socket.create_connection(self._target, timeout=5.0)
            upstream.settimeout(5.0)
            upstream.sendall(req_hdr + req_rest)
            resp_hdr = recv_exact(upstream, 45)
            (resp_len,) = struct.unpack_from(">I", resp_hdr, 41)
            resp_payload = bytearray(recv_exact(upstream, resp_len))
            resp_ck = recv_exact(upstream, 32)
            if req_kind == 5 and resp_hdr[8] == 128 and resp_payload[:8] == b"FGATPF01":
                injected = poison_fountain_wire_symbols(resp_payload, self._num, self._den)
                self.poisoned_symbols_injected += injected
                frame = resp_hdr + bytes(resp_payload)
                new_ck = hashlib.sha256(frame).digest()
                client.sendall(frame + new_ck)
            else:
                client.sendall(resp_hdr + bytes(resp_payload) + resp_ck)
        except (OSError, EOFError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=1.0)


class DelayTcpProxy:
    """Loopback TCP proxy injecting a small delay so a primary path wins probing."""

    def __init__(self, target_addr: str, delay_secs: float = 0.2) -> None:
        self._target = parse_host_port(target_addr)
        self._delay = delay_secs
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.addr = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self._threads: list[threading.Thread] = []
        self._accept = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(client,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            deadline = time.monotonic() + self._delay
            while not self._stop.is_set() and time.monotonic() < deadline:
                time.sleep(0.01)
            if self._stop.is_set():
                return
            upstream = socket.create_connection(self._target, timeout=5.0)
            client.settimeout(5.0)
            upstream.settimeout(5.0)

            def pump(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while not self._stop.is_set():
                        chunk = src.recv(65536)
                        if not chunk:
                            break
                        dst.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pump, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=pump, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=1.0)


class StallListener:
    """Accepts TCP connections and holds them silently to test SIGINT cancel."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._held: list[socket.socket] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self.addr = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                s, _ = self._sock.accept()
                self._held.append(s)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._t.join(timeout=2.0)
        for s in self._held:
            try:
                s.close()
            except OSError:
                pass


def start_atp_server(
    binary: str,
    storage: Path,
    algorithm: str,
    token_file: Path,
    ready_file: Path,
    extra_args: list[str] | None = None,
) -> tuple[subprocess.Popen, str]:
    cmd = [
        binary,
        "serve-atp",
        str(storage),
        TENANT,
        REPOSITORY,
        "--trusted-local",
        "--listen",
        "127.0.0.1:0",
        "--token-file",
        str(token_file),
        "--ready-file",
        str(ready_file),
        "--object-format",
        algorithm,
    ]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"fg serve-atp exited early ({proc.returncode}): stdout={out!r} stderr={err!r}"
            )
        if ready_file.exists():
            text = ready_file.read_text(encoding="ascii").strip()
            if ":" in text:
                return proc, text
        time.sleep(0.02)
    proc.terminate()
    raise RuntimeError(f"fg serve-atp timed out waiting for {ready_file}")


def start_smart_http_server(
    binary: str,
    storage: Path,
    token_file: Path,
    capture_dir: Path,
) -> tuple[subprocess.Popen, str]:
    capture_dir.mkdir(parents=True, exist_ok=True)
    out_path = capture_dir / "http.out"
    err_path = capture_dir / "http.err"
    out_f = out_path.open("w", encoding="utf-8")
    err_f = err_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            binary,
            "serve-http",
            str(storage),
            TENANT,
            REPOSITORY,
            "127.0.0.1:0",
            "--trusted-local",
            "--token-file",
            str(token_file),
            "--principal",
            PRINCIPAL,
            "--idle-timeout-secs",
            "30",
            "--session-timeout-secs",
            "30",
            "--processing-timeout-secs",
            "30",
            "--max-sessions",
            "64",
            "--max-in-flight",
            "4",
        ],
        stdout=out_f,
        stderr=err_f,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out_f.close()
            err_f.close()
            raise RuntimeError(
                f"fg serve-http exited early ({proc.returncode}): {err_path.read_text()}"
            )
        for line in out_path.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("type") == "smart_http_listening":
                out_f.close()
                err_f.close()
                return proc, rec["url"]
        time.sleep(0.02)
    proc.terminate()
    out_f.close()
    err_f.close()
    raise RuntimeError("fg serve-http timed out waiting for readiness")


def stop_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def git_inventory(oracle: GitOracle, repo: str) -> tuple[set[str], dict[str, str]]:
    objects = oracle.git("rev-list", "--objects", "--all", "--no-object-names", cwd=repo)
    refs = oracle.git("for-each-ref", "--format=%(refname) %(objectname)", cwd=repo)
    return set(objects.decode("ascii").splitlines()), dict(
        line.split(" ", 1) for line in refs.decode("ascii").splitlines()
    )


def verify_node_strict_fsck(
    binary: str,
    node_storage: Path,
    algorithm: str,
    oracle: GitOracle,
    label: str,
) -> tuple[bool, set[str], dict[str, str]]:
    bundle_path = oracle.work / f"{label}.bundle"
    document(
        invoke(
            binary,
            [
                "bundle",
                "export",
                node_storage,
                TENANT,
                REPOSITORY,
                bundle_path,
                "--trusted-local",
                "--object-format",
                algorithm,
            ],
        )
    )
    bare = f"{label}-verify.git"
    oracle.git("init", "--bare", f"--object-format={algorithm}", bare)
    oracle.git("fetch", f"../{bundle_path.name}", "refs/heads/*:refs/heads/*", cwd=bare)
    oracle.git("fsck", "--strict", "--full", cwd=bare)
    return True, *git_inventory(oracle, bare)


def list_refs(binary: str, node_storage: Path, algorithm: str) -> dict:
    return document(
        invoke(
            binary,
            [
                "branch",
                "list",
                node_storage,
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                algorithm,
            ],
        )
    )


def run_format(binary: str, algorithm: str, ndjson_rows: list[dict]) -> dict:
    oracle = GitOracle(f"atp-aead-{algorithm}")
    with tempfile.TemporaryDirectory(prefix=f"fg-h12z-{algorithm}-") as tmp:
        root = Path(tmp)
        raw_src = root / "raw-src"
        f = fixture(raw_src, algorithm)
        src_node = root / "src-node"
        invoke(binary, ["init", src_node, TENANT, REPOSITORY, algorithm])
        invoke(binary, ["import", src_node, TENANT, REPOSITORY, PRINCIPAL, "seed-src", raw_src])

        src_fsck, expected_oids, expected_refs = verify_node_strict_fsck(
            binary, src_node, algorithm, oracle, f"src-{algorithm}"
        )
        require(src_fsck, "source strict fsck failed")

        # Prepare base-only raw repo for receivers
        for ref in ("main", "topic"):
            (raw_src / "refs/heads" / ref).write_text(f["base"] + "\n", encoding="ascii")

        def make_base_receiver(name: str) -> Path:
            p = root / name
            invoke(binary, ["init", p, TENANT, REPOSITORY, algorithm])
            invoke(binary, ["import", p, TENANT, REPOSITORY, PRINCIPAL, f"base-{name}", raw_src])
            return p

        token_file = root / "atp.token"
        token_file.write_text("h12z-live-e2e-token-2026\n", encoding="ascii")
        token_file.chmod(0o600)
        http_token_file = root / "http.token"
        http_token_file.write_text(("a1b2c3d4" * 8) + "\n", encoding="ascii")
        http_token_file.chmod(0o600)
        srv_key_file = root / "server-static.key"
        srv_key_file.write_text(RFC7748_SERVER_PRIV + "\n", encoding="ascii")
        srv_key_file.chmod(0o600)
        cli_key_file = root / "client-static.key"
        cli_key_file.write_text(RFC7748_CLIENT_PRIV + "\n", encoding="ascii")
        cli_key_file.chmod(0o600)
        rogue_key_file = root / "rogue-static.key"
        rogue_key_file.write_text(ROGUE_CLIENT_PRIV + "\n", encoding="ascii")
        rogue_key_file.chmod(0o600)

        # 1. Non-loopback plaintext refusal on BOTH fg serve-atp and fg fetch-atp!
        invoke(
            binary,
            [
                "serve-atp",
                src_node,
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--listen",
                "203.0.113.10:9418",
                "--token-file",
                token_file,
                "--insecure-loopback-only",
                "--object-format",
                algorithm,
            ],
            code=2,
        )
        recv_nl = make_base_receiver("recv-nl")
        invoke(
            binary,
            [
                "fetch-atp",
                recv_nl,
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--remote",
                "203.0.113.10:9418",
                "--token-file",
                token_file,
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                "nl-refuse",
                "--allow-ref-updates",
                "--insecure-loopback-only",
                "--object-format",
                algorithm,
            ],
            code=2,
        )
        non_loopback_plaintext_refused = True
        ndjson_rows.append(
            {
                "step": "non_loopback_plaintext_refusal",
                "format": algorithm,
                "git_pin": oracle.pin,
                "refused_server_and_client": True,
            }
        )

        # 2. Encrypted Noise_IK + XChaCha20-Poly1305 + Ed25519+Merkle fountain with explicit RFC 7748 key pinning
        srv_enc, enc_addr = start_atp_server(
            binary,
            src_node,
            algorithm,
            token_file,
            root / "enc.ready",
            extra_args=[
                "--static-key-file",
                str(srv_key_file),
                "--allowed-client-static-pubkey",
                RFC7748_CLIENT_PUB,
            ],
        )
        mitm_single = MitmBitflipProxy(enc_addr, corrupt_from_conn=2)
        mitm_mp = MitmBitflipProxy(enc_addr, corrupt_from_conn=2)
        slow_enc = DelayTcpProxy(enc_addr, delay_secs=0.2)
        try:
            # 2a. Rogue client static key must fail closed with zero mutation!
            recv_rogue = make_base_receiver("recv-rogue")
            before_rogue = list_refs(binary, recv_rogue, algorithm)
            invoke(
                binary,
                [
                    "fetch-atp",
                    recv_rogue,
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--remote",
                    enc_addr,
                    "--token-file",
                    token_file,
                    "--principal",
                    PRINCIPAL,
                    "--idempotency-key",
                    "rogue-key-refuse",
                    "--allow-ref-updates",
                    "--peer-static-pubkey",
                    RFC7748_SERVER_PUB,
                    "--client-static-key-file",
                    rogue_key_file,
                    "--object-format",
                    algorithm,
                ],
                code=2,
            )
            require(
                list_refs(binary, recv_rogue, algorithm) == before_rogue,
                "rogue client static key mutated receiver",
            )
            rogue_client_refused = True

            # 2b. Permitted pinned Noise_IK + Merkle fountain transfer!
            recv_enc = make_base_receiver("recv-enc")
            enc_doc = document(
                invoke(
                    binary,
                    [
                        "fetch-atp",
                        recv_enc,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--remote",
                        enc_addr,
                        "--token-file",
                        token_file,
                        "--principal",
                        PRINCIPAL,
                        "--idempotency-key",
                        "pinned-noise-ik-ok",
                        "--allow-ref-updates",
                        "--peer-static-pubkey",
                        RFC7748_SERVER_PUB,
                        "--client-static-key-file",
                        cli_key_file,
                        "--object-format",
                        algorithm,
                    ],
                )
            )
            require(enc_doc["command_committed"] is True, f"encrypted fetch failed: {enc_doc}")
            require(enc_doc["security_policy"] == "encrypted", f"expected encrypted: {enc_doc}")
            require(enc_doc["merkle_fountain_used"] is True, f"expected merkle fountain: {enc_doc}")
            enc_fsck, enc_oids, enc_refs = verify_node_strict_fsck(
                binary, recv_enc, algorithm, oracle, f"enc-{algorithm}"
            )
            encrypted_parity = enc_fsck and enc_oids == expected_oids and enc_refs == expected_refs
            require(encrypted_parity, "encrypted Noise_IK transfer parity mismatch")
            ndjson_rows.append(
                {
                    "step": "noise_ik_pinned_fountain",
                    "format": algorithm,
                    "git_pin": oracle.pin,
                    "security_policy": enc_doc["security_policy"],
                    "merkle_fountain_used": enc_doc["merkle_fountain_used"],
                    "strict_fsck": enc_fsck,
                    "object_parity": enc_oids == expected_oids,
                }
            )

            # 2c. Single-path MITM ciphertext flip must fail closed with zero mutation!
            recv_mitm_single = make_base_receiver("recv-mitm-single")
            before_mitm = list_refs(binary, recv_mitm_single, algorithm)
            invoke(
                binary,
                [
                    "fetch-atp",
                    recv_mitm_single,
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--remote",
                    mitm_single.addr,
                    "--token-file",
                    token_file,
                    "--principal",
                    PRINCIPAL,
                    "--idempotency-key",
                    "mitm-single-refuse",
                    "--allow-ref-updates",
                    "--peer-static-pubkey",
                    RFC7748_SERVER_PUB,
                    "--client-static-key-file",
                    cli_key_file,
                    "--object-format",
                    algorithm,
                ],
                code=2,
            )
            require(
                list_refs(binary, recv_mitm_single, algorithm) == before_mitm,
                "single-path MITM mutated receiver",
            )
            mitm_single_refused = True

            # 2d. Multipath MITM failover: MITM path-1 demoted, clean path-2 commits!
            recv_mitm_mp = make_base_receiver("recv-mitm-mp")
            mitm_mp_doc = document(
                invoke(
                    binary,
                    [
                        "fetch-atp",
                        recv_mitm_mp,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--remote",
                        mitm_mp.addr,
                        "--remote",
                        slow_enc.addr,
                        "--token-file",
                        token_file,
                        "--principal",
                        PRINCIPAL,
                        "--idempotency-key",
                        "mitm-mp-failover",
                        "--allow-ref-updates",
                        "--peer-static-pubkey",
                        RFC7748_SERVER_PUB,
                        "--client-static-key-file",
                        cli_key_file,
                        "--object-format",
                        algorithm,
                    ],
                )
            )
            require(mitm_mp_doc["command_committed"] is True, f"MITM multipath failed: {mitm_mp_doc}")
            require(1 in mitm_mp_doc["demoted_paths"], f"MITM path-1 not demoted: {mitm_mp_doc}")
            mitm_fsck, mitm_oids, mitm_refs = verify_node_strict_fsck(
                binary, recv_mitm_mp, algorithm, oracle, f"mitm-mp-{algorithm}"
            )
            mitm_multipath_failover_ok = (
                mitm_fsck and mitm_oids == expected_oids and mitm_refs == expected_refs
            )
            require(mitm_multipath_failover_ok, "MITM multipath failover parity mismatch")
            ndjson_rows.append(
                {
                    "step": "mitm_multipath_failover",
                    "format": algorithm,
                    "git_pin": oracle.pin,
                    "demoted_paths": mitm_mp_doc["demoted_paths"],
                    "strict_fsck": mitm_fsck,
                    "object_parity": mitm_oids == expected_oids,
                }
            )
        finally:
            mitm_single.close()
            mitm_mp.close()
            slow_enc.close()
            stop_proc(srv_enc)

        # 3. Per-symbol SHA-256 Merkle anti-pollution + pure-Rust Smart HTTP v2 fallback!
        srv_plain, plain_addr = start_atp_server(
            binary,
            src_node,
            algorithm,
            token_file,
            root / "plain.ready",
            extra_args=["--insecure-loopback-only"],
        )
        polluted_proxy = FountainPollutionProxy(plain_addr, num=1, den=1)
        slow_plain = DelayTcpProxy(plain_addr, delay_secs=0.2)
        srv_http, http_url = start_smart_http_server(
            binary, src_node, http_token_file, root / "http-cap"
        )
        try:
            # 3a. Single-path 75%-polluted relay fails closed with zero mutation!
            recv_pol_single = make_base_receiver("recv-pol-single")
            before_pol = list_refs(binary, recv_pol_single, algorithm)
            invoke(
                binary,
                [
                    "fetch-atp",
                    recv_pol_single,
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--remote",
                    polluted_proxy.addr,
                    "--token-file",
                    token_file,
                    "--principal",
                    PRINCIPAL,
                    "--idempotency-key",
                    "polluted-single-refuse",
                    "--allow-ref-updates",
                    "--insecure-loopback-only",
                    "--object-format",
                    algorithm,
                ],
                code=2,
            )
            require(
                list_refs(binary, recv_pol_single, algorithm) == before_pol,
                "polluted single path mutated receiver",
            )
            require(
                polluted_proxy.poisoned_symbols_injected > 0,
                "pollution proxy did not inject poisoned symbols",
            )
            polluted_single_refused = True

            # 3b. Multipath anti-pollution: poisoned symbols rejected before decode,
            #     polluted path-1 demoted, clean path-2 commits with strict fsck!
            recv_pol_mp = make_base_receiver("recv-pol-mp")
            pol_mp_doc = document(
                invoke(
                    binary,
                    [
                        "fetch-atp",
                        recv_pol_mp,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--remote",
                        polluted_proxy.addr,
                        "--remote",
                        slow_plain.addr,
                        "--token-file",
                        token_file,
                        "--principal",
                        PRINCIPAL,
                        "--idempotency-key",
                        "polluted-mp-failover",
                        "--allow-ref-updates",
                        "--insecure-loopback-only",
                        "--object-format",
                        algorithm,
                    ],
                )
            )
            require(pol_mp_doc["command_committed"] is True, f"polluted mp failed: {pol_mp_doc}")
            require(
                pol_mp_doc["polluted_symbols_rejected"] > 0,
                f"expected rejected polluted symbols: {pol_mp_doc}",
            )
            require(1 in pol_mp_doc["demoted_paths"], f"polluted path-1 not demoted: {pol_mp_doc}")
            pol_fsck, pol_oids, pol_refs = verify_node_strict_fsck(
                binary, recv_pol_mp, algorithm, oracle, f"pol-mp-{algorithm}"
            )
            antipollution_multipath_ok = (
                pol_fsck and pol_oids == expected_oids and pol_refs == expected_refs
            )
            require(antipollution_multipath_ok, "anti-pollution multipath parity mismatch")
            ndjson_rows.append(
                {
                    "step": "merkle_antipollution_multipath",
                    "format": algorithm,
                    "git_pin": oracle.pin,
                    "polluted_symbols_rejected": pol_mp_doc["polluted_symbols_rejected"],
                    "demoted_paths": pol_mp_doc["demoted_paths"],
                    "strict_fsck": pol_fsck,
                    "object_parity": pol_oids == expected_oids,
                }
            )

            # 3c. All ATP paths polluted -> automatic pure-Rust Git Smart HTTP v2 fallback!
            recv_fb = make_base_receiver("recv-http-fb")
            fb_doc = document(
                invoke(
                    binary,
                    [
                        "fetch-atp",
                        recv_fb,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--remote",
                        polluted_proxy.addr,
                        "--token-file",
                        token_file,
                        "--principal",
                        PRINCIPAL,
                        "--idempotency-key",
                        "all-polluted-http-fallback",
                        "--allow-ref-updates",
                        "--insecure-loopback-only",
                        "--git-http-fallback",
                        http_url,
                        "--git-http-fallback-token-file",
                        http_token_file,
                        "--object-format",
                        algorithm,
                    ],
                )
            )
            require(fb_doc["command_committed"] is True, f"Smart HTTP fallback failed: {fb_doc}")
            require(fb_doc["git_http_fallback_used"] is True, f"expected http fallback: {fb_doc}")
            require(fb_doc["polluted_symbols_rejected"] > 0, f"expected pollution count: {fb_doc}")
            require(1 in fb_doc["demoted_paths"], f"expected path-1 demoted: {fb_doc}")
            fb_fsck, fb_oids, fb_refs = verify_node_strict_fsck(
                binary, recv_fb, algorithm, oracle, f"http-fb-{algorithm}"
            )
            smart_http_fallback_ok = (
                fb_fsck and fb_oids == expected_oids and fb_refs == expected_refs
            )
            require(smart_http_fallback_ok, "Smart HTTP fallback parity mismatch")
            ndjson_rows.append(
                {
                    "step": "all_polluted_git_smart_http_fallback",
                    "format": algorithm,
                    "git_pin": oracle.pin,
                    "git_http_fallback_used": fb_doc["git_http_fallback_used"],
                    "polluted_symbols_rejected": fb_doc["polluted_symbols_rejected"],
                    "strict_fsck": fb_fsck,
                    "object_parity": fb_oids == expected_oids,
                }
            )
        finally:
            polluted_proxy.close()
            slow_plain.close()
            stop_proc(srv_plain)
            stop_proc(srv_http)

        # 4. SIGINT cancellation containment against silent stalling listener!
        stall = StallListener()
        recv_cancel = make_base_receiver("recv-cancel")
        before_cancel = list_refs(binary, recv_cancel, algorithm)
        try:
            t0 = time.monotonic()
            proc = subprocess.Popen(
                [
                    binary,
                    "fetch-atp",
                    str(recv_cancel),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--remote",
                    stall.addr,
                    "--token-file",
                    str(token_file),
                    "--principal",
                    PRINCIPAL,
                    "--idempotency-key",
                    "sigint-cancel-check",
                    "--allow-ref-updates",
                    "--probe-timeout-ms",
                    "10000",
                    "--object-format",
                    algorithm,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            time.sleep(0.2)
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=5.0)
            elapsed = time.monotonic() - t0
            require(proc.returncode != 0, "cancelled fetch-atp must not return 0")
            require(elapsed < 4.0, f"SIGINT cancel stalled ({elapsed:.2f}s)")
            require(
                list_refs(binary, recv_cancel, algorithm) == before_cancel,
                "SIGINT cancel mutated receiver",
            )
            sigint_cancel_ok = True
            ndjson_rows.append(
                {
                    "step": "sigint_cancellation_containment",
                    "format": algorithm,
                    "git_pin": oracle.pin,
                    "elapsed_ms": round(elapsed * 1000.0, 2),
                    "zero_mutation": True,
                }
            )
        finally:
            stall.close()

        return {
            "git_pin": oracle.pin,
            "non_loopback_plaintext_refused": non_loopback_plaintext_refused,
            "rogue_client_refused": rogue_client_refused,
            "encrypted_parity": encrypted_parity,
            "mitm_single_refused": mitm_single_refused,
            "mitm_multipath_failover_ok": mitm_multipath_failover_ok,
            "polluted_single_refused": polluted_single_refused,
            "antipollution_multipath_ok": antipollution_multipath_ok,
            "smart_http_fallback_ok": smart_http_fallback_ok,
            "sigint_cancel_ok": sigint_cancel_ok,
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=False)
    args = parser.parse_args()

    ndjson_rows: list[dict] = []
    summary = {}
    for fmt in ("sha1", "sha256"):
        summary[fmt] = run_format(args.fg, fmt, ndjson_rows)

    Path(args.summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.ndjson:
        Path(args.ndjson).write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in ndjson_rows),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
