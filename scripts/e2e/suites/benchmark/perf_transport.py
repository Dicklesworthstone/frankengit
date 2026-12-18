"""Private, pinned Git clients and HTTP accounting for the single-node benchmark.

Only the stock client has a loopback network namespace exception. The reference
server runs git-http-backend as a networkless CGI over a read-only corpus.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import threading
import time
from urllib.parse import urlsplit
import zlib

PIN = "git-2.54.0"
USER_AGENT = "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)"
MAX_RESPONSE = 32 << 20
MAX_HEADER = 65536
MAX_REQUESTS = 16
MAX_REQUEST_BODY = 1 << 20
EXCHANGE_TIMEOUT = 10


class Incomplete(RuntimeError):
    """The comparison cannot be established from this exchange."""


def checked_add(a: int, b: int) -> int:
    if min(a, b) < 0 or a + b >= 1 << 64:
        raise Incomplete("counter overflow")
    return a + b


def storage_counts(path: Path) -> dict:
    """Logical file lengths and filesystem-reported allocation, once per inode."""
    logical = allocated = 0
    seen = set()
    for entry in walk_files(path):
        st = entry.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise Incomplete("unexpected storage entry")
        key = (st.st_dev, st.st_ino)
        if key not in seen:
            seen.add(key)
            logical = checked_add(logical, st.st_size)
            allocated = checked_add(allocated, st.st_blocks * 512)
    if not logical:
        raise Incomplete("empty storage measurement")
    return dict(logical_bytes=logical, allocated_bytes=allocated, regular_inodes=len(seen))


def walk_files(path: Path):
    # Path.rglob suppresses directory scan errors, which would undercount cost.
    for entry in path.iterdir():
        if stat.S_ISDIR(entry.lstat().st_mode):
            yield from walk_files(entry)
        else:
            yield entry


def pack_bytes(objects: Path) -> int | None:
    """Count logical pack bytes once per inode, allowing a loose-only clone."""
    directory = objects / "pack"
    total = 0
    seen = set()
    try:
        if not stat.S_ISDIR(objects.lstat().st_mode):
            raise Incomplete("invalid objects directory")
        try:
            mode = directory.lstat().st_mode
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(mode):
            raise Incomplete("invalid pack directory")
        # glob can silently turn a failed directory scan into a missing pack.
        for entry in directory.iterdir():
            if not entry.name.endswith(".pack"):
                continue
            st = entry.lstat()
            if not stat.S_ISREG(st.st_mode) or not st.st_size:
                raise Incomplete("invalid pack file")
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                seen.add(key)
                total = checked_add(total, st.st_size)
    except OSError as error:
        raise Incomplete("could not measure pack files") from error
    return total if seen else None


def capture(argv, *, timeout=120, data=None, cwd=None, env=None, terminate_grace=0):
    with subprocess.Popen(argv, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True, cwd=cwd, env=env) as proc:
        try:
            out, err = proc.communicate(data, timeout=timeout)
        except BaseException:
            # The native importer observes SIGTERM and can drain an outstanding
            # transaction. A late success still cannot qualify a cancelled run.
            if terminate_grace:
                proc.terminate()
                try:
                    proc.communicate(timeout=terminate_grace)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    raise
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate(timeout=5)
            raise
        return subprocess.CompletedProcess(argv, proc.returncode, out, err)


def digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def compare_tool(installed: Path, built: Path) -> str:
    for tool in (installed, built):
        if tool.is_symlink() or not tool.is_file() or not os.access(tool, os.X_OK):
            raise Incomplete(f"missing or aliased oracle tool {installed.name}")
    sha = digest(installed)
    if sha != digest(built):
        raise Incomplete(f"installed oracle differs from retained build: {installed.name}")
    return sha


def loopback(url: str):
    addr = urlsplit(url)
    if (addr.scheme != "http" or not addr.port or addr.netloc != f"127.0.0.1:{addr.port}"
            or addr.query or addr.fragment or not re.fullmatch(r"/[a-z0-9-]+\.git", addr.path)):
        raise Incomplete("expected a numeric-loopback benchmark repository")
    return addr


class PinnedGit:
    """Use a private snapshot, with no PATH or Git configuration from the caller."""

    def __init__(self, repo_root: Path, root: Path, token: str):
        if os.environ.get("GIT_ORACLE_BIN"):
            raise Incomplete("custom Git is not a pinned benchmark oracle")
        self.work = root / "clients"
        self.work.mkdir()
        self.tools = root / "tools"
        self.tools.mkdir()
        (self.tools / "templates").mkdir()
        self.config = root / "client.config"
        self.config.write_text(f"[http]\n\textraHeader = Authorization: Bearer {token}\n")
        self.config.chmod(0o600)
        (self.tools / "client.config").touch()
        oracle = Path(os.environ.get("FGIT_ORACLE_ROOT") or Path.home() / ".cache/frankengit/git-oracle")
        verifier = Path(__file__).resolve().parents[2] / "oracle/oracle.sh"
        receipt = oracle / "installs" / PIN / "receipt.tsv"
        result = capture([verifier, "verify", PIN], timeout=30)
        if result.returncode:
            raise Incomplete("Git pin verification failed: " + result.stderr.decode(errors="replace")[:512])
        install = receipt.parent
        build = oracle / "sources" / PIN / PIN
        meta = dict(line.split("=", 1) for line in receipt.read_text().splitlines())
        source = digest(oracle / "downloads" / (PIN + ".tar.xz"))
        if source != meta["source_sha256"]:
            raise Incomplete("pinned Git source archive mismatch")
        self.identity = dict(pin=PIN, source_sha256=source, receipt_sha256=digest(receipt),
                             commit=meta["commit"], build_flags=meta["build_flags"])
        for name in ("git", "git-remote-http", "git-http-backend"):
            src = install / ("bin" if name == "git" else "libexec/git-core") / name
            sha = compare_tool(src, build / name)
            dest = self.tools / name
            shutil.copyfile(src, dest)
            dest.chmod(0o500)
            if digest(dest) != sha or (name == "git" and sha != meta["binary_sha256"]):
                raise Incomplete("oracle snapshot mismatch")
            self.identity[name + "_sha256"] = sha
        os.link(self.tools / "git", self.tools / "git-upload-pack")
        self.repo_root = repo_root.resolve()

    def _command(self, cwd, *, network=False, readonly=False, env=None):
        cmd = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all"]
        if network:
            cmd.append("--share-net")
        cmd.extend(["--clearenv", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
                    "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                    "--ro-bind" if readonly else "--bind", str(cwd), str(cwd),
                    "--chdir", str(cwd), "--ro-bind", str(self.tools), "/oracle"])
        settings = dict(PATH="/oracle", HOME="/tmp", LC_ALL="C", GIT_EXEC_PATH="/oracle",
                        GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_TEMPLATE_DIR="/oracle/templates",
                        GIT_HTTP_USER_AGENT=USER_AGENT, GIT_TERMINAL_PROMPT="0",
                        GIT_ALLOW_PROTOCOL="http" if network else "", GIT_ASKPASS="/bin/false")
        settings.update(env or {})
        for k, v in settings.items():
            cmd.extend(["--setenv", k, v])
        if settings.get("GIT_CONFIG_GLOBAL") == "/oracle/client.config":
            cmd += ["--ro-bind", str(self.config), "/oracle/client.config"]
        return cmd + ["--"]

    def file_command(self, directory: Path, *, readonly=True, source: Path | None = None):
        """Networkless Git with an optional single read-only fetch source at /source."""
        cmd = self._command(directory.resolve(), readonly=readonly, env={
            "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
        })
        if source is not None:
            cmd[-1:-1] = ["--ro-bind", str(source.resolve()), "/source"]
        return cmd + ["/oracle/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                      "-c", "gc.auto=0"]

    def metadata(self):
        cmd = self._command(self.repo_root, readonly=True) + [
            "/oracle/git", "--no-optional-locks", "-c", "core.fsmonitor=false"]
        head = capture(cmd + ["rev-parse", "HEAD"], timeout=15)
        state = capture(cmd + ["status", "--porcelain"], timeout=30)
        if head.returncode or state.returncode or not re.fullmatch(rb"[a-f0-9]{40,64}\n", head.stdout):
            raise Incomplete("unable to bind source revision and status")
        return head.stdout.decode().strip(), bool(state.stdout)

    def run(self, args, *, cwd=None, env=None, authenticated=False):
        # Only repository-owned clone, push, fetch and ls-remote calls reach the network.
        args = list(args)
        network = args[0] in ("clone", "push", "fetch", "ls-remote")
        if network:
            if args[0] == "clone":
                loopback(args[2])
            elif args[0] == "ls-remote":
                loopback(args[-1])
            else:
                # Use the validated URL directly, never a configured push URL.
                if args[2] != "origin":
                    raise Incomplete("unexpected benchmark remote")
                url = self.run(["remote", "get-url", "origin"], cwd=cwd)[1].strip()
                loopback(url)
                args[2] = url
                if args[0] == "fetch" and len(args) == 3:
                    args.append("+refs/heads/*:refs/remotes/origin/*")
        settings = dict(env or {})
        if authenticated:
            if not network:
                raise Incomplete("credentials outside HTTP client")
            settings["GIT_CONFIG_GLOBAL"] = "/oracle/client.config"
        # No mutable project checkout or node state is exposed to these clients.
        cmd = self._command(self.work, network=network, env=settings)
        # The local stock receive service selects a same-origin idempotency
        # route with an initial 307. Clone measurements never follow redirects.
        follow = "initial" if args[0] == "push" else "false"
        cmd.extend(["/oracle/git", "-C", str(cwd or self.work), "-c", "core.hooksPath=/dev/null",
                    "-c", "credential.helper=", "-c", "http.proxy=", "-c", "http.followRedirects=" + follow,
                    "-c", "gc.auto=0", "-c", "pack.threads=1", *args])
        t0 = time.monotonic_ns()
        proc = capture(cmd)
        ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)
        if proc.returncode:
            # Do not propagate request headers, credentials or remote text to the report.
            detail = "" if network else proc.stderr.decode(errors="replace")[:400]
            raise Incomplete(f"pinned git {args[0]} exited {proc.returncode} {detail}")
        return 0, proc.stdout.decode(), "", ms

    def backend(self, src: Path, method: str, suffix: str, body: bytes, protocol: str,
                encoding: str = "identity") -> bytes:
        path, _, query = suffix.partition("?")
        settings = dict(GIT_HTTP_EXPORT_ALL="1", GIT_PROJECT_ROOT=str(src.parent),
                        PATH_INFO="/.git" + path, QUERY_STRING=query, REQUEST_METHOD=method,
                        REMOTE_ADDR="127.0.0.1", CONTENT_LENGTH=str(len(body)),
                        CONTENT_TYPE="application/x-git-upload-pack-request" if body else "",
                        HTTP_GIT_PROTOCOL=protocol)
        if encoding == "gzip":
            settings["HTTP_CONTENT_ENCODING"] = "gzip"
        cmd = self._command(src.parent, readonly=True, env=settings)
        result = capture([*cmd, "/oracle/git-http-backend"], data=body, timeout=15)
        if result.returncode:
            raise Incomplete(f"pinned Git HTTP backend exited {result.returncode}")
        fields, sep, payload = result.stdout.partition(b"\r\n\r\n")
        if not sep or fields.lower().startswith(b"status:"):
            raise Incomplete("upstream Git CGI refused clone")
        return (b"HTTP/1.1 200 OK\r\nConnection: close\r\n" + fields
                + f"\r\nContent-Length: {len(payload)}\r\n\r\n".encode() + payload)


def fetch_counts(body: bytes | bytearray) -> dict:
    """Account for the benchmark's protocol-v2 fetch, without sideband-all.

    Count the pack on channel 1 before client unpacking. Packet headers,
    delimiters, channel selectors and progress are separate from pack data.
    Rejects non-canonical pkt-line framing, duplicate ACK/section packets,
    empty channel-1 frames, and malformed pack headers. Git still verifies the
    actual pack and installed history.
    """
    pos = ack_count = ack_bytes = pack_bytes = pack_packets = 0
    pack_header = bytearray()
    pack_hash = hashlib.sha256()
    in_pack = False
    seen_sections: set[bytes] = set()
    seen_acks: set[bytes] = set()
    seen_nak = False
    seen_ready = False
    prev_was_delim = False
    while True:
        prefix = body[pos:pos + 4]
        if not re.fullmatch(rb"[0-9a-f]{4}", prefix):
            raise Incomplete("missing or non-canonical fetch packet length or flush")
        length = int(prefix, 16)
        pos += 4
        if length == 0:
            if pos != len(body):
                raise Incomplete("unexpected data after fetch flush")
            break
        if length == 1:
            if in_pack or prev_was_delim:
                raise Incomplete("unexpected or duplicate fetch delimiter")
            prev_was_delim = True
            continue
        prev_was_delim = False
        if not 5 <= length <= 65520 or pos + length - 4 > len(body):
            raise Incomplete("invalid fetch packet length")
        packet = bytes(body[pos:pos + length - 4])
        pos += len(packet)
        if in_pack:
            if packet[0] == 1:
                if len(packet) < 2:
                    raise Incomplete("empty sideband-1 pack packet")
                pack_packets += 1
                pack_bytes += len(packet) - 1
                # Compare the exact pack across runs independently of how
                # HTTP and sideband packets split it or interleave progress.
                pack_hash.update(memoryview(packet)[1:])
                if len(pack_header) < 12:
                    pack_header.extend(packet[1:1 + 12 - len(pack_header)])
            elif packet[0] == 2:
                continue
            else:
                raise Incomplete("unexpected fetch sideband")
        elif packet == b"packfile\n":
            if b"packfile\n" in seen_sections:
                raise Incomplete("duplicate packfile section header")
            seen_sections.add(b"packfile\n")
            in_pack = True
        elif packet in (b"acknowledgments\n", b"shallow-info\n", b"wanted-refs\n", b"packfile-uris\n"):
            if packet in seen_sections:
                raise Incomplete("duplicate fetch section header")
            seen_sections.add(packet)
        elif packet.startswith(b"ACK "):
            if packet in seen_acks:
                raise Incomplete("duplicate ACK packet in fetch response")
            seen_acks.add(packet)
            ack_count += 1
            ack_bytes += length
        elif packet == b"NAK\n":
            if seen_nak:
                raise Incomplete("duplicate NAK packet in fetch response")
            seen_nak = True
        elif packet == b"ready\n":
            if seen_ready:
                raise Incomplete("duplicate ready packet in fetch response")
            seen_ready = True
        elif packet.startswith((b"shallow ", b"unshallow ")):
            continue
        else:
            raise Incomplete("unexpected pre-packfile fetch packet")
    # Even an empty pack needs the 12-byte header (version 2 or 3) and at least a SHA-1 trailer.
    if in_pack:
        if pack_bytes < 32 or pack_header[:4] != b"PACK":
            raise Incomplete("truncated or invalid fetch pack")
        pack_version = int.from_bytes(pack_header[4:8], "big")
        if pack_version not in (2, 3):
            raise Incomplete("unsupported fetch pack version")
    return dict(ack_count=ack_count, ack_bytes=ack_bytes, pack_bytes=pack_bytes,
                pack_packets=pack_packets,
                pack_sha256=pack_hash.hexdigest() if in_pack else None,
                pack_objects=int.from_bytes(pack_header[8:12], "big") if in_pack else None,
                other_bytes=len(body) - ack_bytes - pack_bytes)


def response_counts(response: bytes, *, v2_fetch=False) -> dict:
    """Count octets at HTTP/1.1, before decoding. Reject incomplete messages."""
    head, sep, body = response.partition(b"\r\n\r\n")
    if not sep or len(head) > MAX_HEADER or len(response) > MAX_RESPONSE:
        raise Incomplete("incomplete or oversized HTTP response")
    status, *lines = head.split(b"\r\n")
    if not re.fullmatch(rb"HTTP/1\.[01] 200(?: .*)?", status):
        raise Incomplete("unsuccessful clone response")
    lengths, transfers = [], []
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or name.strip() != name:
            raise Incomplete("bad HTTP header")
        if name.lower() == b"content-length":
            lengths.append(value.strip())
        if name.lower() == b"transfer-encoding":
            transfers.append(value.strip().lower())
    if lengths and not transfers:
        if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,20}", lengths[0]) or int(lengths[0]) != len(body):
            raise Incomplete("ambiguous or incomplete HTTP length")
        size = len(body)
        decoded = body
    elif not lengths and transfers == [b"chunked"]:
        pos = size = 0
        decoded = bytearray()
        while True:
            end = body.find(b"\r\n", pos, pos + 18)
            if end < 0 or not re.fullmatch(rb"[0-9a-fA-F]{1,16}", body[pos:end]):
                raise Incomplete("invalid chunk size")
            n = int(body[pos:end], 16)
            size = checked_add(size, n)
            pos = end + 2 + n
            if body[pos:pos + 2] != b"\r\n":
                raise Incomplete("truncated chunk")
            if v2_fetch:
                decoded.extend(body[pos - n:pos])
            pos += 2
            if not n:
                break
        if pos != len(body):
            raise Incomplete("unexpected bytes after chunk terminator")
    else:
        raise Incomplete("ambiguous or unsupported HTTP transfer")
    counts = dict(http_bytes=len(response), header_bytes=len(head) + 4,
                  body_bytes=size, transfer_framing_bytes=len(body) - size)
    if v2_fetch:
        counts["fetch"] = fetch_counts(decoded)
    return counts


def response_totals(messages: list[dict]) -> dict:
    if not 1 <= len(messages) <= MAX_REQUESTS:
        raise Incomplete("missing or excessive HTTP exchanges")
    totals = dict(http_bytes=0, header_bytes=0, body_bytes=0, transfer_framing_bytes=0)
    for msg in messages:
        for key in totals:
            totals[key] = checked_add(totals[key], msg[key])
    return dict(requests=len(messages), **totals)


def fg_response(url: str, token: str):
    endpoint = loopback(url)

    def exchange(method, suffix, body, protocol, encoding="identity"):
        # Supply the synthetic credential only to this isolated node, after
        # reading the public clone request. Never forward client headers.
        request = (
            f"{method} {endpoint.path}{suffix} HTTP/1.1\r\nHost: {endpoint.netloc}\r\n"
            f"User-Agent: {USER_AGENT}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
        )
        if protocol:
            request += f"Git-Protocol: {protocol}\r\n"
        if method == "POST":
            if encoding == "gzip":
                request += "Content-Encoding: gzip\r\n"
            request += ("Content-Type: application/x-git-upload-pack-request\r\n"
                        "Accept: application/x-git-upload-pack-result\r\n"
                        f"Content-Length: {len(body)}\r\n")
        # An idle timeout renews on every trickle of bytes. Use one deadline
        # across connect, write and all reads so a busy listener can drain.
        deadline = time.monotonic() + EXCHANGE_TIMEOUT

        def remaining():
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise Incomplete("clone exchange exceeded its deadline")
            return budget

        try:
            with socket.create_connection(("127.0.0.1", endpoint.port), timeout=remaining()) as connection:
                connection.settimeout(remaining())
                connection.sendall((request + "\r\n").encode() + body)
                response = bytearray()
                while len(response) <= MAX_RESPONSE:
                    connection.settimeout(remaining())
                    chunk = connection.recv(min(65536, MAX_RESPONSE + 1 - len(response)))
                    if not chunk:
                        return bytes(response)
                    response.extend(chunk)
                raise Incomplete("oversized clone response")
        except TimeoutError as error:
            raise Incomplete("clone exchange exceeded its deadline") from error
    return exchange


def request_payload(body: bytes, encoding: str) -> bytes:
    """Only inspect the decoded command. Both backends receive the original wire bytes."""
    if len(body) > MAX_REQUEST_BODY:
        raise Incomplete("oversized upload request")
    if encoding == "identity":
        return body
    if encoding != "gzip":
        raise Incomplete("unsupported upload request encoding")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        payload = decoder.decompress(body, MAX_REQUEST_BODY + 1)
    except zlib.error as error:
        raise Incomplete("invalid gzip upload request") from error
    if len(payload) > MAX_REQUEST_BODY or not decoder.eof or decoder.unused_data:
        raise Incomplete("oversized, truncated or trailing gzip upload request")
    return payload


class CloneMeter:
    """One anonymous loopback clone or fetch. Keep no raw header or body logs."""

    def __init__(self, exchange, *, record=None, replay=None, measure_fetch=False):
        self.exchange = exchange
        self.measure_fetch = measure_fetch
        self.record = record
        self.replay = replay
        self.messages = []
        self.failure = None
        self.done = threading.Event()
        self.active = threading.Condition()
        self.client = None
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.1)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}/repo.git"
        self.thread = threading.Thread(target=self._serve)

    def __enter__(self):
        self.thread.start()
        return self

    def _serve(self):
        try:
            while not self.done.is_set():
                try:
                    client, _ = self.listener.accept()
                except TimeoutError:
                    continue
                with client, client.makefile("rb") as reader:
                    client.settimeout(10)
                    with self.active:
                        if self.done.is_set():
                            break
                        self.client = client
                        self.active.notify_all()
                    try:
                        self._request(client, reader)
                    finally:
                        with self.active:
                            self.client = None
        except Exception as error:
            self.failure = error
        finally:
            self.listener.close()

    def _request(self, client, reader):
        if len(self.messages) >= MAX_REQUESTS:
            raise Incomplete("too many clone requests")
        first = reader.readline(512)
        match = re.fullmatch(rb"(GET|POST) /repo.git(/[^ ]+) HTTP/1\.[01]\r\n", first)
        if not match:
            raise Incomplete("unexpected clone request")
        method, suffix = (x.decode("ascii") for x in match.groups())
        if (method, suffix) not in (("GET", "/info/refs?service=git-upload-pack"),
                                    ("POST", "/git-upload-pack")):
            raise Incomplete("unexpected clone operation")
        protocol = ""
        encoding = None
        length = None
        remaining = MAX_HEADER
        while True:
            line = reader.readline(remaining + 1)
            remaining -= len(line)
            if remaining < 0 or not line:
                raise Incomplete("incomplete clone headers")
            if line == b"\r\n":
                break
            name, _, value = line.partition(b":")
            if name.lower() == b"content-length":
                if length is not None or not re.fullmatch(rb"[0-9]{1,7}", value.strip()):
                    raise Incomplete("invalid request length")
                length = int(value.strip())
            elif name.lower() == b"transfer-encoding":
                raise Incomplete("unsupported clone request encoding")
            elif name.lower() == b"content-encoding":
                value = value.strip().lower()
                if encoding is not None or method != "POST" or value not in (b"identity", b"gzip"):
                    raise Incomplete("ambiguous or unsupported upload request encoding")
                encoding = value.decode("ascii")
            elif name.lower() == b"git-protocol":
                if value.strip() not in (b"version=1", b"version=2"):
                    raise Incomplete("unsupported Git protocol")
                protocol = value.strip().decode("ascii")
        if (length or 0) > MAX_REQUEST_BODY or (method == "POST") != bool(length):
            raise Incomplete("invalid clone request body")
        body = reader.read(length or 0)
        if len(body) != (length or 0):
            raise Incomplete("short clone request")
        encoding = encoding or "identity"
        payload = request_payload(body, encoding)
        # Stock Git varies optional capabilities with each server. In the
        # additional paired control, drive the reference backend with the exact
        # requests that reached fg. No authorization headers enter this trace.
        if self.record is not None:
            self.record.append((method, suffix, protocol, body, encoding))
        if self.replay is not None:
            index = len(self.messages)
            if index >= len(self.replay) or self.replay[index][:3] != (method, suffix, protocol):
                raise Incomplete("different clone request sequence")
            body, encoding = self.replay[index][3:]
            payload = request_payload(body, encoding)
        response = self.exchange(method, suffix, body, protocol, encoding)
        # A command pkt-line may include a trailing LF. Scope packet costs
        # to the controlled incremental client, leaving clone timers alone.
        fetch = (self.measure_fetch and protocol == "version=2"
                 and payload.startswith((b"0011command=fetch", b"0012command=fetch\n")))
        counts = response_counts(response, v2_fetch=fetch)
        client.sendall(response)
        self.messages.append(dict(method=method, protocol=protocol, request_encoding=encoding, request_bytes=len(body),
                                  request_sha256=hashlib.sha256(body).hexdigest(), **counts))

    def __exit__(self, kind, exc, tb):
        self.done.set()
        # Wake a pending header/body read even if the client still owns an
        # open socket. The listener thread alone closes the accepted handle.
        with self.active:
            if self.client is not None:
                try:
                    self.client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    # A peer that already closed may have no connected socket.
                    # We still require the worker to exit below.
                    pass
        self.thread.join(28)
        if self.thread.is_alive():
            raise Incomplete("clone listener failed to drain")
        if exc is not None:
            if self.failure:
                exc.add_note(f"clone listener stopped with {type(self.failure).__name__}")
            return
        if self.failure:
            raise self.failure
        if kind is None and self.replay is not None and len(self.messages) != len(self.replay):
            raise Incomplete("incomplete clone request replay")
        if kind is None and (not self.messages or self.messages[0]["method"] != "GET"
                             or self.messages[-1]["method"] != "POST"):
            raise Incomplete("missing discovery or upload response")
