#!/usr/bin/env python3
"""A TCP proxy that ends a connection after N seconds with no byte in either direction.

This is the failure shape of a reverse proxy in front of `fg serve-http`.
Cloudflare's edge, for example, answers 524 when the origin sends nothing for
100 seconds, and nginx has `proxy_read_timeout`. frankengit-bqhn uses it to show
that upload-pack keepalives keep a slow pack preparation alive, and that the
same clone fails without them.

Usage:
  idle_timeout_proxy.py --upstream HOST:PORT --idle-timeout SECONDS --log FILE
                        [--listen 127.0.0.1:0] [--stop-file FILE]

It prints one ready line on stdout, {"type": "proxy_ready", "port": N}, and then
appends one NDJSON record per connection to --log when that connection ends:
  {"conn": 1, "end": "eof" | "idle_timeout" | "error", "bytes_up": ...,
   "bytes_down": ..., "requests": ..., "max_ttfb_ms": ..., "max_idle_ms": ...}
max_ttfb_ms is the longest wait between a client burst and the next upstream
byte. max_idle_ms is the longest gap with no byte in either direction.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import socket
import sys
import threading
import time
from pathlib import Path

LOCK = threading.Lock()


def log_record(path: Path, record: dict) -> None:
    with LOCK, path.open("a") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def relay(conn_id: int, client: socket.socket, upstream_addr: tuple[str, int], idle: float,
          log: Path) -> None:
    record = {"conn": conn_id, "end": "eof", "bytes_up": 0, "bytes_down": 0, "requests": 0,
              "max_ttfb_ms": 0, "max_idle_ms": 0}
    try:
        upstream = socket.create_connection(upstream_addr, timeout=30)
    except OSError as error:
        record.update(end="error", error=f"upstream connect: {error}")
        client.close()
        log_record(log, record)
        return
    upstream.settimeout(None)
    open_up, open_down = True, True
    last_activity = time.monotonic()
    request_started = None  # client bytes forwarded and no upstream byte since
    try:
        while open_down:
            watched = [upstream] + ([client] if open_up else [])
            remaining = idle - (time.monotonic() - last_activity)
            readable, _, _ = select.select(watched, [], [], max(0.0, remaining))
            now = time.monotonic()
            if not readable:
                record["end"] = "idle_timeout"
                record["max_idle_ms"] = max(record["max_idle_ms"], int((now - last_activity) * 1000))
                break
            record["max_idle_ms"] = max(record["max_idle_ms"], int((now - last_activity) * 1000))
            last_activity = now
            for source in readable:
                data = source.recv(65536)
                if source is client:
                    if not data:
                        open_up = False
                        upstream.shutdown(socket.SHUT_WR)
                        continue
                    upstream.sendall(data)
                    record["bytes_up"] += len(data)
                    if request_started is None:
                        request_started = now
                        record["requests"] += 1
                else:
                    if not data:
                        open_down = False
                        break
                    if request_started is not None:
                        record["max_ttfb_ms"] = max(record["max_ttfb_ms"],
                                                    int((now - request_started) * 1000))
                        request_started = None
                    client.sendall(data)
                    record["bytes_down"] += len(data)
    except OSError as error:
        record.update(end="error", error=str(error))
    finally:
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass
        log_record(log, record)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--idle-timeout", type=float, required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--listen", default="127.0.0.1:0")
    parser.add_argument("--stop-file")
    args = parser.parse_args(argv)
    if args.idle_timeout <= 0:
        print("idle_timeout_proxy: --idle-timeout must be positive", file=sys.stderr)
        return 2
    host, _, port = args.upstream.rpartition(":")
    upstream = (host, int(port))
    listen_host, _, listen_port = args.listen.rpartition(":")
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((listen_host, int(listen_port)))
    server.listen(64)
    server.settimeout(0.5)
    print(json.dumps({"type": "proxy_ready", "port": server.getsockname()[1]}), flush=True)
    log = Path(args.log)
    conn_id = 0
    while not (args.stop_file and os.path.exists(args.stop_file)):
        try:
            client, _ = server.accept()
        except socket.timeout:
            continue
        conn_id += 1
        client.settimeout(None)
        threading.Thread(target=relay, args=(conn_id, client, upstream, args.idle_timeout, log),
                         daemon=True).start()
    server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
