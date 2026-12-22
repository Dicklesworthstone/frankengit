#!/usr/bin/env python3
"""Stdlib-only live mixed-workload E2E driver for frankengit-qi3s
(S3-FIFO vs LRU scan-pollution immunity, golden response isomorphism,
peak and final resident charges, oversized bypass, unknown credential refusal,
and graceful drain in SHA-1 & SHA-256).

Uses ONLY the pinned Git oracle (`GIT_ORACLE_BIN`), real prebuilt `fg`, and
Python stdlib (`http.client`, `subprocess`, `concurrent.futures`).
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import pathlib
import re
import resource
import select
import signal
import subprocess
import sys
import time
import urllib.parse
import zlib
from typing import Sequence


TENANT = "11111111111111111111111111111111"
REPO = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
TOKEN_RAW = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
REVOKED_TOKEN_RAW = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"
# Each cold branch alone charges more than the total budget. Per-shard
# routing and adaptive admission determine which hot objects survive.
CACHE_KIB = 256
CACHE_BYTES = CACHE_KIB * 1024
HOT_COUNT = 48
COLD_DIRS = 10
COLD_PER_DIR = 90
OVERSIZED_BYTES = 320 * 1024  # Strictly larger than total 256 KiB cache budget!


def percentile_us(samples_us: list[int], pct: int) -> int:
    if not samples_us:
        return 0
    s = sorted(samples_us)
    # Nearest rank. With ten observations both tail percentiles are the maximum.
    idx = max(0, (len(s) * pct + 99) // 100 - 1)
    return s[idx]


def write_loose_object(git_dir: pathlib.Path, fmt: str, otype: str, body: bytes) -> bytes:
    raw = f"{otype} {len(body)}\0".encode("ascii") + body
    oid = (hashlib.sha1 if fmt == "sha1" else hashlib.sha256)(raw).digest()
    hx = oid.hex()
    p = git_dir / "objects" / hx[:2] / hx[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_bytes(zlib.compress(raw, level=1))
    return oid


def build_tree(git_dir: pathlib.Path, fmt: str, entries: list[tuple[str, bytes, bytes]]) -> bytes:
    parts = []
    for mode, name, oid in sorted(
        entries, key=lambda e: e[1] + (b"/" if e[0] == "40000" else b"")
    ):
        parts.append(mode.encode("ascii") + b" " + name + b"\0" + oid)
    return write_loose_object(git_dir, fmt, "tree", b"".join(parts))


def build_commit(git_dir: pathlib.Path, fmt: str, tree_oid: bytes, msg: str, parent: bytes | None = None) -> bytes:
    parent_line = f"parent {parent.hex()}\n" if parent is not None else ""
    body = (
        f"tree {tree_oid.hex()}\n"
        f"{parent_line}"
        "author QI3S <qi3s@frankengit.invalid> 1760000000 +0000\n"
        "committer QI3S <qi3s@frankengit.invalid> 1760000000 +0000\n\n"
        f"{msg}\n"
    ).encode("utf-8")
    return write_loose_object(git_dir, fmt, "commit", body)


def build_fixture_repo(git_dir: pathlib.Path, fmt: str) -> dict:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        (git_dir / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = true\n")
    else:
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n"
            "[extensions]\n\tobjectformat = sha256\n"
        )

    hot_entries: list[tuple[str, bytes, bytes]] = []
    hot_paths: list[str] = []
    for i in range(HOT_COUNT):
        name = f"hot_{i:02d}.txt"
        prefix = f"hot-working-set-{fmt}-{i:02d}\n".encode("ascii")
        payload = (prefix + (b"H" * 180))[:180]
        oid = write_loose_object(git_dir, fmt, "blob", payload)
        hot_entries.append(("100644", name.encode("ascii"), oid))
        hot_paths.append(name)

    hot_tree_oid = build_tree(git_dir, fmt, hot_entries)
    hot_commit_oid = build_commit(git_dir, fmt, hot_tree_oid, f"qi3s hot working set ({fmt})")
    (git_dir / "refs" / "heads" / "hot").write_text(hot_commit_oid.hex() + "\n", encoding="utf-8")

    main_entries: list[tuple[str, bytes, bytes]] = list(hot_entries)
    for d in range(COLD_DIRS):
        sub_entries: list[tuple[str, bytes, bytes]] = []
        for j in range(COLD_PER_DIR):
            name = f"cold_{d:02d}_{j:03d}.txt"
            prefix = f"cold-scan-{fmt}-{d:02d}-{j:03d}\n".encode("ascii")
            payload = (prefix + (b"C" * 240))[:240]
            oid = write_loose_object(git_dir, fmt, "blob", payload)
            sub_entries.append(("100644", name.encode("ascii"), oid))
        sub_tree_oid = build_tree(git_dir, fmt, sub_entries)
        main_entries.append(("40000", f"cold_dir_{d:02d}".encode("ascii"), sub_tree_oid))

    oversized_payload = (f"OVERSIZED-{fmt}-".encode("ascii") + (b"Z" * OVERSIZED_BYTES))[:OVERSIZED_BYTES]
    oversized_oid = write_loose_object(git_dir, fmt, "blob", oversized_payload)
    main_entries.append(("100644", b"oversized.bin", oversized_oid))

    main_tree_oid = build_tree(git_dir, fmt, main_entries)
    main_commit_oid = build_commit(git_dir, fmt, main_tree_oid, f"qi3s cold scan 1 ({fmt})")
    (git_dir / "refs" / "heads" / "main").write_text(main_commit_oid.hex() + "\n", encoding="utf-8")

    # Keep all timed branches unchanged. A separate descendant changes the
    # bytes at an already warm path and introduces a previously absent file.
    changed_payload = f"updated hot blob ({fmt})\n".encode("ascii")
    changed_oid = write_loose_object(git_dir, fmt, "blob", changed_payload)
    successor_entries = [("100644", hot_entries[0][1], changed_oid), *hot_entries[1:],
                         ("100644", b"oversized.bin", oversized_oid)]
    successor = build_commit(git_dir, fmt, build_tree(git_dir, fmt, successor_entries),
                             "update warmed path", parent=hot_commit_oid)
    (git_dir / "refs" / "heads" / "hot-next").write_text(successor.hex() + "\n", encoding="ascii")

    # Distinct second and third cold-scan branches so three interleaved cold clones
    # each sweep 900 unique one-hit cold objects (331 KiB > 256 KiB cache budget per scan).
    for branch_idx, (branch_name, prefix_tag, fill_byte) in enumerate(
        (
            ("cold-scan-2", "cold-scan-b", b"D"),
            ("cold-scan-3", "cold-scan-c", b"E"),
        ),
        start=2,
    ):
        cold_entries: list[tuple[str, bytes, bytes]] = list(hot_entries)
        for d in range(COLD_DIRS):
            sub_entries_n: list[tuple[str, bytes, bytes]] = []
            for j in range(COLD_PER_DIR):
                name = f"cold{branch_idx}_{d:02d}_{j:03d}.txt"
                prefix = f"{prefix_tag}-{fmt}-{d:02d}-{j:03d}\n".encode("ascii")
                payload = (prefix + (fill_byte * 240))[:240]
                oid = write_loose_object(git_dir, fmt, "blob", payload)
                sub_entries_n.append(("100644", name.encode("ascii"), oid))
            sub_tree_n = build_tree(git_dir, fmt, sub_entries_n)
            cold_entries.append(("40000", f"cold{branch_idx}_dir_{d:02d}".encode("ascii"), sub_tree_n))
        cold_tree_n = build_tree(git_dir, fmt, cold_entries)
        cold_commit_n = build_commit(git_dir, fmt, cold_tree_n, f"qi3s cold scan {branch_idx} ({fmt})")
        (git_dir / "refs" / "heads" / branch_name).write_text(
            cold_commit_n.hex() + "\n", encoding="utf-8"
        )
    return {
        "hot_paths": hot_paths,
        "oversized_sha256": hashlib.sha256(oversized_payload).hexdigest(),
        "hot_tip": hot_commit_oid.hex(),
        "next_tip": successor.hex(),
        "changed_payload": changed_payload,
    }


def write_credentials_v3(path: pathlib.Path, incarnation: str, *, active: bool = True) -> None:
    token_hash = hashlib.sha256(TOKEN_RAW.encode("utf-8")).hexdigest()
    content = f"frankengit-http-credentials-v3 {TENANT} {REPO} {incarnation}\n"
    if active:
        content += f"{token_hash} {PRINCIPAL} read all token\n"
    staged = path.with_suffix(".next")
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(content)
    staged.replace(path)


def post_source_blobs(
    host: str,
    port: int,
    route: str,
    fmt: str,
    ref_name: str,
    paths: Sequence[str],
    auth_header: str,
    expect_status: int = 200,
) -> tuple[bytes, int, int]:
    fields = [("ref", ref_name), ("object_format", fmt)]
    for p in paths:
        fields.append(("path_hex", p.encode("utf-8").hex()))
    body = urllib.parse.urlencode(fields).encode("ascii")
    t0 = time.monotonic_ns()
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        conn.request(
            "POST",
            f"{route}/api/v1/source/blobs",
            body=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": auth_header,
                "Connection": "close",
                "User-Agent": "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)",
            },
        )
        resp = conn.getresponse()
        data = resp.read()
        if resp.status != expect_status:
            raise RuntimeError(
                f"POST {route}/api/v1/source/blobs returned HTTP {resp.status} "
                f"(expected {expect_status}): {data[:200]!r}"
            )
    finally:
        conn.close()
    dt_us = max(1, (time.monotonic_ns() - t0) // 1000)
    return data, dt_us, resp.status


def tree_digest(root: pathlib.Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.is_file():
            h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def clone_command(
    git_bin: str,
    url: str,
    dest: pathlib.Path,
    branch: str,
) -> tuple[list[str], dict[str, str]]:
    parsed = urllib.parse.urlparse(url)
    clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(dest.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "http.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {TOKEN_RAW}",
        "GIT_CONFIG_KEY_1": "http.proxy",
        "GIT_CONFIG_VALUE_1": "",
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    for k in ("GIT_EXEC_PATH", "GIT_TEMPLATE_DIR"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    return [
        git_bin, "-c", "transfer.unpackLimit=1", "clone", "--quiet",
        "--single-branch", "--branch", branch, clean_url, str(dest),
    ], env


def run_pinned_git_clone(
    git_bin: str,
    url: str,
    dest: pathlib.Path,
    branch: str,
    verify_fsck: bool = True,
) -> tuple[str, int]:
    command, env = clone_command(git_bin, url, dest, branch)
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        command,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    dt_us = max(1, (time.monotonic_ns() - t0) // 1000)
    if proc.returncode != 0:
        raise RuntimeError(f"pinned git clone ({branch}) failed ({proc.returncode}): {proc.stderr}")
    if verify_fsck:
        fsck = subprocess.run(
            [git_bin, "-C", str(dest), "fsck", "--full", "--strict"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        if fsck.returncode != 0:
            raise RuntimeError(f"pinned git fsck ({branch}) failed ({fsck.returncode}): {fsck.stderr}")
    return tree_digest(dest), dt_us


def drain_receipt(proc: subprocess.Popen) -> dict | None:
    """Read the terminal listener receipt only after the server exits."""
    proc.wait(timeout=30)
    receipts = [json.loads(line) for line in proc.stdout if line.strip()]
    return receipts[0] if len(receipts) == 1 else None


def clean_drain(trial: dict) -> bool:
    receipt = trial.get("drain")
    if trial.get("exit_code") != 0 or not isinstance(receipt, dict):
        return False
    counts = [receipt.get(k) for k in ("accepted", "completed_transports", "refused_transports")]
    return (
        receipt.get("type") == "smart_http_drained"
        and all(type(n) is int and n >= 0 for n in counts)
        and counts[0] > 0 and counts[0] == counts[1] + counts[2]
    )


def clean_signal(trial: dict) -> bool:
    return (
        clean_drain(trial) and trial.get("signal_observed") is True
        and trial.get("clone_in_progress") is True
        and trial.get("clone_exit") in (0, 128)
    )


def clone_pack_digest(dest: pathlib.Path) -> str:
    packs = list((dest / ".git" / "objects" / "pack").glob("*.pack"))
    if len(packs) != 1:
        raise RuntimeError(f"{dest.name} expected one clone pack, found {len(packs)}")
    return hashlib.sha256(packs[0].read_bytes()).hexdigest()


def cache_metrics(stderr_text: str) -> dict:
    """Keep the server's observations, including absent fields on older binaries."""
    records = []
    for line in stderr_text.splitlines():
        if not line.lstrip().startswith("{") or "object_decode" not in line:
            continue
        event = json.loads(line)
        if event.get("cache") == "object_decode":
            records.append(event)
    if (len(records) != 1 or records[0].get("schema") != "frankengit.e2e.v1"
            or records[0].get("kind") != "cache_telemetry"):
        raise RuntimeError("expected exactly one object_decode cache_telemetry record")
    fields = ("policy", "hits", "misses", "ghost_hits", "promotions", "oversize_bypasses",
              "bytes_resident", "peak_bytes_resident", "max_cache_bytes")
    metrics = {key: records[0].get(key) for key in fields}
    hits, misses = metrics["hits"], metrics["misses"]
    if type(hits) is int and type(misses) is int and hits + misses > 0:
        metrics["hit_ppm"] = hits * 1_000_000 // (hits + misses)
    return metrics


def valid_byte_accounting(trial: dict) -> bool:
    # Each listener warms nonempty objects before the timed or interrupted
    # clone. The cache may be empty at drain, but its peak must be positive.
    final = trial.get("bytes_resident")
    peak = trial.get("peak_bytes_resident")
    limit = trial.get("max_cache_bytes")
    return (all(type(n) is int for n in (final, peak, limit))
            and 0 <= final <= peak and 0 < peak <= limit == CACHE_BYTES)


def run_policy_trial(
    fg_bin: str,
    git_bin: str,
    node_dir: pathlib.Path,
    creds_path: pathlib.Path,
    work_trial: pathlib.Path,
    fmt: str,
    fixture: dict,
    policy_flag: str,
    sigterm_drain: bool = False,
) -> dict:
    work_trial.mkdir(mode=0o700, parents=True, exist_ok=True)
    stop_file = work_trial / "stop.flag"
    stderr_log = work_trial / "server.stderr"
    auth_header = f"Bearer {TOKEN_RAW}"
    revoked_header = f"Bearer {REVOKED_TOKEN_RAW}"

    cmd = [
        fg_bin,
        "serve-http",
        str(node_dir),
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_path),
        "--allow-source",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "8",
        "--pack-cache-mib",
        "0",
        "--received-pack-cache-mib",
        "0",
        "--object-decode-cache-kib",
        str(CACHE_KIB),
        "--eviction-policy",
        policy_flag,
    ]
    stderr_fh = open(stderr_log, "wb")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
    )
    try:
        if not select.select([proc.stdout], [], [], 30)[0]:
            raise RuntimeError("serve-http did not announce readiness within 30s")
        ready_line = proc.stdout.readline()
        if not ready_line:
            raise RuntimeError(f"fg serve-http exited before ready: {stderr_log.read_text(errors='replace')}")
        ready = json.loads(ready_line)
        url = str(ready["url"])
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = int(parsed.port or 80)
        route = parsed.path

        hot_paths: list[str] = fixture["hot_paths"]
        golden_api_digests: dict[str, str] = {}
        hot_fetch_latencies_us: list[int] = []
        hot_api_latencies_us: list[int] = []
        hot_tree_digest = ""

        # 1. Warm the hot blobs in object_decode_cache with three clones.
        #    and capture golden API JSON digests via POST /api/v1/source/blobs.
        for w in range(3):
            td, _ = run_pinned_git_clone(
                git_bin, url, work_trial / f"warm_hot_{w}", "hot", verify_fsck=(w == 0)
            )
            if hot_tree_digest:
                assert td == hot_tree_digest, "hot tree digest drifted during warmup"
            hot_tree_digest = td
        for p in hot_paths:
            body, _, _ = post_source_blobs(host, port, route, fmt, "refs/heads/hot", [p], auth_header)
            golden_api_digests[p] = hashlib.sha256(body).hexdigest()

        # An unknown credential and the previously valid principal after
        # revocation must both receive a refusal while the same data is hot.
        _, _, auth_status = post_source_blobs(
            host, port, route, fmt, "refs/heads/hot", [hot_paths[0]], revoked_header, expect_status=401
        )
        write_credentials_v3(creds_path, fixture["incarnation"], active=False)
        try:
            _, _, revoked_status = post_source_blobs(
                host, port, route, fmt, "refs/heads/hot", [hot_paths[0]], auth_header, expect_status=401
            )
        finally:
            write_credentials_v3(creds_path, fixture["incarnation"])
        restored, _, _ = post_source_blobs(host, port, route, fmt, "refs/heads/hot", [hot_paths[0]], auth_header)
        if hashlib.sha256(restored).hexdigest() != golden_api_digests[hot_paths[0]]:
            raise RuntimeError("restored access returned a different hot response")

        if sigterm_drain:
            # This is the last listener for the disposable fixture. Move the
            # warmed branch with an exact predecessor, outside the timed runs.
            old_tip = json.loads(restored)["commit"]
            if old_tip != fixture["hot_tip"]:
                raise RuntimeError(f"unexpected hot tip before update: {old_tip}")
            moved = subprocess.run(
                [fg_bin, "branch", "update", str(node_dir), TENANT, REPO, "--trusted-local",
                 "--principal", PRINCIPAL, "--idempotency-key", f"qi3s-move-{fmt}",
                 "--object-format", fmt, "--ref", "refs/heads/hot",
                 "--expected-tip", old_tip, "--target", fixture["next_tip"]],
                capture_output=True, text=True, timeout=60, check=False,
            )
            if moved.returncode:
                raise RuntimeError(f"fixture branch update failed: {moved.stderr[-1000:]}")
            changed, _, _ = post_source_blobs(
                host, port, route, fmt, "refs/heads/hot", [hot_paths[0], "oversized.bin"], auth_header
            )
            new_doc = json.loads(changed)
            added = base64.b64decode(new_doc["blobs"][1]["content_base64"], validate=True)
            updated = base64.b64decode(new_doc["blobs"][0]["content_base64"], validate=True)
            if (new_doc["commit"] != fixture["next_tip"] or updated != fixture["changed_payload"]
                    or hashlib.sha256(added).hexdigest() != fixture["oversized_sha256"]):
                raise RuntimeError("warm branch read missed the new commit or its new file")

            dest = work_trial / "sigterm_cold"
            command, env = clone_command(git_bin, url, dest, "main")
            with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    deadline = time.monotonic() + 10
                    while not (dest / ".git").is_dir() and client.poll() is None:
                        if time.monotonic() >= deadline:
                            raise RuntimeError("cold clone did not start within 10s")
                        time.sleep(0.002)
                    body, _, _ = post_source_blobs(
                        host, port, route, fmt, "refs/heads/hot", [hot_paths[0]], auth_header
                    )
                    if json.loads(body)["commit"] != fixture["next_tip"]:
                        raise RuntimeError("warm response returned the old tip during the clone")
                    in_progress = client.poll() is None
                    proc.send_signal(signal.SIGTERM)
                    receipt = drain_receipt(proc)
                    _, client_error = client.communicate(timeout=15)
                finally:
                    if client.poll() is None:
                        client.kill()
                        client.communicate()
            diagnostics = stderr_log.read_text(encoding="utf-8", errors="replace")
            return {
                **cache_metrics(diagnostics),
                "exit_code": proc.returncode,
                "drain": receipt,
                "signal_observed": "termination signal received" in diagnostics,
                "clone_in_progress": in_progress,
                "clone_exit": client.returncode,
                "clone_stderr_sha256": hashlib.sha256(client_error).hexdigest(),
                "previous_tip": old_tip,
                "observed_tip": new_doc["commit"],
                "expected_tip": fixture["next_tip"],
            }

        # 2. Multi-round interleaved cold full-repo scans (each 900 unique cold
        #    blobs = 331 KiB > 256 KiB cache budget) paired with hot working-set
        #    fetches and concurrent browse traffic, directly stressing scan-pollution
        #    immunity in object_decode_cache!
        clone_digests: list[str] = []
        c1_dig, _ = run_pinned_git_clone(git_bin, url, work_trial / "clone_1", "main", verify_fsck=True)
        clone_digests.append(c1_dig)
        for r in range(2):
            td, dt_fetch = run_pinned_git_clone(
                git_bin, url, work_trial / f"post_hot_r1_{r}", "hot", verify_fsck=(r == 0)
            )
            assert td == hot_tree_digest, "post-scan-1 hot tree digest mismatch"
            hot_fetch_latencies_us.append(dt_fetch)

        c2_dig, _ = run_pinned_git_clone(git_bin, url, work_trial / "clone_2", "cold-scan-2", verify_fsck=True)
        clone_digests.append(c2_dig)
        for r in range(2):
            td, dt_fetch = run_pinned_git_clone(
                git_bin, url, work_trial / f"post_hot_r2_{r}", "hot", verify_fsck=False
            )
            assert td == hot_tree_digest, "post-scan-2 hot tree digest mismatch"
            hot_fetch_latencies_us.append(dt_fetch)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            f_clone3 = pool.submit(run_pinned_git_clone, git_bin, url, work_trial / "clone_3", "cold-scan-3", True)
            for p in hot_paths[:16]:
                body, dt_api, _ = post_source_blobs(host, port, route, fmt, "refs/heads/hot", [p], auth_header)
                assert hashlib.sha256(body).hexdigest() == golden_api_digests[p]
                hot_api_latencies_us.append(dt_api)
            c3_dig, _ = f_clone3.result()
            clone_digests.append(c3_dig)

        # 3. Post-clone hot fetch + browse sweep (directly measures scan-pollution immunity
        #    in object_decode_cache!).
        for r in range(6):
            td, dt_fetch = run_pinned_git_clone(
                git_bin, url, work_trial / f"post_hot_{r}", "hot", verify_fsck=(r == 0)
            )
            assert td == hot_tree_digest, "post-clone hot tree digest mismatch"
            hot_fetch_latencies_us.append(dt_fetch)
        for p in hot_paths:
            body, dt_api, _ = post_source_blobs(host, port, route, fmt, "refs/heads/hot", [p], auth_header)
            assert hashlib.sha256(body).hexdigest() == golden_api_digests[p]
            hot_api_latencies_us.append(dt_api)

        # 4. Oversized object (320 KiB > 256 KiB total cache budget!) served cleanly.
        ov_body, _, _ = post_source_blobs(
            host, port, route, fmt, "refs/heads/main", ["oversized.bin"], auth_header
        )
        ov_doc = json.loads(ov_body.decode("utf-8"))
        ov_b64 = ov_doc["blobs"][0]["content_base64"]
        ov_raw = base64.b64decode(ov_b64)
        assert hashlib.sha256(ov_raw).hexdigest() == fixture["oversized_sha256"], "oversized payload mismatch"
        oversized_api_sha256 = hashlib.sha256(ov_body).hexdigest()

        # 5. Graceful drain via stop-file.
        stop_file.write_text("stop\n", encoding="utf-8")
        receipt = drain_receipt(proc)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        proc.stdout.close()
        stderr_fh.close()

    stderr_text = stderr_log.read_text(encoding="utf-8", errors="replace")
    return {
        **cache_metrics(stderr_text),
        "exit_code": proc.returncode,
        "drain": receipt,
        "p50_us": percentile_us(hot_fetch_latencies_us, 50),
        "p95_us": percentile_us(hot_fetch_latencies_us, 95),
        "p99_us": percentile_us(hot_fetch_latencies_us, 99),
        "api_p50_us": percentile_us(hot_api_latencies_us, 50),
        "api_p95_us": percentile_us(hot_api_latencies_us, 95),
        "api_p99_us": percentile_us(hot_api_latencies_us, 99),
        "api_raw_samples_us": hot_api_latencies_us,
        "sample_count": len(hot_fetch_latencies_us),
        "raw_samples_us": hot_fetch_latencies_us,
        "golden_api_sha256": hashlib.sha256(
            json.dumps(golden_api_digests, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "oversized_api_sha256": oversized_api_sha256,
        "hot_tree_sha256": hot_tree_digest,
        "clone_tree_sha256": clone_digests[0],
        "clone_tree_2_sha256": clone_digests[1],
        "clone_tree_3_sha256": clone_digests[2],
        "clone_tree_consistent": len(set(clone_digests)) == 3,
        "clone_pack_sha256": [clone_pack_digest(work_trial / f"clone_{i}") for i in (1, 2, 3)],
        "revoked_auth_refused": auth_status == revoked_status == 401,
    }


def valid_digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_benchmark_report(report: dict) -> list[str]:
    """Check each run against its counters, raw samples and independent LRU control."""
    errors = []
    formats = report.get("formats")
    if not isinstance(formats, dict) or not valid_digest(report.get("fg_sha256")):
        return ["missing formats or executable digest"]
    checksums = {
        "golden_api_sha256": "API golden response",
        "oversized_api_sha256": "oversized blob API",
        "hot_tree_sha256": "hot branch Git tree",
        "clone_tree_sha256": "first cold tree",
        "clone_tree_2_sha256": "second cold tree",
        "clone_tree_3_sha256": "third cold tree",
    }
    for fmt in ("sha1", "sha256"):
        group = formats.get(fmt)
        if not isinstance(group, dict):
            errors.append(f"missing format coverage: {fmt}")
            continue
        trials = ("lru_baseline", "s3_fifo_adaptive", "s3_fifo_adaptive_aa", "sigterm")
        if not all(isinstance(group.get(k), dict) and group[k] for k in trials):
            errors.append(f"{fmt}: missing required trial(s)")
            continue
        lru = group["lru_baseline"]
        for label in trials:
            trial = group[label]
            at = f"{fmt}/{label}"
            expected = "lru-baseline" if label == "lru_baseline" else "s3-fifo-adaptive"
            if trial.get("policy") != expected:
                errors.append(f"{at}: wrong observed policy")
            if not valid_byte_accounting(trial):
                errors.append(f"{at}: bytes_resident exceeded the budget or invalid final/peak/limit "
                              f"({trial.get('bytes_resident')}/{trial.get('peak_bytes_resident')}/"
                              f"{trial.get('max_cache_bytes')}, expected limit {CACHE_BYTES})")
            if label == "sigterm":
                continue
            for key, name in checksums.items():
                if not valid_digest(trial.get(key)) or trial[key] != lru.get(key):
                    errors.append(f"{at}: {name} checksum mismatch")
            packs = trial.get("clone_pack_sha256")
            if (not isinstance(packs, list) or len(packs) != 3 or not all(map(valid_digest, packs))
                    or packs != lru.get("clone_pack_sha256") or len(set(packs)) != 3):
                errors.append(f"{at}: missing or inconsistent clone pack checksums")
            if trial.get("clone_tree_consistent") is not True:
                errors.append(f"{at}: inconsistent clone trees")
            if not clean_drain(trial) or trial.get("revoked_auth_refused") is not True:
                errors.append(f"{at}: missing drain or credential refusal")
            counts = [trial.get(k) for k in ("hits", "misses", "ghost_hits", "oversize_bypasses")]
            if (not all(type(n) is int and n >= 0 for n in counts)
                    or counts[0] + counts[1] == 0 or counts[3] == 0):
                errors.append(f"{at}: missing cache activity or oversized bypass")
            else:
                ppm = counts[0] * 1_000_000 // (counts[0] + counts[1])
                if type(trial.get("hit_ppm")) is not int or trial["hit_ppm"] != ppm:
                    errors.append(f"{at}: hit rate disagrees with counters")
                if label != "lru_baseline" and type(lru.get("hit_ppm")) is int and ppm <= lru["hit_ppm"]:
                    errors.append(f"{at}: scan-immunity failure: {ppm} <= {lru['hit_ppm']}")
            for prefix, size in (("", 10), ("api_", HOT_COUNT + 16)):
                samples = trial.get(prefix + "raw_samples_us")
                if (not isinstance(samples, list) or len(samples) != size
                        or not all(type(us) is int and us > 0 for us in samples)
                        or (not prefix and trial.get("sample_count") != size)):
                    errors.append(f"{at}: invalid {prefix}sample coverage")
                    continue
                for pct in (50, 95, 99):
                    key = f"{prefix}p{pct}_us"
                    measured = percentile_us(samples, pct)
                    if trial.get(key) != measured:
                        errors.append(f"{at}: {key} disagrees with raw observations")
                    if (pct >= 95 and label != "lru_baseline" and type(lru.get(key)) is int
                            and measured >= lru[key]):
                        errors.append(f"{at}: {key} {measured} did not improve on LRU {lru[key]}")
        signal_trial = group["sigterm"]
        if not clean_signal(signal_trial) or group.get("sigterm_drain_clean") is not True:
            errors.append(f"{fmt}: SIGTERM graceful drain check failed")
        else:
            old, new = signal_trial.get("previous_tip"), signal_trial.get("observed_tip")
            length = 40 if fmt == "sha1" else 64
            if (old == new or signal_trial.get("expected_tip") != new
                    or not all(isinstance(oid, str) and len(oid) == length
                               and re.fullmatch("[0-9a-f]+", oid) for oid in (old, new))):
                errors.append(f"{fmt}: branch movement missing or stale")
    return errors


def main(argv: Sequence[str]) -> int:
    if not __debug__:
        raise RuntimeError("cache verification requires enabled Python assertions")
    if len(argv) < 4:
        sys.stderr.write("usage: s3_fifo_cache_e2e.py <fg-bin> <git-oracle-bin> <work-dir> [report-out]\n")
        return 2
    fg_bin = argv[1]
    digest = hashlib.sha256()
    with open(fg_bin, "rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    fg_digest = digest.hexdigest()
    git_bin = argv[2]
    work = pathlib.Path(argv[3])
    report_out = pathlib.Path(argv[4]) if len(argv) >= 5 else None

    formats_report = {}
    for fmt in ("sha1", "sha256"):
        fdir = work / fmt
        fdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        src_dir = fdir / "src.git"
        node_dir = fdir / "node"
        fixture = build_fixture_repo(src_dir, fmt)

        subprocess.run([fg_bin, "init", str(node_dir), TENANT, REPO, fmt], check=True, timeout=120)
        imp = subprocess.run(
            [fg_bin, "import", str(node_dir), TENANT, REPO, PRINCIPAL, f"seed-qi3s-{fmt}", str(src_dir), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if imp.returncode != 0:
            raise RuntimeError(f"fg import failed ({fmt}): {imp.stderr}")
        inc = str(json.loads(imp.stdout)["repository_incarnation_id"])
        fixture["incarnation"] = inc
        creds = fdir / "creds.v3"
        write_credentials_v3(creds, inc)

        lru_res = run_policy_trial(fg_bin, git_bin, node_dir, creds, fdir / "trial_lru", fmt, fixture, "lru-baseline")
        s3_res = run_policy_trial(fg_bin, git_bin, node_dir, creds, fdir / "trial_s3", fmt, fixture, "s3-fifo-adaptive")
        s3_aa = run_policy_trial(fg_bin, git_bin, node_dir, creds, fdir / "trial_s3_aa", fmt, fixture, "s3-fifo-adaptive")
        sig_res = run_policy_trial(
            fg_bin, git_bin, node_dir, creds, fdir / "trial_sigterm", fmt, fixture, "s3-fifo-adaptive", sigterm_drain=True
        )
        formats_report[fmt] = {
            "lru_baseline": lru_res,
            "s3_fifo_adaptive": s3_res,
            "s3_fifo_adaptive_aa": s3_aa,
            "sigterm": sig_res,
            "sigterm_drain_clean": clean_signal(sig_res),
        }

    peak_rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    report = {
        "schema": "frankengit.s3_fifo_cache_e2e.v1",
        "fg_sha256": fg_digest,
        "peak_child_rss_kb": peak_rss_kb,
        "formats": formats_report,
    }
    violations = validate_benchmark_report(report)
    report["violations"] = violations
    report["status"] = "pass" if not violations else "fail"

    rendered = json.dumps(report, indent=2, sort_keys=True)
    if report_out is not None:
        report_out.write_text(rendered + "\n", encoding="utf-8")
    for violation in violations:
        print(violation, file=sys.stderr)
    sys.stdout.write(rendered + "\n")
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
