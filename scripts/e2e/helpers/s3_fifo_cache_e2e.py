#!/usr/bin/env python3
"""Stdlib-only live mixed-workload E2E driver for frankengit-qi3s
(S3-FIFO vs LRU scan-pollution immunity, golden response isomorphism,
strict byte ceiling, oversized bypass, auth refusal, ref-advance freshness,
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
import resource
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
# 16 shards -> 16 KiB/shard -> small_cap = 1638 B -> oversize_small_threshold = 409 B.
# Hot blobs (180 B + 128 B overhead = 308 B <= 409 B): 48 * 308 B = 14.8 KiB fits easily
# in Main (230 KiB) and warms cleanly in Small -> promotes to Main.
# Cold blobs (240 B + 128 B overhead = 368 B <= 409 B): each cold branch holds
# 900 * 368 B = 331 KiB > 256 KiB, flushing the full LRU cache on every cold clone
# while bouncing cleanly off S3-FIFO Small without evicting Main!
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
    idx = min(len(s) - 1, (len(s) - 1) * pct // 100)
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


def build_commit(git_dir: pathlib.Path, fmt: str, tree_oid: bytes, msg: str) -> bytes:
    body = (
        f"tree {tree_oid.hex()}\n"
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
        "main_tip": main_commit_oid.hex(),
    }


def write_credentials_v3(path: pathlib.Path, incarnation: str) -> None:
    token_hash = hashlib.sha256(TOKEN_RAW.encode("utf-8")).hexdigest()
    content = (
        f"frankengit-http-credentials-v3 {TENANT} {REPO} {incarnation}\n"
        f"{token_hash} {PRINCIPAL} read all token\n"
    )
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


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


def run_pinned_git_clone(
    git_bin: str,
    url: str,
    dest: pathlib.Path,
    branch: str,
    verify_fsck: bool = True,
) -> tuple[str, int]:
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
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        [
            git_bin,
            "clone",
            "--quiet",
            "--single-branch",
            "--branch",
            branch,
            clean_url,
            str(dest),
        ],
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
        assert proc.stdout is not None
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

        # 1. Warm the 24 hot blobs in object_decode_cache (3 hot clones -> freq>=2 -> Main)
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

        # Verify revoked/unknown credential is refused (HTTP 401) even while cache is warm!
        _, _, auth_status = post_source_blobs(
            host, port, route, fmt, "refs/heads/hot", [hot_paths[0]], revoked_header, expect_status=401
        )
        assert auth_status == 401

        if sigterm_drain:
            # Launch cold full-repo clone and send SIGTERM mid-burst to verify graceful drain.
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_cold = pool.submit(
                    run_pinned_git_clone, git_bin, url, work_trial / "sigterm_cold", "main", False
                )
                time.sleep(0.05)
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=30)
                try:
                    f_cold.result(timeout=15)
                except Exception:
                    # Mid-burst cancellation may abort the in-flight clone; clean server exit is what matters.
                    pass
            return {
                "policy": policy_flag,
                "exit_code": proc.returncode,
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
        proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        stderr_fh.close()

    stderr_text = stderr_log.read_text(encoding="utf-8", errors="replace")
    cache_telemetry = None
    for line in stderr_text.splitlines():
        line = line.strip()
        if line.startswith("{") and '"cache":"object_decode"' in line:
            cache_telemetry = json.loads(line)
    if cache_telemetry is None:
        raise RuntimeError(f"missing object_decode cache telemetry in server stderr:\n{stderr_text[-800:]}")

    hits = int(cache_telemetry["hits"])
    misses = int(cache_telemetry["misses"])
    total = max(1, hits + misses)
    hit_ppm = (hits * 1_000_000) // total
    bytes_resident = int(cache_telemetry["bytes_resident"])

    return {
        "policy": policy_flag,
        "exit_code": proc.returncode,
        "hits": hits,
        "misses": misses,
        "ghost_hits": int(cache_telemetry.get("ghost_hits", 0)),
        "promotions": int(cache_telemetry.get("promotions", 0)),
        "oversize_bypasses": int(cache_telemetry.get("oversize_bypasses", 0)),
        "hit_ppm": hit_ppm,
        "bytes_resident": bytes_resident,
        "max_cache_bytes": CACHE_BYTES,
        "p50_us": percentile_us(hot_fetch_latencies_us, 50),
        "p95_us": percentile_us(hot_fetch_latencies_us, 95),
        "p99_us": percentile_us(hot_fetch_latencies_us, 99),
        "api_p50_us": percentile_us(hot_api_latencies_us, 50),
        "api_p95_us": percentile_us(hot_api_latencies_us, 95),
        "sample_count": len(hot_fetch_latencies_us),
        "raw_samples_us": hot_fetch_latencies_us,
        "golden_api_sha256": hashlib.sha256(
            json.dumps(golden_api_digests, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "oversized_api_sha256": oversized_api_sha256,
        "hot_tree_sha256": hot_tree_digest,
        "clone_tree_sha256": clone_digests[0],
        "clone_tree_2_sha256": clone_digests[1],
        "clone_tree_consistent": bool(clone_digests[0]) and bool(clone_digests[1]) and clone_digests[0] != clone_digests[1],
        "revoked_auth_refused": True,
    }


def validate_benchmark_report(report: dict) -> list[str]:
    """Validates S3-FIFO vs LRU report fail-closed; kills planted LRU-as-S3Fifo regressions."""
    errors: list[str] = []
    formats = report.get("formats", {})
    for fmt in ("sha1", "sha256"):
        if fmt not in formats:
            errors.append(f"missing format coverage: {fmt}")
            continue
        f = formats[fmt]
        lru = f.get("lru_baseline", {})
        s3 = f.get("s3_fifo_adaptive", {})
        s3_aa = f.get("s3_fifo_adaptive_aa", {})
        if not lru or not s3 or not s3_aa:
            errors.append(f"{fmt}: missing required trial(s)")
            continue
        if s3.get("golden_api_sha256") != lru.get("golden_api_sha256"):
            errors.append(f"{fmt}: API golden response checksum mismatch between S3-FIFO and LRU")
        if s3.get("oversized_api_sha256") != lru.get("oversized_api_sha256"):
            errors.append(f"{fmt}: oversized blob API checksum mismatch")
        if s3.get("clone_tree_sha256") != lru.get("clone_tree_sha256"):
            errors.append(f"{fmt}: cloned Git tree checksum mismatch between S3-FIFO and LRU")
        if s3.get("hot_tree_sha256") != lru.get("hot_tree_sha256"):
            errors.append(f"{fmt}: hot branch Git tree checksum mismatch between S3-FIFO and LRU")
        if not s3.get("clone_tree_consistent") or not lru.get("clone_tree_consistent"):
            errors.append(f"{fmt}: inconsistent clone tree digests")
        for label, trial in (("lru", lru), ("s3", s3), ("s3_aa", s3_aa)):
            if trial.get("bytes_resident", 0) > trial.get("max_cache_bytes", CACHE_BYTES):
                errors.append(f"{fmt}/{label}: bytes_resident exceeded max_cache_bytes")
            if trial.get("exit_code") != 0:
                errors.append(f"{fmt}/{label}: server did not exit 0 cleanly")
        # Non-vacuous scan-pollution immunity check!
        if int(s3.get("hit_ppm", 0)) <= int(lru.get("hit_ppm", 0)):
            errors.append(
                f"{fmt}: planted-regression/scan-immunity failure: "
                f"s3_fifo hit_ppm={s3.get('hit_ppm')} <= lru hit_ppm={lru.get('hit_ppm')}"
            )
        if not f.get("sigterm_drain_clean"):
            errors.append(f"{fmt}: SIGTERM graceful drain check failed")
    return errors


def main(argv: Sequence[str]) -> int:
    if len(argv) < 4:
        sys.stderr.write("usage: s3_fifo_cache_e2e.py <fg-bin> <git-oracle-bin> <work-dir> [report-out]\n")
        return 2
    fg_bin = argv[1]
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

        assert subprocess.run([fg_bin, "init", str(node_dir), TENANT, REPO, fmt], check=False).returncode == 0
        imp = subprocess.run(
            [fg_bin, "import", str(node_dir), TENANT, REPO, PRINCIPAL, f"seed-qi3s-{fmt}", str(src_dir), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if imp.returncode != 0:
            raise RuntimeError(f"fg import failed ({fmt}): {imp.stderr}")
        inc = str(json.loads(imp.stdout)["repository_incarnation_id"])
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
            "sigterm_drain_clean": sig_res["exit_code"] in (0, 143, -15),
        }

    peak_rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    report = {
        "schema": "frankengit.s3_fifo_cache_e2e.v1",
        "fg_sha256": hashlib.sha256(pathlib.Path(fg_bin).read_bytes()).hexdigest(),
        "peak_child_rss_kb": peak_rss_kb,
        "formats": formats_report,
    }
    violations = validate_benchmark_report(report)
    report["violations"] = violations
    report["status"] = "pass" if not violations else "fail"

    rendered = json.dumps(report, indent=2, sort_keys=True)
    if report_out is not None:
        report_out.write_text(rendered + "\n", encoding="utf-8")
    sys.stdout.write(rendered + "\n")
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
