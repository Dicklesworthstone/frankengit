#!/usr/bin/env python3
"""Live binary E2E verifier for frankengit-mfu9:
- Real >= 6,645-file (6,650-file) repository corpus + real 36 MiB (> 32 MiB)
  `.beads/issues.jsonl` blob built with pure stdlib loose-object writer (zero host git).
- Real prebuilt `fg init`, `fg import --max-expanded-mib 256`, `fg index cold`,
  `fg index symbols build/query`, and `fg index maintain` convergence check.
- Proves peak RSS <= 128 MiB during sharded cold ingestion, bit-exact shard
  invariance (`shard_files=64` vs `512`), corrupt-checkpoint fallback, honest
  `SkippedOversizedBlob` provenance, SHA-256 parity, and 0 orphans.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys
import time
import zlib

TENANT_HEX = "71" * 16
REPO_HEX = "72" * 16
OWNER_HEX = "41" * 16
GIANT_BYTES = 36 * 1024 * 1024  # 36 MiB (> 32 MiB threshold!)
TOTAL_RS_FILES = 6649  # + 1 giant JSONL = 6,650 files (>= 6,645!)


def run_cmd(argv: list[str], cwd: Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_fg_with_peak_rss(argv: list[str], timeout: int = 180) -> tuple[int, str, str, int]:
    """Runs `argv` and measures exact child peak RSS in KiB via wait4 rusage."""
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    # Drain pipes while child runs, then collect exact child rusage via wait4.
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    # Use communicate-like polling? Simpler: spawn a tiny python runner or read pipes
    # before os.wait4 so wait4 captures exact child ru_maxrss!
    import selectors

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, out_chunks)
    sel.register(proc.stderr, selectors.EVENT_READ, err_chunks)
    deadline = time.monotonic() + timeout
    while sel.get_map():
        rem = max(0.05, deadline - time.monotonic())
        events = sel.select(timeout=rem)
        if not events and time.monotonic() >= deadline:
            proc.kill()
            break
        for key, _ in events:
            chunk = os.read(key.fd, 65536)
            if not chunk:
                sel.unregister(key.fileobj)
            else:
                key.data.append(chunk)
    sel.close()
    _, status, rusage = os.wait4(proc.pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    proc.stdout.close()
    proc.stderr.close()
    return (
        proc.returncode,
        b"".join(out_chunks).decode("utf-8", errors="replace"),
        b"".join(err_chunks).decode("utf-8", errors="replace"),
        int(rusage.ru_maxrss),
    )


KIND_CODE = {"commit": 1, "tree": 2, "blob": 3}


def git_object_digest(fmt: str, kind: str, body: bytes) -> bytes:
    header = f"{kind} {len(body)}\0".encode("ascii")
    raw = header + body
    return hashlib.sha1(raw).digest() if fmt == "sha1" else hashlib.sha256(raw).digest()


def encode_pack_obj_header(kind_num: int, size: int) -> bytes:
    first = ((kind_num & 7) << 4) | (size & 0x0F)
    size >>= 4
    out = bytearray()
    if size:
        out.append(first | 0x80)
        while size:
            b = size & 0x7F
            size >>= 7
            out.append(b | 0x80 if size else b)
    else:
        out.append(first)
    return bytes(out)


def build_bundle(
    bundle_path: Path,
    fmt: str,
    file_count: int,
    giant_bytes: int,
) -> str:
    """Builds a self-contained Git bundle (v2 SHA-1 or v3 SHA-256) with
    `file_count` Rust files across subdirectories + 1 oversized `.beads/issues.jsonl`
    blob (`giant_bytes`) using pure stdlib (zero host git)."""
    objects: dict[bytes, tuple[str, bytes]] = {}

    def add_obj(kind: str, body: bytes) -> bytes:
        oid = git_object_digest(fmt, kind, body)
        if oid not in objects:
            objects[oid] = (kind, body)
        return oid

    def add_tree(entries: list[tuple[bytes, bytes, bytes]]) -> bytes:
        def sort_key(item: tuple[bytes, bytes, bytes]) -> bytes:
            mode, name, _ = item
            return name + (b"/" if mode == b"40000" else b"")

        parts = [mode + b" " + name + b"\x00" + oid for mode, name, oid in sorted(entries, key=sort_key)]
        return add_obj("tree", b"".join(parts))

    # 64 distinct Rust blob payloads + 1 unique sentinel Rust file.
    pool_oids = [
        add_obj("blob", f"pub fn cold_pool_fn_{p:02}() -> u64 {{ {p + 1} }}\n".encode("ascii"))
        for p in range(64)
    ]
    sentinel_oid = add_obj(
        "blob",
        b"pub fn mfu9_unique_needle_symbol() -> u64 { 6650 }\n",
    )

    per_dir = 100
    dir_entries: list[tuple[bytes, bytes, bytes]] = []
    created = 0
    dir_idx = 0
    while created < file_count:
        chunk_entries: list[tuple[bytes, bytes, bytes]] = []
        for _ in range(per_dir):
            if created >= file_count:
                break
            if created == 0:
                fname = b"sentinel_mfu9.rs"
                oid = sentinel_oid
            else:
                fname = f"mod_{created:05d}.rs".encode("ascii")
                oid = pool_oids[created % len(pool_oids)]
            chunk_entries.append((b"100644", fname, oid))
            created += 1
        sub_tree = add_tree(chunk_entries)
        dir_entries.append((b"40000", f"pkg_{dir_idx:03d}".encode("ascii"), sub_tree))
        dir_idx += 1

    # Add real >32 MiB `.beads/issues.jsonl` blob!
    line = b'{"id":"bead-oversized","title":"synthetic 36 MiB jsonl line for mfu9","status":"open"}\n'
    repeats = (giant_bytes // len(line)) + 1
    giant_payload = (line * repeats)[:giant_bytes]
    assert len(giant_payload) == giant_bytes
    giant_oid = add_obj("blob", giant_payload)
    beads_tree = add_tree([(b"100644", b"issues.jsonl", giant_oid)])
    dir_entries.append((b"40000", b".beads", beads_tree))

    root_tree = add_tree(dir_entries)
    commit_body = (
        f"tree {root_tree.hex()}\n"
        "author MFU9 <mfu9@example.invalid> 1700000000 +0000\n"
        "committer MFU9 <mfu9@example.invalid> 1700000000 +0000\n\n"
        f"seed {file_count + 1} files including {giant_bytes}B jsonl\n"
    ).encode("ascii")
    commit_oid = add_obj("commit", commit_body).hex()

    # Serialize canonical Git PACK v2 + bundle header.
    pack_chunks: list[bytes] = [b"PACK", struct.pack(">II", 2, len(objects))]
    for oid in sorted(objects):
        kind, body = objects[oid]
        pack_chunks.append(encode_pack_obj_header(KIND_CODE[kind], len(body)))
        pack_chunks.append(zlib.compress(body, level=1))
    pack_body = b"".join(pack_chunks)
    trailer = hashlib.sha1(pack_body).digest() if fmt == "sha1" else hashlib.sha256(pack_body).digest()

    if fmt == "sha1":
        header = f"# v2 git bundle\n{commit_oid} refs/heads/main\n\n".encode("ascii")
    else:
        header = f"# v3 git bundle\n@object-format=sha256\n{commit_oid} refs/heads/main\n\n".encode("ascii")

    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(bundle_path.parent, 0o700)
    bundle_path.write_bytes(header + pack_body + trailer)
    os.chmod(bundle_path, 0o600)
    return commit_oid


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson-out", required=True)
    args = parser.parse_args()

    fg_bin = Path(args.fg).resolve()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    receipts: list[dict[str, object]] = []

    # ------------------------------------------------------------------
    # 1. Full 6,650-file + 36 MiB JSONL corpus in SHA-1
    # ------------------------------------------------------------------
    sha1_store = work / "store-sha1"
    sha1_bundle = work / "bundles" / "seed-sha1.bundle"
    commit_sha1 = build_bundle(sha1_bundle, "sha1", TOTAL_RS_FILES, GIANT_BYTES)

    init_res = run_cmd([str(fg_bin), "init", str(sha1_store), TENANT_HEX, REPO_HEX, "sha1"])
    if init_res.returncode != 0:
        raise AssertionError(f"fg init sha1 failed: {init_res.stderr}")

    imp_res = run_cmd(
        [
            str(fg_bin),
            "bundle",
            "import",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            str(sha1_bundle),
            "--file-backed",
            "--trusted-local",
            "--principal",
            OWNER_HEX,
            "--idempotency-key",
            "mfu9-bundle-sha1",
            "--object-format",
            "sha1",
            "--max-expanded-mib",
            "256",
            "--max-blob-mib",
            "64",
        ],
        timeout=240,
    )
    if imp_res.returncode != 0:
        raise AssertionError(
            f"fg bundle import sha1 failed rc={imp_res.returncode}: stdout={imp_res.stdout} stderr={imp_res.stderr}"
        )

    # Sharded cold build with shard_files=64 vs shard_files=512 -> bit-identical manifest + peak RSS <= 128 MiB!
    rc64, out64, err64, rss64 = run_fg_with_peak_rss(
        [
            str(fg_bin),
            "index",
            "cold",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "sha1",
            "refs/heads/main",
            "--shard-files",
            "64",
            "--staging-dir",
            str(work / "stage-64"),
            "--json",
        ]
    )
    if rc64 != 0:
        raise AssertionError(f"fg index cold (64) failed rc={rc64}: {err64}")
    m64 = json.loads(out64)

    rc512, out512, err512, rss512 = run_fg_with_peak_rss(
        [
            str(fg_bin),
            "index",
            "cold",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "sha1",
            "refs/heads/main",
            "--shard-files",
            "512",
            "--staging-dir",
            str(work / "stage-512"),
            "--json",
        ]
    )
    if rc512 != 0:
        raise AssertionError(f"fg index cold (512) failed rc={rc512}: {err512}")
    m512 = json.loads(out512)

    assert m64["total_files_discovered"] == TOTAL_RS_FILES + 1, m64
    assert m64["indexed_files"] == TOTAL_RS_FILES, m64
    assert m64["indexed_rust_files"] == TOTAL_RS_FILES, m64
    assert m64["coverage_complete"] is False, m64
    assert len(m64["skipped_paths"]) == 1, m64["skipped_paths"]
    skip = m64["skipped_paths"][0]
    assert skip["path"] == ".beads/issues.jsonl", skip
    assert skip["reason"] == "skipped_oversized_blob", skip
    assert skip["observed"] == GIANT_BYTES, skip
    assert skip["limit"] == 8 * 1024 * 1024, skip
    assert "non_claim" in m64 and "excluded" in m64["non_claim"].lower(), m64

    assert m64["manifest_sha256"] == m512["manifest_sha256"], (m64["manifest_sha256"], m512["manifest_sha256"])
    assert m64["lexical_digest"] == m512["lexical_digest"]
    assert m64["symbol_digest"] == m512["symbol_digest"]
    assert m64["exclusion_digest"] == m512["exclusion_digest"]
    assert m64["shards_total"] == (TOTAL_RS_FILES + 1 + 63) // 64
    assert m512["shards_total"] == (TOTAL_RS_FILES + 1 + 511) // 512

    peak_rss_kib = max(rss64, rss512)
    if peak_rss_kib > 128 * 1024:
        raise AssertionError(f"peak RSS {peak_rss_kib} KiB exceeded 128 MiB budget")

    receipts.append({"step": "cold_64_sha1", "peak_rss_kib": rss64, "manifest_sha256": m64["manifest_sha256"], "shards": m64["shards_total"]})
    receipts.append({"step": "cold_512_sha1", "peak_rss_kib": rss512, "manifest_sha256": m512["manifest_sha256"], "shards": m512["shards_total"]})

    # ------------------------------------------------------------------
    # 2. Corrupt staging checkpoint fallback verification via real `fg index cold`
    # ------------------------------------------------------------------
    corrupt_stage = work / "stage-corrupt"
    corrupt_stage.mkdir(parents=True, exist_ok=True)
    (corrupt_stage / "shard-000000.ckpt").write_text(
        "FGIT-COLD-SHARD-CKPT-V1|TAMPERED\nSHA256|deadbeef\n",
        encoding="utf-8",
    )
    rc_fb, out_fb, err_fb, _ = run_fg_with_peak_rss(
        [
            str(fg_bin),
            "index",
            "cold",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "sha1",
            "refs/heads/main",
            "--shard-files",
            "64",
            "--staging-dir",
            str(corrupt_stage),
            "--json",
        ]
    )
    if rc_fb != 0:
        raise AssertionError(f"corrupt checkpoint fallback failed rc={rc_fb}: {err_fb}")
    m_fb = json.loads(out_fb)
    assert m_fb["corrupt_checkpoint_fallback"] is True, m_fb
    assert m_fb["manifest_sha256"] == m64["manifest_sha256"], m_fb

    # ------------------------------------------------------------------
    # 3. Live `fg index symbols` build + query on the 6,650-file repo
    # ------------------------------------------------------------------
    sym_build = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "sha1",
            "refs/heads/main",
            "build",
            "genesis",
        ],
        timeout=240,
    )
    if sym_build.returncode != 0:
        raise AssertionError(
            f"fg index symbols build failed rc={sym_build.returncode}: stdout={sym_build.stdout} stderr={sym_build.stderr}"
        )
    sym_query = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "sha1",
            "refs/heads/main",
            "query",
            "exact",
            "mfu9_unique_needle_symbol",
        ],
        timeout=60,
    )
    needle_hex = b"mfu9_unique_needle_symbol".hex()
    sentinel_path_hex = b"pkg_000/sentinel_mfu9.rs".hex()
    if sym_query.returncode != 0:
        raise AssertionError(
            f"fg index symbols query failed rc={sym_query.returncode}: stdout={sym_query.stdout} stderr={sym_query.stderr}"
        )
    sym_doc = json.loads(sym_query.stdout)
    sym_matches = sym_doc.get("matches", [])
    if not any(
        m.get("name_hex") == needle_hex and m.get("path_hex") == sentinel_path_hex
        for m in sym_matches
    ):
        raise AssertionError(f"fg index symbols query missing expected sentinel match: {sym_doc}")

    # Live `fg search --symbols --indexed-current` query + `fg doctor --json` skipped-path provenance!
    search_sym = run_cmd(
        [
            str(fg_bin),
            "search",
            "--symbols",
            "--indexed-current",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "refs/heads/main",
            "--trusted-local",
            "--name",
            "mfu9_unique_needle_symbol",
        ],
        timeout=60,
    )
    if search_sym.returncode not in (0, 3):
        raise AssertionError(
            f"fg search --symbols --indexed-current failed rc={search_sym.returncode}: stdout={search_sym.stdout} stderr={search_sym.stderr}"
        )
    search_doc = json.loads(search_sym.stdout)
    if not any(
        m.get("name_hex") == needle_hex and m.get("path_hex") == sentinel_path_hex
        for m in search_doc.get("matches", [])
    ):
        raise AssertionError(
            f"fg search --symbols --indexed-current missing sentinel match: {search_doc}"
        )

    doctor_res = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "--json",
        ],
        timeout=60,
    )
    if doctor_res.returncode != 0:
        raise AssertionError(
            f"fg doctor --json failed rc={doctor_res.returncode}: stdout={doctor_res.stdout} stderr={doctor_res.stderr}"
        )
    doctor_doc = json.loads(doctor_res.stdout)
    cold_findings = [
        f for f in doctor_doc.get("findings", []) if f.get("code") == "FG_DOCTOR_COLD_INDEX_SKIPPED_PATHS"
    ]
    if not cold_findings:
        raise AssertionError(f"fg doctor --json missing FG_DOCTOR_COLD_INDEX_SKIPPED_PATHS: {doctor_doc}")
    assert cold_findings[0]["auto_repaired"] is False, cold_findings[0]
    assert "skipped_oversized_blob=1" in cold_findings[0]["observed_basis"], cold_findings[0]
    receipts.append({"step": "doctor_json_skipped_provenance", "code": cold_findings[0]["code"]})

    # ------------------------------------------------------------------
    # 4. Live `fg index maintain --symbols` convergence + zero CPU spin check
    # ------------------------------------------------------------------
    import tempfile

    maint_state_base = os.environ.get("TMPDIR") or str(work)
    maint_state = Path(tempfile.mkdtemp(prefix="mfu9-maint-", dir=maint_state_base))
    os.chmod(maint_state, 0o700)
    t_maint_start = time.monotonic()
    maint_proc = subprocess.Popen(
        [
            str(fg_bin),
            "index",
            "maintain",
            "--symbols",
            str(sha1_store),
            TENANT_HEX,
            REPO_HEX,
            "sha1",
            str(maint_state),
            "init",
            "3",
            "2",
            "refs/heads/main",
            "--pack-max-blob-mib",
            "64",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert maint_proc.stdout is not None and maint_proc.stderr is not None
    import selectors

    m_out_chunks: list[bytes] = []
    m_err_chunks: list[bytes] = []
    msel = selectors.DefaultSelector()
    msel.register(maint_proc.stdout, selectors.EVENT_READ, m_out_chunks)
    msel.register(maint_proc.stderr, selectors.EVENT_READ, m_err_chunks)
    m_deadline = time.monotonic() + 60
    while msel.get_map():
        rem = max(0.05, m_deadline - time.monotonic())
        ev = msel.select(timeout=rem)
        if not ev and time.monotonic() >= m_deadline:
            maint_proc.kill()
            break
        for key, _ in ev:
            chunk = os.read(key.fd, 65536)
            if not chunk:
                msel.unregister(key.fileobj)
            else:
                key.data.append(chunk)
    msel.close()
    _, m_status, m_rusage = os.wait4(maint_proc.pid, 0)
    maint_rc = os.waitstatus_to_exitcode(m_status)
    maint_proc.stdout.close()
    maint_proc.stderr.close()
    maint_wall_s = time.monotonic() - t_maint_start
    maint_cpu_s = float(m_rusage.ru_utime) + float(m_rusage.ru_stime)
    maint_out = b"".join(m_out_chunks).decode("utf-8", errors="replace")
    maint_err = b"".join(m_err_chunks).decode("utf-8", errors="replace")
    if maint_rc != 0:
        raise AssertionError(
            f"fg index maintain failed rc={maint_rc}: stdout={maint_out} stderr={maint_err}"
        )
    maint_records = [json.loads(ln) for ln in maint_out.splitlines() if ln.strip()]
    if len(maint_records) != 3 or any(r.get("state") != "observed_current" for r in maint_records):
        raise AssertionError(f"fg index maintain did not converge cleanly: {maint_records}")
    # Zero-spin assertion: CPU time over 4+ seconds of idle intervals stays far below spin levels (< 35% debug CPU).
    maint_cpu_pct = (maint_cpu_s / max(0.1, maint_wall_s)) * 100.0
    if maint_cpu_pct > 35.0:
        raise AssertionError(
            f"fg index maintain CPU spin too high: cpu={maint_cpu_s:.3f}s wall={maint_wall_s:.3f}s ({maint_cpu_pct:.1f}%)"
        )
    receipts.append(
        {
            "step": "index_maintain_zero_spin",
            "passes": len(maint_records),
            "wall_s": round(maint_wall_s, 3),
            "cpu_s": round(maint_cpu_s, 3),
            "cpu_pct": round(maint_cpu_pct, 2),
        }
    )
    # Confirm zero orphan processes in maintenance process group.
    ps_out = subprocess.run(
        ["ps", "-o", "pid=,args=", "-g", str(maint_proc.pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    orphans = [ln.strip() for ln in ps_out.stdout.splitlines() if ln.strip()]
    if orphans:
        raise AssertionError(f"orphan maintenance processes remained: {orphans}")

    # ------------------------------------------------------------------
    # 5. SHA-256 parity check (256 files + 10 MiB oversized JSONL)
    # ------------------------------------------------------------------
    sha256_store = work / "store-sha256"
    sha256_bundle = work / "bundles" / "seed-sha256.bundle"
    build_bundle(sha256_bundle, "sha256", 256, 10 * 1024 * 1024)
    init256 = run_cmd([str(fg_bin), "init", str(sha256_store), TENANT_HEX, REPO_HEX, "sha256"])
    if init256.returncode != 0:
        raise AssertionError(f"fg init sha256 failed: {init256.stderr}")
    imp256 = run_cmd(
        [
            str(fg_bin),
            "bundle",
            "import",
            str(sha256_store),
            TENANT_HEX,
            REPO_HEX,
            str(sha256_bundle),
            "--file-backed",
            "--trusted-local",
            "--principal",
            OWNER_HEX,
            "--idempotency-key",
            "mfu9-bundle-sha256",
            "--object-format",
            "sha256",
            "--max-expanded-mib",
            "128",
            "--max-blob-mib",
            "64",
        ],
        timeout=120,
    )
    if imp256.returncode != 0:
        raise AssertionError(f"fg bundle import sha256 failed: {imp256.stderr}")
    rc256_a, out256_a, err256_a, _ = run_fg_with_peak_rss(
        [
            str(fg_bin),
            "index",
            "cold",
            str(sha256_store),
            TENANT_HEX,
            REPO_HEX,
            "sha256",
            "refs/heads/main",
            "--shard-files",
            "32",
            "--staging-dir",
            str(work / "stage-256-32"),
            "--json",
        ]
    )
    rc256_b, out256_b, err256_b, _ = run_fg_with_peak_rss(
        [
            str(fg_bin),
            "index",
            "cold",
            str(sha256_store),
            TENANT_HEX,
            REPO_HEX,
            "sha256",
            "refs/heads/main",
            "--shard-files",
            "256",
            "--staging-dir",
            str(work / "stage-256-256"),
            "--json",
        ]
    )
    if rc256_a != 0 or rc256_b != 0:
        raise AssertionError(f"sha256 cold builds failed: {err256_a} / {err256_b}")
    m256_a = json.loads(out256_a)
    m256_b = json.loads(out256_b)
    assert m256_a["manifest_sha256"] == m256_b["manifest_sha256"]
    assert m256_a["indexed_files"] == 256
    assert len(m256_a["skipped_paths"]) == 1
    assert m256_a["skipped_paths"][0]["reason"] == "skipped_oversized_blob"

    Path(args.ndjson_out).write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in receipts) + "\n",
        encoding="utf-8",
    )
    summary = {
        "schema": "frankengit.e2e.v1",
        "schema_version": 1,
        "bead": "frankengit-mfu9",
        "status": "pass",
        "commit_sha1": commit_sha1,
        "total_files_discovered": m64["total_files_discovered"],
        "indexed_files": m64["indexed_files"],
        "oversized_blob_bytes": GIANT_BYTES,
        "skipped_oversized_verified": True,
        "shard_invariance_verified": True,
        "corrupt_checkpoint_fallback_verified": True,
        "symbol_query_hit_verified": True,
        "symbol_indexed_search_verified": True,
        "doctor_skipped_provenance_verified": True,
        "zero_spin_converged": True,
        "sha256_verified": True,
        "peak_rss_kib": peak_rss_kib,
        "manifest_sha256": m64["manifest_sha256"],
        "orphans": orphans,
    }
    Path(args.summary).write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
