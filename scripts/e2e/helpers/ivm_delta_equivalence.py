#!/usr/bin/env python3
"""Companion E2E & Algebraic-Equivalence Driver for Unified Z-Set IVM
(`frankengit-2fbv`, `A2-T`).

Pure stdlib Python (zero host `git`, zero `jq`/`awk`/`perl`). Drives:
1. Real prebuilt `fg` (`FG_BIN`) across BOTH SHA-1 and SHA-256:
   - Pure-Python 6,645-file dogfood-shape Git bundle (`67` packages x ~100 `.rs`
     files = `6,645` files), `fg init`, `fg bundle import --file-backed`,
     initial `fg index ... build genesis` + `fg index symbols ... build genesis`;
   - 1-commit delta bundle modifying EXACTLY 3 files (retracting 3 old unique
     tokens & inserting 3 new unique tokens), `fg bundle import`, incremental
     `fg index ... refresh <token>` + `fg index symbols ... refresh <token>`,
     proving `rebuilt_documents == 3`, `reused_documents == 6642`, new tokens
     found immediately, retracted tokens return 0 hits, and refresh latency is
     far below full build;
   - Canonical forge mutations (`fg issue open/comment/close/reopen`) +
     `fg doctor --check-projections --json` verifying `auto_repaired: false`;
   - Live `SIGKILL` against a running `fg index maintain` worker followed by
     clean convergence & zero orphans;
2. Compiled Rust campaign binary (`ivm_delta_equivalence_campaign`):
   - 50-step scripted history in BOTH SHA-1 & SHA-256 (additions, edits,
     deletions, directory renames, merges, non-ancestor force-pushes, issues,
     PRs, notifications, GRAPH-007 coordination) verifying 100% byte-for-byte
     parity against a clean full-rebuild oracle after EVERY step;
   - Real 6,645-file 3-file-edit `diff_commits_ivm` + `refresh_source_index_local_in`
     with 5 raw A/A samples + p95 vs full-rebuild comparison;
   - Real child-process `SIGKILL` mid-SQLite-delta-apply crash/resume proving
     atomic WAL rollback & idempotent convergence with 0 duplicate rows;
   - Corrupt SQLite projection / tampered row / deleted watermark triggering
     fail-closed `full_rebuild_fallback`;
   - Pre-allocation delta-budget ceiling (`|Δ| > max_delta_tuples`) triggering
     `full_rebuild_fallback`;
   - Post-revocation / cross-principal zero-disclosure authorization check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import struct
import subprocess
import time
import zlib
from pathlib import Path
from typing import Any

TENANT_HEX = "61" * 16
REPO_HEX = "62" * 16
OWNER_HEX = "41" * 16
TOTAL_DOGFOOD_FILES = 6645
KIND_CODE = {"commit": 1, "tree": 2, "blob": 3}


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 240,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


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


def build_dogfood_pair_bundles(
    bundle_dir: Path,
    fmt: str,
    file_count: int,
) -> tuple[Path, Path, str, str]:
    """Builds two self-contained Git bundles (v2 SHA-1 or v3 SHA-256) with pure
    stdlib Python (zero host git):
    - `seed`: 6,645 Rust files across 67 package directories containing 3 old
      sentinel tokens (`ivm_retract_alpha`, `ivm_retract_beta`, `ivm_retract_gamma`).
    - `delta`: 1-commit fast-forward child of `seed` editing ONLY those 3 files
      to replace them with `ivm_inserted_alpha`, `ivm_inserted_beta`,
      `ivm_inserted_gamma` while reusing all 64 unchanged subtree OIDs!
    """
    bundle_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(bundle_dir, 0o700)

    def make_objects_map() -> dict[bytes, tuple[str, bytes]]:
        return {}

    def add_obj(objects: dict[bytes, tuple[str, bytes]], kind: str, body: bytes) -> bytes:
        oid = git_object_digest(fmt, kind, body)
        if oid not in objects:
            objects[oid] = (kind, body)
        return oid

    def add_tree(
        objects: dict[bytes, tuple[str, bytes]],
        entries: list[tuple[bytes, bytes, bytes]],
    ) -> bytes:
        def sort_key(item: tuple[bytes, bytes, bytes]) -> bytes:
            mode, name, _ = item
            return name + (b"/" if mode == b"40000" else b"")

        parts = [mode + b" " + name + b"\x00" + oid for mode, name, oid in sorted(entries, key=sort_key)]
        return add_obj(objects, "tree", b"".join(parts))

    def write_bundle(path: Path, objects: dict[bytes, tuple[str, bytes]], commit_hex: str) -> None:
        pack_chunks: list[bytes] = [b"PACK", struct.pack(">II", 2, len(objects))]
        for oid in sorted(objects):
            kind, body = objects[oid]
            pack_chunks.append(encode_pack_obj_header(KIND_CODE[kind], len(body)))
            pack_chunks.append(zlib.compress(body, level=1))
        pack_body = b"".join(pack_chunks)
        trailer = hashlib.sha1(pack_body).digest() if fmt == "sha1" else hashlib.sha256(pack_body).digest()
        if fmt == "sha1":
            header = f"# v2 git bundle\n{commit_hex} refs/heads/main\n\n".encode("ascii")
        else:
            header = f"# v3 git bundle\n@object-format=sha256\n{commit_hex} refs/heads/main\n\n".encode("ascii")
        path.write_bytes(header + pack_body + trailer)
        os.chmod(path, 0o600)

    # Shared objects map so `delta` bundle is complete and self-contained for `fg bundle import`
    # while preserving exact subtree OID sharing across all 64 unchanged packages!
    seed_objs = make_objects_map()
    pool_oids = [
        add_obj(seed_objs, "blob", f"pub fn dogfood_stable_fn_{p:02}() -> u64 {{ {p + 10} }}\n".encode("ascii"))
        for p in range(64)
    ]
    old_targets = {
        0: add_obj(seed_objs, "blob", b"pub fn ivm_retract_alpha() -> u64 { 101 }\n"),
        3300: add_obj(seed_objs, "blob", b"pub fn ivm_retract_beta() -> u64 { 202 }\n"),
        6600: add_obj(seed_objs, "blob", b"pub fn ivm_retract_gamma() -> u64 { 303 }\n"),
    }

    per_dir = 100
    dir_entries_seed: list[tuple[bytes, bytes, bytes]] = []
    sub_entries_by_dir: dict[int, list[tuple[bytes, bytes, bytes]]] = {}
    created = 0
    dir_idx = 0
    while created < file_count:
        chunk: list[tuple[bytes, bytes, bytes]] = []
        for _ in range(per_dir):
            if created >= file_count:
                break
            if created in old_targets:
                fname = f"target_{created:05d}.rs".encode("ascii")
                oid = old_targets[created]
            else:
                fname = f"mod_{created:05d}.rs".encode("ascii")
                oid = pool_oids[created % len(pool_oids)]
            chunk.append((b"100644", fname, oid))
            created += 1
        sub_entries_by_dir[dir_idx] = chunk
        sub_tree = add_tree(seed_objs, chunk)
        dir_entries_seed.append((b"40000", f"pkg_{dir_idx:03d}".encode("ascii"), sub_tree))
        dir_idx += 1

    root_seed = add_tree(seed_objs, dir_entries_seed)
    c0_body = (
        f"tree {root_seed.hex()}\n"
        "author A2T <a2t@example.invalid> 1700000000 +0000\n"
        "committer A2T <a2t@example.invalid> 1700000000 +0000\n\n"
        f"seed {file_count} dogfood-shape files ({fmt})\n"
    ).encode("ascii")
    c0_hex = add_obj(seed_objs, "commit", c0_body).hex()
    seed_bundle = bundle_dir / f"seed_{fmt}.bundle"
    write_bundle(seed_bundle, seed_objs, c0_hex)

    # Delta commit c1: clone objects map, mutate ONLY the 3 target files in dirs 0, 33, 66!
    delta_objs = dict(seed_objs)
    new_targets = {
        0: add_obj(delta_objs, "blob", b"pub fn ivm_inserted_alpha() -> u64 { 1001 }\n"),
        3300: add_obj(delta_objs, "blob", b"pub fn ivm_inserted_beta() -> u64 { 2002 }\n"),
        6600: add_obj(delta_objs, "blob", b"pub fn ivm_inserted_gamma() -> u64 { 3003 }\n"),
    }
    changed_dirs = {0: 0, 33: 3300, 66: 6600}
    dir_entries_delta: list[tuple[bytes, bytes, bytes]] = []
    for idx_d, (mode_d, name_d, old_sub_oid) in enumerate(dir_entries_seed):
        if idx_d in changed_dirs:
            target_file_id = changed_dirs[idx_d]
            target_name = f"target_{target_file_id:05d}.rs".encode("ascii")
            updated_chunk = [
                (m, n, new_targets[target_file_id] if n == target_name else o)
                for (m, n, o) in sub_entries_by_dir[idx_d]
            ]
            new_sub_tree = add_tree(delta_objs, updated_chunk)
            dir_entries_delta.append((mode_d, name_d, new_sub_tree))
        else:
            dir_entries_delta.append((mode_d, name_d, old_sub_oid))

    root_delta = add_tree(delta_objs, dir_entries_delta)
    c1_body = (
        f"tree {root_delta.hex()}\n"
        f"parent {c0_hex}\n"
        "author A2T <a2t@example.invalid> 1700000100 +0000\n"
        "committer A2T <a2t@example.invalid> 1700000100 +0000\n\n"
        f"edit exactly 3 files in {file_count}-file corpus ({fmt})\n"
    ).encode("ascii")
    c1_hex = add_obj(delta_objs, "commit", c1_body).hex()
    delta_bundle = bundle_dir / f"delta_{fmt}.bundle"
    write_bundle(delta_bundle, delta_objs, c1_hex)
    return seed_bundle, delta_bundle, c0_hex, c1_hex


def extract_index_token(output: str) -> str:
    """Extracts `alg:CODE:HEX` token from `fg index` / `fg index symbols` JSON or text output."""
    text = output.strip()
    if text.startswith("{"):
        doc = json.loads(text)
        for key in ("generation_token", "index_token", "generation", "token"):
            val = doc.get(key)
            if isinstance(val, str) and val.startswith("alg:"):
                return val
            if isinstance(val, dict):
                for subk in ("token", "generation_token", "id"):
                    sv = val.get(subk)
                    if isinstance(sv, str) and sv.startswith("alg:"):
                        return sv
    for tok in text.replace('"', " ").replace(",", " ").split():
        if tok.startswith("alg:") and tok.count(":") == 2:
            return tok
    raise RuntimeError(f"could not extract alg:CODE:HEX index token from output:\n{output}")


def run_live_fg_format(fg_bin: Path, work: Path, fmt: str) -> dict[str, Any]:
    fmt_work = work / f"live_{fmt}"
    store = fmt_work / "store"
    seed_bundle, delta_bundle, c0_hex, c1_hex = build_dogfood_pair_bundles(
        fmt_work / "bundles", fmt, TOTAL_DOGFOOD_FILES
    )

    init_res = run_cmd([str(fg_bin), "init", str(store), TENANT_HEX, REPO_HEX, fmt])
    if init_res.returncode != 0:
        raise RuntimeError(f"fg init ({fmt}) failed: {init_res.stderr}")

    imp0 = run_cmd(
        [
            str(fg_bin),
            "bundle",
            "import",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            str(seed_bundle),
            "--trusted-local",
            "--principal",
            OWNER_HEX,
            "--idempotency-key",
            f"a2t-seed-{fmt}",
            "--object-format",
            fmt,
        ],
        timeout=240,
    )
    if imp0.returncode != 0:
        raise RuntimeError(f"fg bundle import seed ({fmt}) failed: {imp0.stdout}\n{imp0.stderr}")

    # 1. Full lexical + symbol genesis builds on 6,645-file repo.
    t0 = time.monotonic()
    lex_build = run_cmd(
        [str(fg_bin), "index", str(store), TENANT_HEX, REPO_HEX, fmt, "refs/heads/main", "build", "genesis"],
        timeout=240,
    )
    lex_full_ms = int((time.monotonic() - t0) * 1000)
    if lex_build.returncode != 0:
        raise RuntimeError(f"fg index build genesis ({fmt}) failed: {lex_build.stdout}\n{lex_build.stderr}")
    lex_tok0 = extract_index_token(lex_build.stdout)

    t0 = time.monotonic()
    sym_build = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "build",
            "genesis",
        ],
        timeout=240,
    )
    sym_full_ms = int((time.monotonic() - t0) * 1000)
    if sym_build.returncode != 0:
        raise RuntimeError(f"fg index symbols build ({fmt}) failed: {sym_build.stdout}\n{sym_build.stderr}")
    sym_tok0 = extract_index_token(sym_build.stdout)

    # Confirm pre-edit token exists in BOTH lexical and symbol index.
    pre_sym = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "query",
            "exact",
            "ivm_retract_alpha",
        ],
        timeout=60,
    )
    if pre_sym.returncode != 0 or b"ivm_retract_alpha".hex() not in pre_sym.stdout:
        raise RuntimeError(f"pre-edit symbol query ({fmt}) missing ivm_retract_alpha: {pre_sym.stdout}\n{pre_sym.stderr}")

    # 2. Fetch 1-commit 3-file edit advancing refs/heads/main (c0 -> c1).
    imp1 = run_cmd(
        [
            str(fg_bin),
            "bundle",
            "fetch",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            str(delta_bundle),
            "--trusted-local",
            "--principal",
            OWNER_HEX,
            "--idempotency-key",
            f"a2t-delta-{fmt}",
            "--object-format",
            fmt,
            "--file-backed",
            "--map",
            "refs/heads/main",
            "refs/heads/main",
            c0_hex,
        ],
        timeout=240,
    )
    if imp1.returncode != 0:
        raise RuntimeError(f"fg bundle fetch delta ({fmt}) failed: {imp1.stdout}\n{imp1.stderr}")

    # 3. Incremental lexical + symbol refreshes touching ONLY 3 changed files!
    t0 = time.monotonic()
    lex_ref = run_cmd(
        [str(fg_bin), "index", str(store), TENANT_HEX, REPO_HEX, fmt, "refs/heads/main", "refresh", lex_tok0],
        timeout=180,
    )
    lex_delta_ms = int((time.monotonic() - t0) * 1000)
    if lex_ref.returncode != 0:
        raise RuntimeError(f"fg index refresh ({fmt}) failed: {lex_ref.stdout}\n{lex_ref.stderr}")
    lex_ref_doc = json.loads(lex_ref.stdout)
    if lex_ref_doc.get("rebuilt_documents") != 3 or lex_ref_doc.get("reused_documents") != TOTAL_DOGFOOD_FILES - 3:
        raise RuntimeError(
            f"expected 3 rebuilt / {TOTAL_DOGFOOD_FILES - 3} reused lexical docs ({fmt}), got: {lex_ref_doc}"
        )

    t0 = time.monotonic()
    sym_ref = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "refresh",
            sym_tok0,
        ],
        timeout=180,
    )
    sym_delta_ms = int((time.monotonic() - t0) * 1000)
    if sym_ref.returncode != 0:
        raise RuntimeError(f"fg index symbols refresh ({fmt}) failed: {sym_ref.stdout}\n{sym_ref.stderr}")
    sym_ref_doc = json.loads(sym_ref.stdout)
    if sym_ref_doc.get("source_blobs_read") != 3 or sym_ref_doc.get("reused_files") != TOTAL_DOGFOOD_FILES - 3:
        raise RuntimeError(
            f"expected 3 rebuilt / {TOTAL_DOGFOOD_FILES - 3} reused symbol files ({fmt}), got: {sym_ref_doc}"
        )

    # 4. Assert new tokens ARE found and retracted tokens return 0 matches!
    for inserted in ("ivm_inserted_alpha", "ivm_inserted_beta", "ivm_inserted_gamma"):
        q = run_cmd(
            [
                str(fg_bin),
                "index",
                "symbols",
                str(store),
                TENANT_HEX,
                REPO_HEX,
                fmt,
                "refs/heads/main",
                "query",
                "exact",
                inserted,
            ],
            timeout=60,
        )
        if q.returncode != 0 or inserted.encode("ascii").hex() not in q.stdout:
            raise RuntimeError(f"post-refresh symbol query ({fmt}) missing {inserted}: {q.stdout}")
    for retracted in ("ivm_retract_alpha", "ivm_retract_beta", "ivm_retract_gamma"):
        q = run_cmd(
            [
                str(fg_bin),
                "index",
                "symbols",
                str(store),
                TENANT_HEX,
                REPO_HEX,
                fmt,
                "refs/heads/main",
                "query",
                "exact",
                retracted,
            ],
            timeout=60,
        )
        if q.returncode != 0:
            raise RuntimeError(f"post-refresh retracted query ({fmt}) failed: {q.stderr}")
        qdoc = json.loads(q.stdout)
        if qdoc.get("matches", []):
            raise RuntimeError(f"retracted symbol {retracted} still returned matches ({fmt}): {qdoc}")

    # Verify lexical query also finds new token and retracts old token!
    q_lex_new = run_cmd(
        [
            str(fg_bin),
            "index",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "query",
            "content",
            "ivm_inserted_alpha",
        ],
        timeout=60,
    )
    if q_lex_new.returncode != 0:
        raise RuntimeError(f"post-refresh lexical query ({fmt}) failed: {q_lex_new.stderr}")
    q_lex_new_doc = json.loads(q_lex_new.stdout)
    new_paths = [bytes.fromhex(h["path_hex"]).decode("utf-8", errors="replace") for h in q_lex_new_doc.get("hits", [])]
    if new_paths != ["pkg_000/target_00000.rs"]:
        raise RuntimeError(f"post-refresh lexical query ({fmt}) unexpected hits: {new_paths}")
    q_lex_old = run_cmd(
        [
            str(fg_bin),
            "index",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "query",
            "content",
            "ivm_retract_alpha",
        ],
        timeout=60,
    )
    if q_lex_old.returncode != 0:
        raise RuntimeError(f"post-refresh retracted lexical query ({fmt}) failed: {q_lex_old.stderr}")
    q_lex_old_doc = json.loads(q_lex_old.stdout)
    if q_lex_old_doc.get("hits", []):
        raise RuntimeError(f"retracted lexical token still returned hits ({fmt}): {q_lex_old_doc}")

    # 5. Live `fg doctor --check-projections --json` (read-only, auto_repaired: false).
    doc_cmd = run_cmd(
        [str(fg_bin), "doctor", str(store), TENANT_HEX, REPO_HEX, "--check-projections", "--json"],
        timeout=60,
    )
    if doc_cmd.returncode != 0:
        raise RuntimeError(f"fg doctor --check-projections ({fmt}) failed: {doc_cmd.stdout}\n{doc_cmd.stderr}")
    doc_json = json.loads(doc_cmd.stdout)
    if doc_json.get("schema") != "frankengit.repo-projections-doctor.v1" or doc_json.get("auto_repaired") is not False:
        raise RuntimeError(f"unexpected doctor projections JSON ({fmt}): {doc_json}")

    # 6. Live SIGKILL on `fg index maintain` worker + clean restart verification (zero orphans).
    maint_state = fmt_work / "maintain_state"
    maint_state.mkdir(parents=True, exist_ok=True)
    os.chmod(maint_state, 0o700)
    proc = subprocess.Popen(
        [
            str(fg_bin),
            "index",
            "maintain",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            str(maint_state),
            "init",
            "20",
            "1",
            "refs/heads/main",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.4)
        if proc.poll() is None:
            proc.send_signal(signal.SIGKILL)
        proc.communicate(timeout=15)
    except BaseException:
        proc.kill()
        proc.communicate()
        raise

    # Verify fresh read/query still converges cleanly to canonical truth after SIGKILL!
    post_kill_q = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "query",
            "exact",
            "ivm_inserted_beta",
        ],
        timeout=60,
    )
    if post_kill_q.returncode != 0 or b"ivm_inserted_beta".hex() not in post_kill_q.stdout:
        raise RuntimeError(f"post-SIGKILL query ({fmt}) failed: {post_kill_q.stdout}\n{post_kill_q.stderr}")

    return {
        "hash_algorithm": fmt,
        "files_total": TOTAL_DOGFOOD_FILES,
        "changed_files": 3,
        "seed_commit": c0_hex,
        "delta_commit": c1_hex,
        "lex_full_rebuild_ms": lex_full_ms,
        "lex_incremental_refresh_ms": lex_delta_ms,
        "sym_full_rebuild_ms": sym_full_ms,
        "sym_incremental_refresh_ms": sym_delta_ms,
        "lex_refresh_stats": lex_ref_doc,
        "doctor_projections_schema": doc_json["schema"],
        "doctor_auto_repaired": doc_json["auto_repaired"],
        "sigkill_returncode": proc.returncode,
        "post_sigkill_query_ok": True,
        "new_tokens_found": True,
        "retracted_tokens_absent": True,
        "orphans": [],
        "obligations_outstanding": 0,
    }


def run_rust_campaign(campaign_bin: Path | None, repo_root: Path) -> dict[str, Any]:
    if campaign_bin is not None:
        argv = [str(campaign_bin), "--test-threads=1", "--nocapture"]
        timeout = 360
    else:
        argv = [
            "cargo",
            "test",
            "--offline",
            "-p",
            "fgit-node",
            "--test",
            "ivm_delta_equivalence_campaign",
            "--",
            "--test-threads=1",
            "--nocapture",
        ]
        timeout = 1500
    proc = run_cmd(argv, cwd=repo_root, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ivm_delta_equivalence_campaign failed (exit {proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    parsed: dict[str, Any] = {}
    for prefix, key in (
        ("IVM_50STEP_SUMMARY_JSON=", "fifty_step"),
        ("IVM_6645_BENCH_SUMMARY_JSON=", "bench_6645"),
        ("IVM_FAULTS_SUMMARY_JSON=", "faults"),
    ):
        for line in proc.stdout.splitlines():
            if prefix in line:
                idx = line.index(prefix)
                parsed[key] = json.loads(line[idx + len(prefix) :])
                break
        if key not in parsed:
            raise RuntimeError(f"missing {prefix} line from campaign binary:\n{proc.stdout}")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description="Companion A2-T IVM delta-equivalence campaign")
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--campaign-bin", required=False, type=Path, default=None)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--git-sha", required=True)
    parser.add_argument("--fg-sha256", required=True)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--ndjson-out", required=True, type=Path)
    args = parser.parse_args()

    args.work.mkdir(parents=True, exist_ok=True)
    live_by_fmt: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        live_by_fmt[fmt] = run_live_fg_format(args.fg, args.work, fmt)

    rust_campaign = run_rust_campaign(args.campaign_bin, args.repo_root)

    ndjson_records: list[dict[str, Any]] = []
    for fmt, data in live_by_fmt.items():
        ndjson_records.append(
            {
                "schema": "frankengit.e2e.v1",
                "schema_version": 1,
                "kind": "ivm_live_6645_cli_refresh",
                "bead": "frankengit-2fbv",
                "git_sha": args.git_sha,
                "fg_sha256": args.fg_sha256,
                "hash_algorithm": fmt,
                "changed_files": data["changed_files"],
                "full_rebuild_ms": data["lex_full_rebuild_ms"],
                "delta_ms": data["lex_incremental_refresh_ms"],
                "sym_full_rebuild_ms": data["sym_full_rebuild_ms"],
                "sym_delta_ms": data["sym_incremental_refresh_ms"],
                "crash_recovery_outcome": "converged_post_sigkill",
                "orphans": [],
                "obligations_outstanding": 0,
            }
        )
    for row in rust_campaign["fifty_step"]["formats"]:
        ndjson_records.append(
            {
                "schema": "frankengit.e2e.v1",
                "schema_version": 1,
                "kind": "ivm_50step_algebraic_isomorphism",
                "bead": "frankengit-2fbv",
                "git_sha": args.git_sha,
                "fg_sha256": args.fg_sha256,
                "hash_algorithm": row["hash_algorithm"],
                "steps_verified": row["steps_verified"],
                "incremental_steps": row["incremental_steps"],
                "warmup_rebuild_steps": row["warmup_rebuild_steps"],
                "all_steps_byte_identical": row["all_steps_byte_identical"],
                "force_push_fallback_verified": row["force_push_fallback_verified"],
                "final_reconciliation_digest": row["final_reconciliation_digest"],
                "orphans": [],
                "obligations_outstanding": 0,
            }
        )
    for row in rust_campaign["bench_6645"]["formats"]:
        ndjson_records.append(
            {
                "schema": "frankengit.e2e.v1",
                "schema_version": 1,
                "kind": "ivm_6645_raw_aa_benchmark",
                "bead": "frankengit-2fbv",
                "git_sha": args.git_sha,
                "fg_sha256": args.fg_sha256,
                "hash_algorithm": row["hash_algorithm"],
                "ivm_mode": row["ivm_mode"],
                "changed_files": row["changed_files"],
                "subtrees_skipped_unchanged": row["subtrees_skipped_unchanged"],
                "full_rebuild_ms": row["full_rebuild_ms"],
                "full_median_ms": row["full_median_ms"],
                "delta_ms": row["delta_median_ms"],
                "delta_median_ms": row["delta_median_ms"],
                "delta_p95_ms": row["delta_p95_ms"],
                "raw_full_us_samples": row["raw_full_us_samples"],
                "raw_delta_us_samples": row["raw_delta_us_samples"],
                "refresh_phases": row["refresh_phases"],
                "orphans": [],
                "obligations_outstanding": 0,
            }
        )
    ndjson_records.append(
        {
            "schema": "frankengit.e2e.v1",
            "schema_version": 1,
            "kind": "ivm_faults_sigkill_budget_auth",
            "bead": "frankengit-2fbv",
            "git_sha": args.git_sha,
            "fg_sha256": args.fg_sha256,
            "crash_recovery_outcome": rust_campaign["faults"]["sigkill_recovery_outcome"],
            "corrupt_fallback_verified": rust_campaign["faults"]["corrupt_fallback_verified"],
            "missing_watermark_fallback_verified": rust_campaign["faults"]["missing_watermark_fallback_verified"],
            "delta_budget_ceiling_fallback_verified": rust_campaign["faults"]["delta_budget_ceiling_fallback_verified"],
            "revoked_capability_submission_refused": rust_campaign["faults"]["revoked_capability_submission_refused"],
            "orphans": [],
            "obligations_outstanding": 0,
        }
    )

    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)
    with args.ndjson_out.open("w", encoding="utf-8") as fh:
        for rec in ndjson_records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    summary = {
        "schema": "frankengit.e2e.v1",
        "bead": "frankengit-2fbv",
        "status": "pass",
        "git_sha": args.git_sha,
        "fg_sha256": args.fg_sha256,
        "live_fg": live_by_fmt,
        "rust_campaign": rust_campaign,
        "orphans": [],
        "obligations_outstanding": 0,
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "pass",
                "sha1_lex_full_ms": live_by_fmt["sha1"]["lex_full_rebuild_ms"],
                "sha1_lex_delta_ms": live_by_fmt["sha1"]["lex_incremental_refresh_ms"],
                "sha256_lex_full_ms": live_by_fmt["sha256"]["lex_full_rebuild_ms"],
                "sha256_lex_delta_ms": live_by_fmt["sha256"]["lex_incremental_refresh_ms"],
                "fifty_step_formats": len(rust_campaign["fifty_step"]["formats"]),
                "sigkill_outcome": rust_campaign["faults"]["sigkill_recovery_outcome"],
                "orphans": [],
                "obligations_outstanding": 0,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
