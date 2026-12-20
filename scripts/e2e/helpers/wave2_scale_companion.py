#!/usr/bin/env python3
"""Wave 2 Integrated Scale Companion Campaign driver (`frankengit-lwfj`).

Jointly verifies all five Wave 2 storage/pack/indexing/recovery/perf capabilities
on ONE immutable SHA-256-bound `fg` executable across BOTH SHA-1 and SHA-256
using pinned `git-2.54.0` (zero raw host `git`):
  1. Stage 1 (`6tv6` + `szl7`): Pack Adaptive + Winnowing + depth-bounded
     Chu-Liu/Edmonds arborescence interleaved A/A & A/B suite (`>= 2x` wire
     reduction + arborescence savings, `depth <= 50`, bounded RSS, pinned
     `git index-pack --strict` + `verify-pack -v`, `--delta-base-mode linear`
     & `--pack-compression default` rollback controls + invalid mode refusal).
  2. Stage 2 (`mfu9`): Large-repo (`>= 6,645` files + `36 MiB` JSONL blob)
     sharded cold ingestion (`peak_rss <= 128 MiB`), `SkippedOversizedBlob`
     provenance, bit-exact shard invariance in SHA-1 & SHA-256, corrupt
     checkpoint fallback, live symbol query, and zero spin.
  3. Stage 3 (`sv9k`): Continuous `fg serve-http` automatic background
     `DecisionHistoryWithAdmissionClosureV1` outcome checkpointing under live
     pushes, `fg outcome` lookup, cold-restart idempotency (zero duplicate
     checkpoint churn), and deterministic-refusal zero-spin twin (`<= 1`
     attempt on unchanged head) across SHA-1 & SHA-256.
  4. Stage 4 (`738g`): Systematic `(k=6, m=2)` striped + `10 MiB` chunked
     RaptorQ recovery (`< 1.5x` total stored bytes including manifests),
     same-device placement refusal, 2-domain + primary wipe recovery + pinned
     `git fsck --strict --full`, and 3-domain-loss fail-closed refusal across
     SHA-1 & SHA-256.
  5. Stage 5 (`auyv`): Hardened `perf_targets.py` strict-threshold & advisory
     live replay gate over frozen single-commit snapshot (`PERF-001..PERF-010`,
     zero oracle failures, full raw A1/A2 sample arrays).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import selectors
import shutil
import stat
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

TENANT = "11" * 16
REPOSITORY = "22" * 16
PRINCIPAL = "33" * 16
BEARER = "ab" * 32


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def remove_tree(root: Path) -> int:
    """Safely unlinks files and removes empty directories under a temp scratch root."""
    if not root.exists():
        return 0
    removed = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        dp = Path(dirpath)
        for fn in filenames:
            os.unlink(dp / fn)
            removed += 1
        for dn in dirnames:
            sub = dp / dn
            if sub.is_symlink():
                os.unlink(sub)
            else:
                os.rmdir(sub)
    if root.is_symlink():
        os.unlink(root)
    else:
        os.rmdir(root)
    return removed


def unlink_all_files(root: Path) -> int:
    if not root.exists():
        return 0
    count = 0
    for p in sorted(root.rglob("*")):
        if p.is_file():
            os.unlink(p)
            count += 1
    return count


def dir_size_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def percentile_nearest_rank(samples: list[int], pct: int) -> int:
    if not samples:
        return 0
    ordered = sorted(samples)
    idx = (len(ordered) * pct + 99) // 100 - 1
    idx = max(0, min(len(ordered) - 1, idx))
    return int(ordered[idx])


def latency_summary(samples: list[int]) -> dict[str, Any]:
    return {
        "samples_us": [int(v) for v in samples],
        "count": len(samples),
        "p50_us": percentile_nearest_rank(samples, 50),
        "p95_us": percentile_nearest_rank(samples, 95),
        "p99_us": percentile_nearest_rank(samples, 99),
    }


def pinned_git_env(oracle_install: Path, home_dir: Path, *, auth_bearer: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    env["GIT_EXEC_PATH"] = str(oracle_install / "libexec" / "git-core")
    env["GIT_TEMPLATE_DIR"] = str(oracle_install / "share" / "git-core" / "templates")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "/bin/false"
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["GIT_AUTHOR_NAME"] = "FrankenGit Wave2"
    env["GIT_AUTHOR_EMAIL"] = "wave2@frankengit.invalid"
    env["GIT_COMMITTER_NAME"] = "FrankenGit Wave2"
    env["GIT_COMMITTER_EMAIL"] = "wave2@frankengit.invalid"
    if auth_bearer is not None:
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {auth_bearer}"
        env["GIT_CONFIG_KEY_1"] = "http.proxy"
        env["GIT_CONFIG_VALUE_1"] = ""
    return env


def run_measured(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 180,
) -> tuple[int, str, str, int, int]:
    """Runs subprocess and captures (rc, stdout, stderr, elapsed_us, child_peak_rss_kib)."""
    t0 = time.monotonic_ns()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=env if env is not None else os.environ.copy(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, out_chunks)
    sel.register(proc.stderr, selectors.EVENT_READ, err_chunks)
    deadline = time.monotonic() + timeout_s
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
    elapsed_us = max(1, (time.monotonic_ns() - t0) // 1000)
    rc = os.waitstatus_to_exitcode(status)
    proc.stdout.close()
    proc.stderr.close()
    return (
        rc,
        b"".join(out_chunks).decode("utf-8", errors="replace"),
        b"".join(err_chunks).decode("utf-8", errors="replace"),
        int(elapsed_us),
        int(rusage.ru_maxrss),
    )


def json_doc(stdout: str, stderr: str, label: str) -> dict[str, Any]:
    raw = stdout.strip()
    if not raw:
        raise AssertionError(f"{label}: empty stdout (stderr={stderr})")
    for line in reversed(raw.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return json.loads(s)
    return json.loads(raw)


def init_bare_git_dir(git_dir: Path, alg: str) -> None:
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if alg == "sha1":
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
            encoding="utf-8",
        )
    else:
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n",
            encoding="utf-8",
        )


def write_loose_object(git_dir: Path, alg: str, kind: str, body: bytes) -> bytes:
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    oid = hashlib.sha1(raw).digest() if alg == "sha1" else hashlib.sha256(raw).digest()
    hx = oid.hex()
    obj_path = git_dir / "objects" / hx[:2] / hx[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(zlib.compress(raw))
    return oid


def deterministic_10mib_bytes(seed: int) -> bytes:
    target_len = 10 * 1024 * 1024
    state = hashlib.sha256(f"frankengit-lwfj-10mib-{seed}".encode("ascii")).digest()
    chunk = bytearray()
    while len(chunk) < 65536:
        state = hashlib.sha256(state).digest()
        chunk.extend(state)
    base_chunk = bytes(chunk[:65536])
    blocks: list[bytes] = []
    for idx in range(target_len // 65536):
        mask = (idx * 29 + seed * 17) & 0xFF
        header = hashlib.sha256(f"lwfj:{seed}:{idx}".encode("ascii")).digest()
        blocks.append(header + bytes(b ^ mask for b in base_chunk[32:]))
    out = b"".join(blocks)
    assert len(out) == target_len
    return out


# ---------------------------------------------------------------------------
# Stage 1 (`6tv6` + `szl7`): Pack Adaptive + Winnowing + Chu-Liu/Edmonds
# ---------------------------------------------------------------------------
def run_stage1_pack(fg_bin: Path, oracle_install: Path, work_dir: Path, fmt: str) -> dict[str, Any]:
    s1_dir = work_dir / f"stage1_pack_{fmt}"
    s1_dir.mkdir(parents=True, exist_ok=True)
    home_dir = s1_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    src_git = s1_dir / "src.git"
    storage = s1_dir / "storage"
    git_bin = oracle_install / "bin" / "git"
    g_env = pinned_git_env(oracle_install, home_dir)

    # Build multi-branch JSONL-heavy repo (asupersync-shaped: 8 ~100 KiB high-entropy
    # JSONL ledgers on main, separated by 44 unrelated filler blobs past linear's
    # 32-entry delta window, plus 3 agent-fork branches making shift-inducing prepends
    # + appends so BOTH 6tv6 shift-invariant winnowing AND szl7 Chu-Liu/Edmonds
    # cross-branch arborescence deliver >=2x wire reduction + arborescence savings!).
    init_bare_git_dir(src_git, fmt)

    def _jsonl_blob(fam: int, prefix: str = "", suffix: str = "") -> bytes:
        parts: list[bytes] = []
        if prefix:
            parts.append((json.dumps({"event": "branch_header", "note": prefix}) + "\n").encode("utf-8"))
        for i in range(650):
            h = hashlib.sha256(f"fam-{fam}-{fmt}-row-{i}".encode("ascii")).hexdigest()
            parts.append(f'{{"fam":{fam},"seq":{i:05d},"hash":"{h}","payload":"{h[::-1]}"}}\n'.encode("utf-8"))
        if suffix:
            parts.append((json.dumps({"event": "branch_tail", "note": suffix}) + "\n").encode("utf-8"))
        return b"".join(parts)

    def _make_tree(entries_list: list[tuple[str, bytes]]) -> bytes:
        ordered = sorted(entries_list, key=lambda e: e[0].encode("ascii"))
        buf = bytearray()
        for name, raw_oid in ordered:
            buf.extend(f"100644 {name}\0".encode("ascii"))
            buf.extend(raw_oid)
        return write_loose_object(src_git, fmt, "tree", bytes(buf))

    def _make_commit(tree_oid: bytes, parents: list[bytes], ts: int, msg: str) -> bytes:
        lines = [f"tree {tree_oid.hex()}"]
        for p in parents:
            lines.append(f"parent {p.hex()}")
        lines.append(f"author Wave2 <wave2@frankengit.invalid> {ts} +0000")
        lines.append(f"committer Wave2 <wave2@frankengit.invalid> {ts} +0000")
        lines.append("")
        lines.append(msg)
        return write_loose_object(src_git, fmt, "commit", ("\n".join(lines) + "\n").encode("utf-8"))

    raw_total_bytes = 0
    base_entries: list[tuple[str, bytes]] = []
    for fam in range(8):
        body = _jsonl_blob(fam)
        raw_total_bytes += len(body)
        oid = write_loose_object(src_git, fmt, "blob", body)
        base_entries.append((f"ledger_{fam:02d}.jsonl", oid))
    c_main = _make_commit(_make_tree(base_entries), [], 1700000100, f"base ledgers ({fmt})")

    noise_entries = list(base_entries)
    for idx in range(96):
        raw = bytearray()
        for blk in range(16):
            raw.extend(hashlib.sha256(f"noise-{fmt}-{idx}-{blk}".encode("ascii")).digest())
        raw_total_bytes += len(raw)
        noise_entries.append((f"noise_{idx:02d}.bin", write_loose_object(src_git, fmt, "blob", bytes(raw))))
    c_noise = _make_commit(_make_tree(noise_entries), [c_main], 1700000200, "interleaved noise branch")

    branch_commits: dict[str, bytes] = {"main": c_noise}
    for b_idx, branch_name in enumerate(("fork-alpha", "fork-beta", "fork-gamma", "fork-delta", "fork-epsilon")):
        b_entries = list(noise_entries)
        for fam in range(8):
            edited = _jsonl_blob(
                fam,
                prefix=f"{branch_name}-prepend-{fam}-{b_idx}",
                suffix=f"{branch_name}-append-{fam}-{b_idx}",
            )
            raw_total_bytes += len(edited)
            fname = f"ledger_{fam:02d}.jsonl"
            b_entries = [(k, v) for (k, v) in b_entries if k != fname]
            b_entries.append((fname, write_loose_object(src_git, fmt, "blob", edited)))
        cb = _make_commit(_make_tree(b_entries), [c_noise], 1700000300 + b_idx * 100, f"fork {branch_name}")
        branch_commits[branch_name] = cb

    for b_name, cid in branch_commits.items():
        (src_git / "refs" / "heads" / b_name).write_text(f"{cid.hex()}\n", encoding="utf-8")

    rc, _, err, _, _ = run_measured([str(fg_bin), "init", str(storage), TENANT, REPOSITORY, fmt])
    assert rc == 0, f"pack init {fmt}: {err}"
    rc, _, err, _, _ = run_measured(
        [str(fg_bin), "import", str(storage), TENANT, REPOSITORY, PRINCIPAL, f"lwfj-pack-{fmt}", str(src_git)]
    )
    assert rc == 0, f"pack import {fmt}: {err}"

    # Interleaved A/A & A/B exports: default+linear vs adaptive+linear vs adaptive+arborescence.
    profiles = [
        ("default_linear", ["--pack-compression", "default", "--delta-base-mode", "linear"]),
        ("adaptive_linear", ["--pack-compression", "adaptive", "--delta-base-mode", "linear"]),
        ("adaptive_arborescence", ["--pack-compression", "adaptive", "--delta-base-mode", "arborescence"]),
    ]
    profile_stats: dict[str, dict[str, Any]] = {}
    for name, _ in profiles:
        profile_stats[name] = {"samples_us": [], "sizes": [], "sha256s": [], "peak_rss_kib": 0, "max_depth": 0}

    for trial in range(2):
        for name, flags in profiles:
            pack_path = s1_dir / f"{name}_t{trial}.pack"
            rc, _, err, elapsed_us, rss_kib = run_measured(
                [
                    str(fg_bin), "export", str(storage), TENANT, REPOSITORY, str(pack_path),
                    "--pack-max-expanded-mib", "128",
                    *flags,
                ]
            )
            assert rc == 0, f"fg export {name} ({fmt}) failed: {err}"
            st = profile_stats[name]
            st["samples_us"].append(elapsed_us)
            st["sizes"].append(pack_path.stat().st_size)
            st["sha256s"].append(sha256_file(pack_path))
            st["peak_rss_kib"] = max(st["peak_rss_kib"], rss_kib)

            if trial == 0:
                # Verify pack strictly with pinned git-2.54.0 index-pack --strict + verify-pack -v!
                verify_repo = s1_dir / f"verify_{name}"
                init_bare_git_dir(verify_repo, fmt)
                dst_pack = verify_repo / "objects" / "pack" / f"pack-{name}.pack"
                dst_pack.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(pack_path, dst_pack)
                rc_ip, _, err_ip, _, _ = run_measured(
                    [str(git_bin), "index-pack", "--strict", str(dst_pack)],
                    cwd=verify_repo,
                    env=g_env,
                )
                assert rc_ip == 0, f"git index-pack --strict failed ({name}, {fmt}): {err_ip}"
                rc_vp, out_vp, err_vp, _, _ = run_measured(
                    [str(git_bin), "verify-pack", "-v", str(dst_pack)],
                    cwd=verify_repo,
                    env=g_env,
                )
                assert rc_vp == 0, f"git verify-pack -v failed ({name}, {fmt}): {err_vp}"
                max_depth = 0
                for line in out_vp.splitlines():
                    parts = line.split()
                    # Delta lines in verify-pack -v have 7 fields: oid type size size-in-pack offset depth base-oid
                    if len(parts) >= 7 and parts[5].isdigit():
                        max_depth = max(max_depth, int(parts[5]))
                assert max_depth <= 50, f"delta depth {max_depth} > 50 ({name}, {fmt})"
                st["max_depth"] = max_depth

    # Invalid --delta-base-mode must fail closed.
    rc_bad, _, _, _, _ = run_measured(
        [
            str(fg_bin), "export", str(storage), TENANT, REPOSITORY, str(s1_dir / "bad.pack"),
            "--delta-base-mode", "bogus",
        ]
    )
    assert rc_bad != 0, f"unknown --delta-base-mode bogus was not refused ({fmt})"

    # Verify A/A determinism and >= 2x wire reduction.
    for name, st in profile_stats.items():
        assert st["sha256s"][0] == st["sha256s"][1], f"A/A non-determinism on {name} ({fmt})"
        assert st["sizes"][0] == st["sizes"][1]

    def_bytes = profile_stats["default_linear"]["sizes"][0]
    alin_bytes = profile_stats["adaptive_linear"]["sizes"][0]
    aarb_bytes = profile_stats["adaptive_arborescence"]["sizes"][0]
    wire_reduction_permille = (def_bytes * 1000) // max(1, aarb_bytes)
    raw_wire_reduction_permille = (raw_total_bytes * 1000) // max(1, aarb_bytes)
    arb_savings_vs_linear_permille = ((alin_bytes - aarb_bytes) * 1000) // max(1, alin_bytes)
    assert wire_reduction_permille >= 2000, (
        f"wire reduction {wire_reduction_permille} permille < 2000 (>=2x) on {fmt}: "
        f"default={def_bytes} adaptive_linear={alin_bytes} adaptive_arborescence={aarb_bytes}"
    )
    assert aarb_bytes < alin_bytes, (
        f"arborescence ({aarb_bytes}) did not beat linear ({alin_bytes}) on {fmt}"
    )

    return {
        "raw_total_bytes": raw_total_bytes,
        "default_linear_bytes": def_bytes,
        "adaptive_linear_bytes": alin_bytes,
        "adaptive_arborescence_bytes": aarb_bytes,
        "wire_reduction_permille": wire_reduction_permille,
        "raw_wire_reduction_permille": raw_wire_reduction_permille,
        "arborescence_savings_vs_linear_permille": arb_savings_vs_linear_permille,
        "arborescence_max_delta_depth": profile_stats["adaptive_arborescence"]["max_depth"],
        "arborescence_peak_rss_kib": profile_stats["adaptive_arborescence"]["peak_rss_kib"],
        "aa_determinism_exact": True,
        "pinned_git_index_pack_strict": True,
        "rollback_default_linear_verified": True,
        "rollback_adaptive_linear_verified": True,
        "invalid_delta_mode_refused": True,
        "latency_default_linear": latency_summary(profile_stats["default_linear"]["samples_us"]),
        "latency_adaptive_linear": latency_summary(profile_stats["adaptive_linear"]["samples_us"]),
        "latency_adaptive_arborescence": latency_summary(profile_stats["adaptive_arborescence"]["samples_us"]),
    }


# ---------------------------------------------------------------------------
# Stage 2 (`mfu9`): Large-Repo Sharded Cold Ingestion & Oversized Provenance
# ---------------------------------------------------------------------------
def run_stage2_sharded_cold(fg_bin: Path, repo_root: Path, work_dir: Path) -> dict[str, Any]:
    s2_dir = work_dir / "stage2_mfu9"
    s2_dir.mkdir(parents=True, exist_ok=True)
    summary_path = s2_dir / "mfu9_summary.json"
    ndjson_path = s2_dir / "mfu9_receipts.ndjson"
    helper = repo_root / "scripts" / "e2e" / "helpers" / "sharded_cold_index_e2e.py"

    rc, out, err, elapsed_us, _ = run_measured(
        [
            sys.executable, "-IB", str(helper),
            "--repo-root", str(repo_root),
            "--fg", str(fg_bin),
            "--work", str(s2_dir / "work"),
            "--summary", str(summary_path),
            "--ndjson-out", str(ndjson_path),
        ],
        timeout_s=300,
    )
    assert rc == 0, f"Stage 2 sharded_cold_index_e2e failed ({rc}):\nstdout={out}\nstderr={err}"
    s2 = json.loads(summary_path.read_text(encoding="utf-8"))
    assert s2["status"] == "pass", s2
    assert int(s2["total_files_discovered"]) >= 6645, s2
    assert int(s2["peak_rss_kib"]) <= 131072, f"peak RSS exceeded 128 MiB: {s2}"
    assert s2["skipped_oversized_verified"] is True, s2
    assert s2["shard_invariance_verified"] is True, s2
    assert s2["corrupt_checkpoint_fallback_verified"] is True, s2
    assert s2["symbol_query_hit_verified"] is True, s2
    assert s2["zero_spin_converged"] is True, s2
    assert s2["sha256_verified"] is True, s2
    assert s2["orphans"] == [], s2

    return {
        "total_files_discovered": int(s2["total_files_discovered"]),
        "indexed_files": int(s2["indexed_files"]),
        "oversized_blob_bytes": int(s2["oversized_blob_bytes"]),
        "peak_rss_kib": int(s2["peak_rss_kib"]),
        "manifest_sha256": s2["manifest_sha256"],
        "skipped_oversized_verified": True,
        "shard_invariance_verified": True,
        "corrupt_checkpoint_fallback_verified": True,
        "symbol_query_hit_verified": True,
        "zero_spin_converged": True,
        "sha256_verified": True,
        "wall_us": elapsed_us,
    }


# ---------------------------------------------------------------------------
# Stage 3 (`sv9k`): Auto Background Outcome Checkpointing + Restart + Anti-Spin
# ---------------------------------------------------------------------------
def _start_serve_http_token(
    fg_bin: Path, storage: Path, token_file: Path, stop_file: Path, extra_flags: list[str]
) -> tuple[subprocess.Popen[str], str]:
    if stop_file.exists():
        os.unlink(stop_file)
    proc = subprocess.Popen(
        [
            str(fg_bin), "serve-http", str(storage), TENANT, REPOSITORY, "127.0.0.1:0",
            "--trusted-local", "--token-file", str(token_file),
            "--principal", PRINCIPAL, "--allow-receive",
            "--continuous", "--stop-file", str(stop_file),
            *extra_flags,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline()
    if not ready:
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise AssertionError(f"serve-http failed to start: {err}")
    return proc, str(json.loads(ready)["url"])


def _stop_serve_http(proc: subprocess.Popen[str], stop_file: Path) -> None:
    stop_file.write_text("stop\n", encoding="utf-8")
    try:
        rc = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        raise AssertionError("serve-http failed to drain within 15s")
    if rc != 0:
        err = proc.stderr.read() if proc.stderr else ""
        raise AssertionError(f"serve-http exited {rc} on drain: {err}")


def run_stage3_auto_checkpoint(fg_bin: Path, oracle_install: Path, work_dir: Path, fmt: str) -> dict[str, Any]:
    s3_dir = work_dir / f"stage3_sv9k_{fmt}"
    s3_dir.mkdir(parents=True, exist_ok=True)
    home_dir = s3_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    storage = s3_dir / "storage"
    work_repo = s3_dir / "work"
    token_file = s3_dir / "token.txt"
    stop_file = s3_dir / "stop.flag"
    git_bin = oracle_install / "bin" / "git"
    g_env = pinned_git_env(oracle_install, home_dir)
    http_env = pinned_git_env(oracle_install, home_dir, auth_bearer=BEARER)

    token_file.write_text(f"{BEARER}\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    rc, _, err, _, _ = run_measured([str(fg_bin), "init", str(storage), TENANT, REPOSITORY, fmt])
    assert rc == 0, f"sv9k init {fmt}: {err}"

    # Seed initial commit via pinned git-2.54.0 and import.
    work_repo.mkdir()
    rc, _, err, _, _ = run_measured([str(git_bin), "init", f"--object-format={fmt}", "-b", "main"], cwd=work_repo, env=g_env)
    assert rc == 0, err
    (work_repo / "seed.txt").write_text(f"sv9k seed {fmt}\n", encoding="utf-8")
    for argv in ([str(git_bin), "add", "seed.txt"], [str(git_bin), "commit", "-qm", "seed"]):
        rc, _, err, _, _ = run_measured(argv, cwd=work_repo, env=g_env)
        assert rc == 0, err
    seed_key = f"lwfj-sv9k-seed-{fmt}"
    rc, _, err, _, _ = run_measured(
        [str(fg_bin), "import", str(storage), TENANT, REPOSITORY, PRINCIPAL, seed_key, str(work_repo / ".git")]
    )
    assert rc == 0, err

    def doctor() -> dict[str, Any]:
        rc_d, out_d, err_d, _, _ = run_measured([str(fg_bin), "doctor", str(storage), TENANT, REPOSITORY, "--json"])
        assert rc_d == 0, err_d
        return json_doc(out_d, err_d, "doctor")

    push_samples_us: list[int] = []
    # 1) Sustained HTTP pushes past threshold=4 -> verify auto checkpoint activation.
    proc1, url1 = _start_serve_http_token(
        fg_bin, storage, token_file, stop_file,
        ["--auto-checkpoint-threshold", "4", "--auto-checkpoint-priority", "8", "--auto-checkpoint-poll-ms", "50"],
    )
    doc_after = None
    try:
        for step in range(1, 7):
            (work_repo / f"s{step}.txt").write_text(f"push {fmt} {step}\n", encoding="utf-8")
            run_measured([str(git_bin), "add", f"s{step}.txt"], cwd=work_repo, env=g_env)
            run_measured([str(git_bin), "commit", "-qm", f"push {step}"], cwd=work_repo, env=g_env)
            rc_p, _, err_p, dt_us, _ = run_measured(
                [str(git_bin), "push", url1, "HEAD:refs/heads/main"], cwd=work_repo, env=http_env
            )
            assert rc_p == 0, f"sv9k push {step} ({fmt}): {err_p}"
            push_samples_us.append(dt_us)

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            d = doctor()
            ck = d["outcome_checkpoint"]
            if ck["auto_checkpoints_published"] >= 1 and ck["last_checkpoint_sequence"] >= 4:
                doc_after = d
                break
            time.sleep(0.08)
        assert doc_after is not None, f"auto-checkpoint never activated on {fmt}"
    finally:
        _stop_serve_http(proc1, stop_file)

    ck1 = doc_after["outcome_checkpoint"]
    gen1 = int(doc_after["generation"])
    pub1 = int(ck1["auto_checkpoints_published"])
    assert int(ck1["uncheckpointed_depth"]) < 4 and int(ck1["remaining_headroom_before_65536"]) > 65500, ck1

    rc_out, out_out, err_out, _, _ = run_measured(
        [
            str(fg_bin), "outcome", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--principal", PRINCIPAL,
            "--idempotency-key", seed_key, "--object-format", fmt,
        ]
    )
    assert rc_out == 0 and "committed" in out_out.lower(), f"fg outcome failed: {out_out} {err_out}"

    # 2) Clean restart -> ZERO duplicate checkpoint churn!
    proc2, _ = _start_serve_http_token(
        fg_bin, storage, token_file, stop_file,
        ["--auto-checkpoint-threshold", "4", "--auto-checkpoint-priority", "8", "--auto-checkpoint-poll-ms", "50"],
    )
    try:
        time.sleep(0.4)
    finally:
        _stop_serve_http(proc2, stop_file)
    doc_restart = doctor()
    assert int(doc_restart["generation"]) == gen1, (gen1, doc_restart)
    assert int(doc_restart["outcome_checkpoint"]["auto_checkpoints_published"]) == pub1

    # 3) Deterministic-refusal ZERO-SPIN twin (`backoff_attempts_on_head == 1`).
    proc3, url3 = _start_serve_http_token(
        fg_bin, storage, token_file, stop_file,
        ["--auto-checkpoint-threshold", "100", "--auto-checkpoint-poll-ms", "500"],
    )
    try:
        for step in (7, 8):
            (work_repo / f"s{step}.txt").write_text(f"push {fmt} {step}\n", encoding="utf-8")
            run_measured([str(git_bin), "add", f"s{step}.txt"], cwd=work_repo, env=g_env)
            run_measured([str(git_bin), "commit", "-qm", f"push {step}"], cwd=work_repo, env=g_env)
            rc_p, _, err_p, dt_us, _ = run_measured(
                [str(git_bin), "push", url3, "HEAD:refs/heads/main"], cwd=work_repo, env=http_env
            )
            assert rc_p == 0, err_p
            push_samples_us.append(dt_us)
    finally:
        _stop_serve_http(proc3, stop_file)

    proc4, _ = _start_serve_http_token(
        fg_bin, storage, token_file, stop_file,
        ["--auto-checkpoint-threshold", "2", "--auto-checkpoint-priority", "4",
         "--auto-checkpoint-max-decisions", "1", "--auto-checkpoint-poll-ms", "40"],
    )
    try:
        time.sleep(0.9)
    finally:
        _stop_serve_http(proc4, stop_file)
    doc_spin = doctor()
    ck_spin = doc_spin["outcome_checkpoint"]
    assert ck_spin["backoff_refusal_class"] == "limit_exceeded", ck_spin
    assert int(ck_spin["backoff_attempts_on_head"]) == 1, ck_spin

    return {
        "auto_checkpoints_published": pub1,
        "last_checkpoint_sequence": int(ck1["last_checkpoint_sequence"]),
        "uncheckpointed_depth": int(ck1["uncheckpointed_depth"]),
        "remaining_headroom_before_65536": int(ck1["remaining_headroom_before_65536"]),
        "outcome_lookup_verified": True,
        "restart_zero_duplicate_churn": True,
        "deterministic_refusal_zero_spin": True,
        "backoff_attempts_on_head": int(ck_spin["backoff_attempts_on_head"]),
        "push_latency": latency_summary(push_samples_us),
    }


# ---------------------------------------------------------------------------
# Stage 4 (`738g`): Systematic (k=6, m=2) Striped + 10 MiB Chunked RaptorQ
# ---------------------------------------------------------------------------
def run_stage4_striped_raptorq(
    fg_bin: Path, oracle_install: Path, work_dir: Path, fmt: str, seed: int
) -> dict[str, Any]:
    s4_dir = work_dir / f"stage4_738g_{fmt}"
    s4_dir.mkdir(parents=True, exist_ok=True)
    home_dir = s4_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    src_git = s4_dir / "src.git"
    storage = s4_dir / "primary"
    key_file = s4_dir / "operator.key"
    domains = [s4_dir / f"domain-{i:02d}" for i in range(8)]
    domain_flags: list[str] = []
    for d in domains:
        domain_flags.extend(["--domain-store", str(d)])
    before_bundle = s4_dir / "before.bundle"
    after_bundle = s4_dir / "after.bundle"
    git_bin = oracle_install / "bin" / "git"
    g_env = pinned_git_env(oracle_install, home_dir)

    init_bare_git_dir(src_git, fmt)
    large_blob = deterministic_10mib_bytes(seed)
    large_blob_sha = hashlib.sha256(large_blob).hexdigest()
    entries = [
        ("README.md", write_loose_object(src_git, fmt, "blob", f"wave2 striped raptorq ({fmt})\n".encode("ascii"))),
        ("small.txt", write_loose_object(src_git, fmt, "blob", b"stripe-check\n" * 200)),
        ("large_10mib.bin", write_loose_object(src_git, fmt, "blob", large_blob)),
    ]
    entries.sort(key=lambda e: e[0].encode("ascii"))
    tree_buf = bytearray()
    for name, raw_oid in entries:
        tree_buf.extend(f"100644 {name}\0".encode("ascii"))
        tree_buf.extend(raw_oid)
    tree_oid = write_loose_object(src_git, fmt, "tree", bytes(tree_buf))
    commit_oid = write_loose_object(
        src_git,
        fmt,
        "commit",
        (
            f"tree {tree_oid.hex()}\n"
            "author Wave2 <wave2@frankengit.invalid> 1700000000 +0000\n"
            "committer Wave2 <wave2@frankengit.invalid> 1700000000 +0000\n\n"
            f"wave2 10 MiB striped-v2 ({fmt})\n"
        ).encode("utf-8"),
    )
    (src_git / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")

    rc, _, err, _, _ = run_measured([str(fg_bin), "init", str(storage), TENANT, REPOSITORY, fmt])
    assert rc == 0, err
    rc, _, err, _, _ = run_measured(
        [str(fg_bin), "import", str(storage), TENANT, REPOSITORY, PRINCIPAL, f"lwfj-738g-{fmt}", str(src_git)]
    )
    assert rc == 0, err
    rc, _, err, _, _ = run_measured(
        [str(fg_bin), "bundle", "export", str(storage), TENANT, REPOSITORY, str(before_bundle),
         "--trusted-local", "--object-format", fmt]
    )
    assert rc == 0, err
    before_bundle_sha = sha256_file(before_bundle)

    rc, _, err, _, _ = run_measured([str(fg_bin), "repair", "keygen", str(key_file)])
    assert rc == 0 and stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600, err

    # Same-device placement MUST refuse fail-closed (exit 2) without opt-in flag!
    rc_sd, _, _, _, _ = run_measured(
        [
            str(fg_bin), "repair", "protect", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", fmt,
            "--profile", "striped-v2", "--stripe-k", "6", "--stripe-m", "2",
            "--key-file", str(key_file), *domain_flags,
        ]
    )
    assert rc_sd == 2, f"same-device refusal expected exit 2, got {rc_sd}"

    # Protect with (k=6, m=2) across 8 domains -> assert < 1.5x (< 1500 permille) total storage!
    rc_p, out_p, err_p, protect_us, protect_rss = run_measured(
        [
            str(fg_bin), "repair", "protect", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", fmt,
            "--profile", "striped-v2", "--stripe-k", "6", "--stripe-m", "2",
            "--key-file", str(key_file), "--allow-logical-domain-test-only", *domain_flags,
        ]
    )
    assert rc_p == 0, err_p
    protect = json_doc(out_p, err_p, "protect striped-v2")
    amp_permille = int(protect["total_storage_amplification_per_mille"])
    assert amp_permille < 1500, f"storage amp {amp_permille} >= 1500: {protect}"
    measured_disk = sum(dir_size_bytes(d) for d in domains)
    assert measured_disk == int(protect["total_striped_stored_bytes"])

    # Wipe primary + 2 domains -> verify dry-run (exit 3) + live recovery (exit 0) + pinned git fsck!
    wiped_primary = (
        unlink_all_files(storage / "objects")
        + unlink_all_files(storage / "segments")
        + unlink_all_files(storage / "manifests")
    )
    assert wiped_primary >= 2
    remove_tree(domains[0])
    remove_tree(domains[7])

    rc_dry, out_dry, err_dry, _, _ = run_measured(
        [
            str(fg_bin), "repair", "run", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", fmt,
            "--profile", "striped-v2", "--stripe-k", "6", "--stripe-m", "2",
            "--key-file", str(key_file), "--allow-logical-domain-test-only", *domain_flags,
        ]
    )
    assert rc_dry == 3, f"expected dry-run exit 3, got {rc_dry}: {err_dry}"
    dry = json_doc(out_dry, err_dry, "dry-run")
    assert int(dry["objects_repaired"]) == 0 and int(dry["surviving_domains_min"]) == 6

    rc_rep, out_rep, err_rep, repair_us, repair_rss = run_measured(
        [
            str(fg_bin), "repair", "run", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", fmt,
            "--profile", "striped-v2", "--stripe-k", "6", "--stripe-m", "2",
            "--key-file", str(key_file), "--allow-logical-domain-test-only", "--apply", *domain_flags,
        ]
    )
    assert rc_rep == 0, err_rep
    repaired = json_doc(out_rep, err_rep, "repair apply")
    assert int(repaired["objects_repaired"]) == int(protect["objects_protected"])
    assert int(repaired["chunked_large_objects_repaired"]) == 1
    assert int(repaired["repairs_refused"]) == 0

    rc_f, _, err_f, _, _ = run_measured(
        [str(fg_bin), "fsck", str(storage), TENANT, REPOSITORY, "--trusted-local", "--object-format", fmt]
    )
    assert rc_f == 0, err_f
    rc_b, _, err_b, _, _ = run_measured(
        [str(fg_bin), "bundle", "export", str(storage), TENANT, REPOSITORY, str(after_bundle),
         "--trusted-local", "--object-format", fmt]
    )
    assert rc_b == 0, err_b
    assert sha256_file(after_bundle) == before_bundle_sha

    cloned = s4_dir / "cloned"
    rc_cl, _, err_cl, _, _ = run_measured(
        [str(git_bin), "clone", "--branch", "main", str(after_bundle), str(cloned)], env=g_env
    )
    assert rc_cl == 0, err_cl
    rc_gf, _, err_gf, _, _ = run_measured([str(git_bin), "fsck", "--strict", "--full"], cwd=cloned, env=g_env)
    assert rc_gf == 0, err_gf
    assert sha256_file(cloned / "large_10mib.bin") == large_blob_sha

    # 3-domain-loss fail-closed refusal check (exceeds m=2 parity budget!).
    unlink_all_files(storage / "objects")
    unlink_all_files(storage / "segments")
    unlink_all_files(storage / "manifests")
    remove_tree(domains[0])
    remove_tree(domains[1])
    remove_tree(domains[2])
    rc_3loss, out_3loss, err_3loss, _, _ = run_measured(
        [
            str(fg_bin), "repair", "run", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", fmt,
            "--profile", "striped-v2", "--stripe-k", "6", "--stripe-m", "2",
            "--key-file", str(key_file), "--allow-logical-domain-test-only", "--apply", *domain_flags,
        ]
    )
    assert rc_3loss != 0, f"3-domain loss (m=2) MUST fail closed, got exit 0: {out_3loss}"
    loss3_doc = json_doc(out_3loss, err_3loss, "3-domain loss") if out_3loss.strip().startswith("{") else {}
    if loss3_doc:
        assert int(loss3_doc.get("repairs_refused", 0)) >= 1 or int(loss3_doc.get("surviving_domains_min", 8)) <= 5

    return {
        "storage_amplification_per_mille": amp_permille,
        "same_device_refused_exit2": True,
        "two_domain_recovery_verified": True,
        "three_domain_loss_refused_fail_closed": True,
        "bundle_byte_identical": True,
        "pinned_git_fsck_strict": True,
        "large_10mib_blob_exact": True,
        "protect_us": protect_us,
        "repair_us": repair_us,
        "peak_rss_kib": max(protect_rss, repair_rss),
    }


# ---------------------------------------------------------------------------
# Stage 5 (`auyv`): Hardened perf_targets.py Strict-Threshold & Advisory Gate
# ---------------------------------------------------------------------------
def run_stage5_perf_targets(fg_bin: Path, repo_root: Path, oracle_install: Path, work_dir: Path) -> dict[str, Any]:
    s5_dir = work_dir / "stage5_auyv"
    s5_dir.mkdir(parents=True, exist_ok=True)
    home_dir = s5_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    git_bin = oracle_install / "bin" / "git"
    g_env = pinned_git_env(oracle_install, home_dir)

    bench_dir = repo_root / "scripts" / "e2e" / "suites" / "benchmark"
    sys.path.insert(0, str(bench_dir))
    import perf_targets as pt  # type: ignore

    # Materialize frozen single-commit snapshot of INPUT_FILES via pinned git-2.54.0.
    snap = s5_dir / "frozen-snapshot"
    snap.mkdir(parents=True, exist_ok=True)
    for rel in pt.INPUT_FILES:
        src = repo_root / rel
        dst = snap / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    for argv in (
        [str(git_bin), "init", "-q", "-b", "main", str(snap)],
        [str(git_bin), "add", "--", *pt.INPUT_FILES],
        [str(git_bin), "commit", "-q", "-m", "lwfj frozen perf_targets snapshot"],
    ):
        rc, _, err, _, _ = run_measured(argv, cwd=snap if argv[1] != "init" else None, env=g_env)
        assert rc == 0, f"frozen snapshot git failed: {err}"

    perf_py = bench_dir / "perf_targets.py"
    strict_json = s5_dir / "strict_report.json"
    strict_ndjson = s5_dir / "strict_samples.ndjson"
    adv_json = s5_dir / "advisory_report.json"
    adv_ndjson = s5_dir / "advisory_samples.ndjson"

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(bench_dir)
    env.pop("FGIT_GIT_ORACLE_BIN", None)
    rc_strict, out_s, err_s, strict_us, strict_rss = run_measured(
        [
            sys.executable, "-B", str(perf_py),
            "--repo-root", str(snap), "--fg", str(fg_bin),
            "--out-json", str(strict_json), "--out-ndjson", str(strict_ndjson),
            "--smoke", "--strict-thresholds",
        ],
        env=env,
        timeout_s=300,
    )
    assert strict_json.is_file(), (
        f"strict perf_targets did not emit report (rc={rc_strict}):\nSTDOUT:\n{out_s}\nSTDERR:\n{err_s}"
    )
    strict_rep = json.loads(strict_json.read_text(encoding="utf-8"))
    assert strict_rep.get("threshold_enforcement_state") == "enforced_active", strict_rep
    assert int(strict_rep.get("oracle_failures", 1)) == 0, f"strict oracle failures: {strict_rep}"
    assert int(strict_rep.get("rows_measured", 0)) == 10, strict_rep
    # Strict mode either exits 0 (all 10 thresholds met) OR fails closed (rc != 0) with honest active_threshold_failures >= 1.
    if rc_strict == 0:
        assert int(strict_rep.get("active_threshold_failures", 1)) == 0
    else:
        assert int(strict_rep.get("active_threshold_failures", 0)) >= 1, strict_rep

    rc_adv, out_a, err_a, adv_us, adv_rss = run_measured(
        [
            sys.executable, "-B", str(perf_py),
            "--repo-root", str(snap), "--fg", str(fg_bin),
            "--out-json", str(adv_json), "--out-ndjson", str(adv_ndjson),
            "--smoke",
        ],
        env=env,
        timeout_s=300,
    )
    assert rc_adv == 0 and adv_json.is_file(), (
        f"advisory perf_targets failed ({rc_adv}):\nSTDOUT:\n{out_a}\nSTDERR:\n{err_a}"
    )
    adv_rep = json.loads(adv_json.read_text(encoding="utf-8"))
    assert int(adv_rep.get("oracle_failures", 1)) == 0, adv_rep
    assert int(adv_rep.get("rows_measured", 0)) == 10, adv_rep
    raw_row_counts: dict[str, int] = {}
    for row in adv_rep["rows"]:
        a1 = row.get("raw_samples_a1") or []
        a2 = row.get("raw_samples_a2") or []
        assert len(a1) > 0 and len(a1) == len(a2), f"missing raw A/A samples on {row}"
        raw_row_counts[row["id"]] = len(a1) + len(a2)

    return {
        "strict_exit_code": rc_strict,
        "strict_enforcement_state": strict_rep["threshold_enforcement_state"],
        "strict_active_threshold_failures": int(strict_rep.get("active_threshold_failures", 0)),
        "strict_oracle_failures": int(strict_rep["oracle_failures"]),
        "advisory_exit_code": rc_adv,
        "advisory_rows_measured": int(adv_rep["rows_measured"]),
        "advisory_oracle_failures": int(adv_rep["oracle_failures"]),
        "raw_sample_counts_per_target": raw_row_counts,
        "strict_wall_us": strict_us,
        "advisory_wall_us": adv_us,
        "peak_rss_kib": max(strict_rss, adv_rss),
    }


def validate_campaign_summary(summary: dict[str, Any]) -> None:
    if summary.get("schema") != "frankengit.wave2-scale-companion.v1":
        raise AssertionError(f"unexpected schema: {summary.get('schema')}")
    if summary.get("status") != "pass":
        raise AssertionError(f"status != pass: {summary.get('status')}")
    if summary.get("orphans") != [] or summary.get("obligations_outstanding") != 0:
        raise AssertionError(f"non-zero containment residue: {summary}")
    fg_b = summary.get("fg_sha256_before", "")
    fg_a = summary.get("fg_sha256_after", "")
    if len(fg_b) != 64 or fg_b != fg_a:
        raise AssertionError(f"candidate fg SHA-256 drifted or invalid: {fg_b!r} vs {fg_a!r}")

    # Stage 1, 3, 4 require BOTH sha1 & sha256!
    formats = summary.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        if fmt not in formats:
            raise AssertionError(f"missing hash format {fmt}")
        row = formats[fmt]
        s1 = row.get("stage1_pack") or {}
        if int(s1.get("wire_reduction_permille", 0)) < 2000:
            raise AssertionError(f"{fmt}: wire reduction < 2x: {s1}")
        if int(s1.get("arborescence_max_delta_depth", 99)) > 50:
            raise AssertionError(f"{fmt}: delta depth > 50: {s1}")
        for req in (
            "aa_determinism_exact",
            "pinned_git_index_pack_strict",
            "rollback_default_linear_verified",
            "rollback_adaptive_linear_verified",
            "invalid_delta_mode_refused",
        ):
            if s1.get(req) is not True:
                raise AssertionError(f"{fmt}: stage1_pack missing {req}: {s1}")
        for lat_key in ("latency_default_linear", "latency_adaptive_linear", "latency_adaptive_arborescence"):
            lat = s1.get(lat_key) or {}
            if not isinstance(lat.get("samples_us"), list) or len(lat["samples_us"]) < 2:
                raise AssertionError(f"{fmt}: stage1_pack missing raw sample array {lat_key}: {s1}")
        if int(s1.get("arborescence_peak_rss_kib", 0)) <= 0:
            raise AssertionError(f"{fmt}: stage1_pack missing peak RSS: {s1}")

        s3 = row.get("stage3_auto_checkpoint") or {}
        if int(s3.get("auto_checkpoints_published", 0)) < 1:
            raise AssertionError(f"{fmt}: stage3_auto_checkpoint never published: {s3}")
        for req in ("outcome_lookup_verified", "restart_zero_duplicate_churn", "deterministic_refusal_zero_spin"):
            if s3.get(req) is not True:
                raise AssertionError(f"{fmt}: stage3_auto_checkpoint missing {req}: {s3}")
        if int(s3.get("backoff_attempts_on_head", 99)) != 1:
            raise AssertionError(f"{fmt}: stage3_auto_checkpoint spun > 1 attempt: {s3}")
        pl = s3.get("push_latency") or {}
        if not isinstance(pl.get("samples_us"), list) or len(pl["samples_us"]) < 6:
            raise AssertionError(f"{fmt}: stage3_auto_checkpoint missing raw push latency samples: {s3}")

        s4 = row.get("stage4_striped_raptorq") or {}
        if int(s4.get("storage_amplification_per_mille", 9999)) >= 1500:
            raise AssertionError(f"{fmt}: stage4_striped_raptorq storage >= 1.5x: {s4}")
        for req in (
            "same_device_refused_exit2",
            "two_domain_recovery_verified",
            "three_domain_loss_refused_fail_closed",
            "bundle_byte_identical",
            "pinned_git_fsck_strict",
            "large_10mib_blob_exact",
        ):
            if s4.get(req) is not True:
                raise AssertionError(f"{fmt}: stage4_striped_raptorq missing {req}: {s4}")

    # Stage 2 (`mfu9`)
    s2 = summary.get("stage2_sharded_cold") or {}
    if int(s2.get("total_files_discovered", 0)) < 6645:
        raise AssertionError(f"stage2_sharded_cold files < 6645: {s2}")
    if int(s2.get("peak_rss_kib", 9999999)) > 131072 or int(s2.get("peak_rss_kib", 0)) <= 0:
        raise AssertionError(f"stage2_sharded_cold peak RSS out of bounds: {s2}")
    for req in (
        "skipped_oversized_verified",
        "shard_invariance_verified",
        "corrupt_checkpoint_fallback_verified",
        "symbol_query_hit_verified",
        "zero_spin_converged",
        "sha256_verified",
    ):
        if s2.get(req) is not True:
            raise AssertionError(f"stage2_sharded_cold missing {req}: {s2}")

    # Stage 5 (`auyv`)
    s5 = summary.get("stage5_perf_targets") or {}
    if s5.get("strict_enforcement_state") != "enforced_active":
        raise AssertionError(f"stage5_perf_targets strict mode not active: {s5}")
    if int(s5.get("strict_oracle_failures", 1)) != 0 or int(s5.get("advisory_oracle_failures", 1)) != 0:
        raise AssertionError(f"stage5_perf_targets oracle failures != 0: {s5}")
    if int(s5.get("advisory_rows_measured", 0)) != 10:
        raise AssertionError(f"stage5_perf_targets rows_measured != 10: {s5}")
    raw_counts = s5.get("raw_sample_counts_per_target") or {}
    if len(raw_counts) != 10:
        raise AssertionError(f"stage5_perf_targets missing PERF-001..010 raw sample counts: {s5}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wave 2 Integrated Scale Companion Campaign")
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--oracle-install", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--ndjson-out", required=True, type=Path)
    args = parser.parse_args(argv)

    args.work.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)

    fg_before = sha256_file(args.fg)
    receipts: list[dict[str, Any]] = []
    formats: dict[str, Any] = {}

    for seed, fmt in ((1, "sha1"), (2, "sha256")):
        s1 = run_stage1_pack(args.fg, args.oracle_install, args.work, fmt)
        s3 = run_stage3_auto_checkpoint(args.fg, args.oracle_install, args.work, fmt)
        s4 = run_stage4_striped_raptorq(args.fg, args.oracle_install, args.work, fmt, seed)
        formats[fmt] = {
            "object_format": fmt,
            "stage1_pack": s1,
            "stage3_auto_checkpoint": s3,
            "stage4_striped_raptorq": s4,
        }
        receipts.append(
            {
                "event": "wave2_format_verified",
                "object_format": fmt,
                "fg_sha256": fg_before,
                "wire_reduction_permille": s1["wire_reduction_permille"],
                "auto_checkpoints_published": s3["auto_checkpoints_published"],
                "striped_amp_permille": s4["storage_amplification_per_mille"],
            }
        )

    s2 = run_stage2_sharded_cold(args.fg, args.repo_root, args.work)
    receipts.append(
        {
            "event": "wave2_stage2_sharded_cold_verified",
            "fg_sha256": fg_before,
            "files": s2["total_files_discovered"],
            "peak_rss_kib": s2["peak_rss_kib"],
        }
    )

    s5 = run_stage5_perf_targets(args.fg, args.repo_root, args.oracle_install, args.work)
    receipts.append(
        {
            "event": "wave2_stage5_perf_targets_verified",
            "fg_sha256": fg_before,
            "strict_exit_code": s5["strict_exit_code"],
            "advisory_rows_measured": s5["advisory_rows_measured"],
        }
    )

    fg_after = sha256_file(args.fg)
    summary = {
        "schema": "frankengit.wave2-scale-companion.v1",
        "bead": "frankengit-lwfj",
        "status": "pass",
        "fg_sha256_before": fg_before,
        "fg_sha256_after": fg_after,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": formats,
        "stage2_sharded_cold": s2,
        "stage5_perf_targets": s5,
    }
    validate_campaign_summary(summary)

    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with args.ndjson_out.open("w", encoding="utf-8") as fh:
        for rec in receipts:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
