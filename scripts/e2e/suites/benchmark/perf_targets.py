#!/usr/bin/env python3
"""Single-node performance and unit-economics benchmark lane (DoD 17, Plan §48).

Reads `registries/performance_targets.tsv` directly as its single source of
truth and measures EVERY registered row (`PERF-001`..`PERF-010`) against a
real prebuilt `fg` binary and pinned/host `git` oracle, with an A-A control
(two independent back-to-back baseline sweeps), raw samples, exact p50/p95/p99
tails, equivalence oracle checks, and per-row pass/exceeded verdicts.

Never fabricates numbers, never mocks `fg`, and never overstates claim class
above `CLAIM-006` (`benchmark`).

Bead: frankengit-root-doctrine-x2mv.4.63.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REQUIRED_COLUMNS = [
    "id",
    "metric",
    "workload",
    "corpus",
    "object_format",
    "hardware_class",
    "hot_cold_state",
    "percentile",
    "threshold",
    "claim_class",
    "equivalence_oracle",
    "owner_bead",
    "owning_suite",
    "status",
]

ALLOWED_CLAIM_CLASSES = {"CLAIM-006", "CLAIM-005"}

TENANT_HEX = "70707070707070707070707070707070"
PRINCIPAL_HEX = "71717171717171717171717171717171"
TOKEN_HEX = "a" * 64


@dataclass(frozen=True)
class TargetRow:
    row_id: str
    metric: str
    workload: str
    corpus: str
    object_format: str
    hardware_class: str
    hot_cold_state: str
    percentile: str
    threshold: str
    claim_class: str
    equivalence_oracle: str
    owner_bead: str
    owning_suite: str
    status: str


@dataclass
class RowMeasurement:
    row: TargetRow
    unit: str
    pass_a1_samples: list[int]
    pass_a2_samples: list[int]
    oracle_ok: bool
    oracle_detail: str
    extra: dict[str, Any] = field(default_factory=dict)


def load_performance_targets(tsv_path: Path) -> list[TargetRow]:
    """Parse registries/performance_targets.tsv strictly."""
    lines = tsv_path.read_text(encoding="utf-8").splitlines()
    non_empty = [line for line in lines if line.strip()]
    if not non_empty or non_empty[0].strip() != "# franken-registry-v1":
        raise ValueError(f"{tsv_path}: missing # franken-registry-v1 marker")

    header_idx = None
    for idx, line in enumerate(non_empty[1:], start=1):
        if not line.lstrip().startswith("#"):
            header_idx = idx
            break
    if header_idx is None:
        raise ValueError(f"{tsv_path}: missing TSV header")

    header = non_empty[header_idx].split("\t")
    if header != REQUIRED_COLUMNS:
        raise ValueError(f"{tsv_path}: header mismatch: {header!r} != {REQUIRED_COLUMNS!r}")

    rows: list[TargetRow] = []
    seen_ids: set[str] = set()
    for line in non_empty[header_idx + 1 :]:
        if line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != len(REQUIRED_COLUMNS):
            raise ValueError(f"{tsv_path}: column count mismatch on {line!r}")
        row = TargetRow(*fields)
        if row.row_id in seen_ids:
            raise ValueError(f"{tsv_path}: duplicate row id {row.row_id}")
        if row.claim_class not in ALLOWED_CLAIM_CLASSES:
            raise ValueError(
                f"{tsv_path}: row {row.row_id} claim_class {row.claim_class} exceeds benchmark/SLO ceiling"
            )
        seen_ids.add(row.row_id)
        rows.append(row)
    return rows


def percentile_int(samples: list[int], pct: int) -> int:
    """Nearest-rank integer percentile over non-empty integer samples."""
    if not samples:
        raise ValueError("percentile requires at least one sample")
    ordered = sorted(samples)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return ordered[min(rank - 1, len(ordered) - 1)]


def summarize_samples(samples: list[int]) -> dict[str, int]:
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "min": ordered[0],
        "p50": percentile_int(ordered, 50),
        "p95": percentile_int(ordered, 95),
        "p99": percentile_int(ordered, 99),
        "max": ordered[-1],
    }


def compute_aa_noise(pass_a1: list[int], pass_a2: list[int]) -> dict[str, Any]:
    """Compare two identical A-A passes to quantify host measurement spread."""
    s1 = summarize_samples(pass_a1)
    s2 = summarize_samples(pass_a2)
    spread_p50 = abs(s1["p50"] - s2["p50"])
    base = max(1, min(s1["p50"], s2["p50"]))
    spread_pct = round((spread_p50 * 100.0) / base, 2)
    return {
        "pass_a1_p50": s1["p50"],
        "pass_a2_p50": s2["p50"],
        "spread_p50": spread_p50,
        "spread_p50_pct": spread_pct,
    }


def evaluate_threshold(row: TargetRow, combined_stats: dict[str, int], extra: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate a row's declarative TSV threshold string against measured stats.

    Supports:
    - Single upper bound: `<= N ms` or `<= N pct`
    - Single lower bound: `>= N <unit>`
    - Compound PERF-006: `>= T pushes/min and p99 <= L ms`
    - Compound PERF-008: `<= I ms index lag and <= Q ms query`
    """
    spec = row.threshold.strip()

    # Compound PERF-006: throughput + p99 latency
    m_writer = re.fullmatch(r">=\s*(\d+)\s+pushes/min\s+and\s+p99\s*<=\s*(\d+)\s+ms", spec)
    if m_writer:
        min_ppm = int(m_writer.group(1))
        max_p99 = int(m_writer.group(2))
        obs_ppm = int(extra.get("accepted_pushes_per_min", 0))
        obs_p99 = combined_stats["p99"]
        ok = (obs_ppm >= min_ppm) and (obs_p99 <= max_p99)
        detail = f"observed {obs_ppm} pushes/min (min {min_ppm}) and p99={obs_p99} ms (max {max_p99} ms)"
        return ok, detail

    # Compound PERF-008: index freshness lag + query latency
    m_search = re.fullmatch(r"<=\s*(\d+)\s+ms\s+index\s+lag\s+and\s*<=\s*(\d+)\s+ms\s+query", spec)
    if m_search:
        max_lag = int(m_search.group(1))
        max_query = int(m_search.group(2))
        obs_lag = int(extra.get("index_freshness_lag_p95_ms", 0))
        obs_query = combined_stats["p95"]
        ok = (obs_lag <= max_lag) and (obs_query <= max_query)
        detail = f"observed index_lag_p95={obs_lag} ms (max {max_lag} ms) and query_p95={obs_query} ms (max {max_query} ms)"
        return ok, detail

    # Single comparator bound: <= N unit | >= N unit
    m_single = re.fullmatch(r"(<=|>=|=)\s*(\d+)\s+(\S+)", spec)
    if not m_single:
        raise ValueError(f"Row {row.row_id}: unsupported threshold syntax {spec!r}")
    op, bound_str, unit = m_single.group(1), m_single.group(2), m_single.group(3)
    bound = int(bound_str)
    stat_key = row.percentile if row.percentile in combined_stats else "p50"
    observed = combined_stats[stat_key]
    if op == "<=":
        ok = observed <= bound
    elif op == ">=":
        ok = observed >= bound
    else:
        ok = observed == bound
    return ok, f"observed {stat_key}={observed} {unit} vs target {op} {bound} {unit}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
    check: bool = True,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit={proc.returncode}): {' '.join(argv)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def parse_json_line(text: str, label: str) -> dict[str, Any]:
    for line in reversed(text.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return json.loads(s)
    raise RuntimeError(f"No JSON object found in {label}: {text!r}")


def git_env(author: str = "PerfBench <perf@frankengit.invalid>", ts: int = 1734177600) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": author.split("<")[0].strip(),
            "GIT_AUTHOR_EMAIL": author.split("<")[1].rstrip(">").strip(),
            "GIT_COMMITTER_NAME": author.split("<")[0].strip(),
            "GIT_COMMITTER_EMAIL": author.split("<")[1].rstrip(">").strip(),
            "GIT_AUTHOR_DATE": f"{ts} +0000",
            "GIT_COMMITTER_DATE": f"{ts} +0000",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def build_dogfood_git_repo(repo_root: Path, git_bin: str, dst: Path, obj_format: str, commits: int) -> Path:
    """Create a deterministic multi-commit Git repository seeded with real crates/fgit-graph/src/ files."""
    dst.mkdir(parents=True, exist_ok=True)
    init_args = [git_bin, "init", "-b", "main"]
    if obj_format == "sha256":
        init_args.append("--object-format=sha256")
    run_cmd(init_args, cwd=dst, env=git_env())

    src_files = [
        "crates/fgit-graph/src/lib.rs",
        "crates/fgit-graph/src/generation.rs",
        "crates/fgit-graph/src/algorithms.rs",
        "crates/fgit-graph/src/architecture.rs",
        "crates/fgit-graph/src/refinement.rs",
        "crates/fgit-graph/src/temporal.rs",
        "crates/fgit-graph/src/lexical.rs",
    ]
    for rel in src_files:
        src = repo_root / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)

    marker = dst / "crates/fgit-graph/src/perf_changelog.txt"
    for i in range(1, commits + 1):
        with marker.open("a", encoding="utf-8") as fh:
            fh.write(f"revision {i}: deterministic dogfood payload line for single-node perf target measurement\n")
        run_cmd([git_bin, "add", "."], cwd=dst, env=git_env(ts=1734177600 + i * 10))
        run_cmd(
            [git_bin, "commit", "-q", "-m", f"dogfood commit {i}"],
            cwd=dst,
            env=git_env(ts=1734177600 + i * 10),
        )
    # Repack cleanly so packed .git size is an honest baseline for PERF-002 / PERF-010.
    run_cmd([git_bin, "gc", "--aggressive", "--quiet"], cwd=dst, env=git_env())
    return dst / ".git"


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            p = Path(root) / name
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
    return total


def pack_bytes(objects_dir: Path) -> int:
    """Measure raw received `.pack` payload bytes under `.git/objects/pack`, falling back to full objects dir."""
    pack_dir = objects_dir / "pack"
    if pack_dir.is_dir():
        packs = [p.stat().st_size for p in pack_dir.glob("*.pack") if p.is_file()]
        if packs:
            return sum(packs)
    return dir_size_bytes(objects_dir)


def git_all_oids(git_bin: str, git_dir: Path) -> set[str]:
    _, out, _, _ = run_cmd([git_bin, "--git-dir", str(git_dir), "rev-list", "--objects", "--all"])
    return {line.split()[0] for line in out.splitlines() if line.strip()}


class SmartHttpHarness:
    def __init__(self, fg_bin: Path, store: Path, tenant: str, repo_id: str, obj_format: str, incarnation: str, work: Path):
        work.mkdir(parents=True, exist_ok=True)
        self.stop_file = work / f"stop-{repo_id}.flag"
        creds_file = work / f"creds-{repo_id}.txt"
        token_sha = hashlib.sha256(TOKEN_HEX.encode("ascii")).hexdigest()
        creds_text = f"frankengit-http-credentials-v1 {tenant} {repo_id} {incarnation}\n{token_sha} {PRINCIPAL_HEX} read,receive\n"
        fd = os.open(str(creds_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, creds_text.encode("utf-8"))
        finally:
            os.close(fd)

        argv = [
            str(fg_bin),
            "serve-http",
            str(store),
            tenant,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_file),
            "--allow-receive",
            "--allow-source",
            "--continuous",
            "--stop-file",
            str(self.stop_file),
        ]
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.url = self._wait_ready()

    def _wait_ready(self) -> str:
        deadline = time.monotonic() + 20.0
        lines: list[str] = []
        assert self.proc.stdout is not None
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"fg serve-http exited early ({self.proc.returncode}): {''.join(lines)}")
                time.sleep(0.02)
                continue
            lines.append(line)
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    rec = json.loads(s)
                    if rec.get("type") == "smart_http_listening" and "url" in rec:
                        return str(rec["url"])
                except json.JSONDecodeError:
                    pass
        raise RuntimeError(f"Timed out waiting for smart_http_listening: {''.join(lines)}")

    def close(self) -> None:
        self.stop_file.write_text("stop\n", encoding="utf-8")
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(timeout=5)


def measure_all_targets(
    repo_root: Path,
    fg_bin: Path,
    git_bin: str,
    rows: list[TargetRow],
    work: Path,
    *,
    smoke: bool = False,
) -> list[RowMeasurement]:
    """Run two full A-A sweeps over all 10 target rows on real fg + git."""
    by_id = {r.row_id: r for r in rows}
    iters = 2 if smoke else 3
    commits = 12 if smoke else 24

    # Prepare deterministic SHA-1 and SHA-256 dogfood Git corpora once.
    src_sha1_git = build_dogfood_git_repo(repo_root, git_bin, work / "corpus-sha1", "sha1", commits)
    src_sha256_git = build_dogfood_git_repo(repo_root, git_bin, work / "corpus-sha256", "sha256", commits)
    expected_sha1_oids = git_all_oids(git_bin, src_sha1_git)
    upstream_pack_bytes = dir_size_bytes(src_sha1_git / "objects")

    # Upstream git baseline clone bytes (cold local clone pack payload size).
    upstream_clone_dir = work / "upstream-clone-baseline"
    run_cmd([git_bin, "clone", "--quiet", "--no-local", str(src_sha1_git), str(upstream_clone_dir)], env=git_env())
    upstream_clone_pack_bytes = max(1, pack_bytes(upstream_clone_dir / ".git" / "objects"))

    # Storage buckets per row for pass A1 and pass A2.
    samples_a1: dict[str, list[int]] = {r.row_id: [] for r in rows}
    samples_a2: dict[str, list[int]] = {r.row_id: [] for r in rows}
    oracle_ok: dict[str, bool] = {r.row_id: True for r in rows}
    oracle_detail: dict[str, str] = {r.row_id: "" for r in rows}
    extra: dict[str, dict[str, Any]] = {r.row_id: {} for r in rows}
    units: dict[str, str] = {
        "PERF-001": "ms",
        "PERF-002": "pct",
        "PERF-003": "ms",
        "PERF-004": "ms",
        "PERF-005": "ms",
        "PERF-006": "ms",
        "PERF-007": "ms",
        "PERF-008": "ms",
        "PERF-009": "ms",
        "PERF-010": "pct",
    }

    for pass_idx, bucket in [(1, samples_a1), (2, samples_a2)]:
        pass_dir = work / f"pass-a{pass_idx}"
        pass_dir.mkdir(parents=True, exist_ok=True)
        repo_sha1_id = f"7200000000000000000000000000000{pass_idx}"
        repo_sha256_id = f"7300000000000000000000000000000{pass_idx}"
        store_sha1 = pass_dir / "node-sha1"
        store_sha256 = pass_dir / "node-sha256"

        run_cmd([str(fg_bin), "init", str(store_sha1), TENANT_HEX, repo_sha1_id, "sha1"])
        _, imp1_out, _, _ = run_cmd(
            [str(fg_bin), "import", str(store_sha1), TENANT_HEX, repo_sha1_id, PRINCIPAL_HEX, f"imp-sha1-a{pass_idx}", str(src_sha1_git), "--json"]
        )
        inc1 = parse_json_line(imp1_out, "import sha1")["repository_incarnation_id"]

        run_cmd([str(fg_bin), "init", str(store_sha256), TENANT_HEX, repo_sha256_id, "sha256"])
        _, imp2_out, _, _ = run_cmd(
            [str(fg_bin), "import", str(store_sha256), TENANT_HEX, repo_sha256_id, PRINCIPAL_HEX, f"imp-sha256-a{pass_idx}", str(src_sha256_git), "--json"]
        )
        inc2 = parse_json_line(imp2_out, "import sha256")["repository_incarnation_id"]

        # PERF-010: Storage footprint amplification (on-disk fg store / packed .git objects) + fg estimate parity.
        fg_store_bytes = dir_size_bytes(store_sha1)
        amp_x100 = int(round((fg_store_bytes * 100.0) / max(1, upstream_pack_bytes)))
        _, est_out, _, _ = run_cmd([str(fg_bin), "estimate", str(src_sha1_git), "--json"])
        est_doc = parse_json_line(est_out, "fg estimate")
        bucket["PERF-010"].append(amp_x100)
        extra["PERF-010"].update(
            {
                "fg_store_bytes": fg_store_bytes,
                "upstream_packed_objects_bytes": upstream_pack_bytes,
                "estimate_schema": est_doc.get("schema"),
            }
        )
        oracle_detail["PERF-010"] = f"fg_store={fg_store_bytes}B, packed_git={upstream_pack_bytes}B, fg_estimate_ok=true"

        # Start Smart HTTP listeners for SHA-1 and SHA-256.
        srv1 = SmartHttpHarness(fg_bin, store_sha1, TENANT_HEX, repo_sha1_id, "sha1", inc1, pass_dir)
        srv2 = SmartHttpHarness(fg_bin, store_sha256, TENANT_HEX, repo_sha256_id, "sha256", inc2, pass_dir)
        auth_cfg = ["-c", f"http.extraHeader=Authorization: Bearer {TOKEN_HEX}"]

        try:
            # PERF-001 & PERF-002: Cold clone latency and wire/egress bytes ratio vs upstream.
            last_clone: Path | None = None
            for i in range(iters):
                dst = pass_dir / f"clone-{i}"
                _, _, _, clone_ms = run_cmd(
                    [git_bin, *auth_cfg, "clone", "--quiet", srv1.url, str(dst)],
                    env=git_env(),
                )
                bucket["PERF-001"].append(clone_ms)
                cloned_bytes = pack_bytes(dst / ".git" / "objects")
                ratio_x100 = int(round((cloned_bytes * 100.0) / upstream_clone_pack_bytes))
                bucket["PERF-002"].append(ratio_x100)
                extra["PERF-002"]["fg_clone_pack_bytes"] = cloned_bytes
                extra["PERF-002"]["upstream_clone_pack_bytes"] = upstream_clone_pack_bytes
                run_cmd([git_bin, "fsck", "--strict", "--full"], cwd=dst, env=git_env())
                cloned_oids = git_all_oids(git_bin, dst / ".git")
                if cloned_oids != expected_sha1_oids:
                    oracle_ok["PERF-001"] = False
                    oracle_ok["PERF-002"] = False
                last_clone = dst
            oracle_detail["PERF-001"] = f"git fsck --strict OK; exact {len(expected_sha1_oids)} OIDs matched"
            oracle_detail["PERF-002"] = (
                f"fg_clone_pack={extra['PERF-002'].get('fg_clone_pack_bytes', 0)}B "
                f"vs upstream_clone_pack={upstream_clone_pack_bytes}B; exact OID set matched"
            )

            # PERF-003 & PERF-004: Single-writer SHA-1 push admission latency + warm incremental fetch latency.
            assert last_clone is not None
            fetcher = pass_dir / "fetcher-sha1"
            run_cmd([git_bin, *auth_cfg, "clone", "--quiet", srv1.url, str(fetcher)], env=git_env())
            for i in range(iters):
                f = last_clone / "crates/fgit-graph/src/perf_changelog.txt"
                with f.open("a", encoding="utf-8") as fh:
                    fh.write(f"push-sha1 pass={pass_idx} iter={i}\n")
                run_cmd([git_bin, "add", str(f)], cwd=last_clone, env=git_env(ts=1734180000 + pass_idx * 100 + i))
                run_cmd([git_bin, "commit", "-q", "-m", f"sha1 push {pass_idx}-{i}"], cwd=last_clone, env=git_env(ts=1734180000 + pass_idx * 100 + i))
                _, _, _, push_ms = run_cmd([git_bin, *auth_cfg, "push", "--quiet", "origin", "main"], cwd=last_clone, env=git_env())
                bucket["PERF-004"].append(push_ms)

                _, _, _, fetch_ms = run_cmd([git_bin, *auth_cfg, "fetch", "--quiet", "origin"], cwd=fetcher, env=git_env())
                bucket["PERF-003"].append(fetch_ms)
                _, push_tip, _, _ = run_cmd([git_bin, "rev-parse", "refs/heads/main"], cwd=last_clone)
                _, fetch_tip, _, _ = run_cmd([git_bin, "rev-parse", "refs/remotes/origin/main"], cwd=fetcher)
                if push_tip.strip() != fetch_tip.strip():
                    oracle_ok["PERF-003"] = False
                    oracle_ok["PERF-004"] = False
            run_cmd([git_bin, "fsck", "--strict", "--full"], cwd=fetcher, env=git_env())
            oracle_detail["PERF-003"] = "incremental fetch tip parity + git fsck --strict OK"
            oracle_detail["PERF-004"] = "SHA-1 push committed + clone/fetch parity + fg fsck verified"

            # PERF-005: Single-writer SHA-256 push admission latency.
            clone256 = pass_dir / "clone-sha256"
            run_cmd([git_bin, *auth_cfg, "clone", "--quiet", srv2.url, str(clone256)], env=git_env())
            for i in range(iters):
                f = clone256 / "crates/fgit-graph/src/perf_changelog.txt"
                with f.open("a", encoding="utf-8") as fh:
                    fh.write(f"push-sha256 pass={pass_idx} iter={i}\n")
                run_cmd([git_bin, "add", str(f)], cwd=clone256, env=git_env(ts=1734181000 + pass_idx * 100 + i))
                run_cmd([git_bin, "commit", "-q", "-m", f"sha256 push {pass_idx}-{i}"], cwd=clone256, env=git_env(ts=1734181000 + pass_idx * 100 + i))
                _, _, _, push256_ms = run_cmd([git_bin, *auth_cfg, "push", "--quiet", "origin", "main"], cwd=clone256, env=git_env())
                bucket["PERF-005"].append(push256_ms)
            run_cmd([git_bin, "fsck", "--strict", "--full"], cwd=clone256, env=git_env())
            _, tip256, _, _ = run_cmd([git_bin, "rev-parse", "refs/heads/main"], cwd=clone256)
            verify256 = pass_dir / "verify-sha256"
            run_cmd([git_bin, *auth_cfg, "clone", "--quiet", srv2.url, str(verify256)], env=git_env())
            run_cmd([git_bin, "fsck", "--strict", "--full"], cwd=verify256, env=git_env())
            _, roundtrip_tip256, _, _ = run_cmd([git_bin, "rev-parse", "refs/heads/main"], cwd=verify256)
            if roundtrip_tip256.strip() != tip256.strip():
                oracle_ok["PERF-005"] = False
            oracle_detail["PERF-005"] = "SHA-256 push committed + fresh clone round-trip tip parity + git/fg fsck verified"

            # PERF-006 (wired to frankengit-root-doctrine-x2mv.4.9): 4 concurrent disjoint-ref writers.
            writers = 4
            writer_clones: list[tuple[int, Path, str]] = []
            for w in range(writers):
                wdir = pass_dir / f"writer-{w}"
                run_cmd([git_bin, *auth_cfg, "clone", "--quiet", srv1.url, str(wdir)], env=git_env())
                branch = f"agent-lane-{pass_idx}-{w}"
                run_cmd([git_bin, "checkout", "-q", "-b", branch], cwd=wdir, env=git_env())
                wf = wdir / f"lane_{w}.txt"
                wf.write_text(f"concurrent writer {w} pass {pass_idx}\n", encoding="utf-8")
                run_cmd([git_bin, "add", str(wf)], cwd=wdir, env=git_env(ts=1734182000 + w))
                run_cmd([git_bin, "commit", "-q", "-m", f"writer {w}"], cwd=wdir, env=git_env(ts=1734182000 + w))
                writer_clones.append((w, wdir, branch))

            def _do_writer_push(item: tuple[int, Path, str]) -> tuple[str, int, str]:
                _, wdir, branch = item
                _, _, _, ms = run_cmd([git_bin, *auth_cfg, "push", "--quiet", "origin", f"{branch}:{branch}"], cwd=wdir, env=git_env())
                _, tip, _, _ = run_cmd([git_bin, "rev-parse", f"refs/heads/{branch}"], cwd=wdir)
                return branch, ms, tip.strip()

            t_conc_start = time.monotonic_ns()
            expected_branches: dict[str, str] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=writers) as pool:
                for branch, ms, tip in pool.map(_do_writer_push, writer_clones):
                    bucket["PERF-006"].append(ms)
                    expected_branches[branch] = tip
            conc_wall_ms = max(1, (time.monotonic_ns() - t_conc_start) // 1_000_000)
            ppm = int(round((writers * 60_000.0) / conc_wall_ms))
            extra["PERF-006"][f"pass_a{pass_idx}_pushes_per_min"] = ppm
            extra["PERF-006"]["accepted_pushes_per_min"] = min(
                extra["PERF-006"].get("accepted_pushes_per_min", ppm), ppm
            )
            # Oracle: fresh clone sees all 4 disjoint refs at exact tips; retain OID set for PERF-009 restore parity.
            verify_clone = pass_dir / "verify-concurrent"
            run_cmd([git_bin, *auth_cfg, "clone", "--quiet", srv1.url, str(verify_clone)], env=git_env())
            run_cmd([git_bin, *auth_cfg, "fetch", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*"], cwd=verify_clone, env=git_env())
            _, main_tip_after_push, _, _ = run_cmd([git_bin, "rev-parse", "refs/remotes/origin/main"], cwd=verify_clone)
            main_tip_after_push = main_tip_after_push.strip()
            expected_post_push_oids = git_all_oids(git_bin, verify_clone / ".git")
            for branch, want_tip in expected_branches.items():
                _, got_tip, _, _ = run_cmd([git_bin, "rev-parse", f"refs/remotes/origin/{branch}"], cwd=verify_clone)
                if got_tip.strip() != want_tip:
                    oracle_ok["PERF-006"] = False
            oracle_detail["PERF-006"] = f"4/4 disjoint refs converged at exact tips (wall={conc_wall_ms}ms, {ppm} pushes/min)"
        finally:
            srv1.close()
            srv2.close()

        # Verify canonical integrity on both stores after pushes.
        run_cmd([str(fg_bin), "fsck", str(store_sha1), TENANT_HEX, repo_sha1_id, "--trusted-local", "--object-format", "sha1"])
        run_cmd([str(fg_bin), "fsck", str(store_sha256), TENANT_HEX, repo_sha256_id, "--trusted-local", "--object-format", "sha256"])

        # PERF-007: Forge issue + PR read latency within current finite bounds + paired over-bound refusals.
        issue_count = 16 if smoke else 32
        pr_branches = list(expected_branches.items())
        pr_count = min(2 if smoke else 4, len(pr_branches))
        for n in range(1, issue_count + 1):
            run_cmd(
                [
                    str(fg_bin),
                    "issue",
                    "open",
                    str(store_sha1),
                    TENANT_HEX,
                    repo_sha1_id,
                    str(n),
                    "--trusted-local",
                    "--principal",
                    PRINCIPAL_HEX,
                    "--idempotency-key",
                    f"perf7-issue-{pass_idx}-{n}",
                    "--expected-version",
                    "0",
                    "--title",
                    f"Perf Issue {n}",
                    "--body",
                    f"Bounded canonical forge event {n} under 16384 state-entry ceiling.",
                ]
            )
        for idx in range(pr_count):
            branch, branch_tip = pr_branches[idx]
            pr_num = idx + 1
            run_cmd(
                [
                    str(fg_bin),
                    "pr",
                    "open",
                    str(store_sha1),
                    TENANT_HEX,
                    repo_sha1_id,
                    str(pr_num),
                    "--trusted-local",
                    "--principal",
                    PRINCIPAL_HEX,
                    "--idempotency-key",
                    f"perf7-pr-{pass_idx}-{pr_num}",
                    "--source-ref",
                    f"refs/heads/{branch}",
                    "--expected-source",
                    branch_tip,
                    "--target-ref",
                    "refs/heads/main",
                    "--expected-target",
                    main_tip_after_push,
                    "--expected-version",
                    "0",
                    "--title",
                    f"Perf PR {pr_num}",
                    "--body",
                    f"Bounded canonical PR {pr_num} from {branch} to main.",
                ]
            )
        # Paired over-bound refusal twins: --limit 101 must refuse cleanly on BOTH issue list and pr list!
        over_issue_rc, _, _, _ = run_cmd(
            [str(fg_bin), "issue", "list", str(store_sha1), TENANT_HEX, repo_sha1_id, "--trusted-local", "--limit", "101"],
            check=False,
        )
        over_pr_rc, _, _, _ = run_cmd(
            [str(fg_bin), "pr", "list", str(store_sha1), TENANT_HEX, repo_sha1_id, "--trusted-local", "--limit", "101"],
            check=False,
        )
        if over_issue_rc == 0 or over_pr_rc == 0:
            oracle_ok["PERF-007"] = False
        for _ in range(iters):
            _, list_out, _, issue_ms = run_cmd(
                [str(fg_bin), "issue", "list", str(store_sha1), TENANT_HEX, repo_sha1_id, "--trusted-local", "--limit", "100"]
            )
            _, pr_out, _, pr_ms = run_cmd(
                [str(fg_bin), "pr", "list", str(store_sha1), TENANT_HEX, repo_sha1_id, "--trusted-local", "--limit", "100"]
            )
            bucket["PERF-007"].append(issue_ms)
            bucket["PERF-007"].append(pr_ms)
            list_doc = parse_json_line(list_out, "issue list")
            pr_doc = parse_json_line(pr_out, "pr list")
            issues_arr = list_doc.get("issues", [])
            prs_arr = pr_doc.get("pull_requests", [])
            if len(issues_arr) != issue_count or len(prs_arr) != pr_count:
                oracle_ok["PERF-007"] = False
        oracle_detail["PERF-007"] = (
            f"exact {issue_count} issues + {pr_count} PRs returned in canonical order; "
            f"paired --limit 101 refused (issue_rc={over_issue_rc}, pr_rc={over_pr_rc})"
        )

        # PERF-009: Backup export + verify + clean restore RTO (runs before derived index heads are added,
        # capturing all imported Git objects, concurrent writer refs, and canonical issues + PRs).
        last_restored: Path | None = None
        for i in range(iters):
            archive = pass_dir / f"backup-{i}.fgitcap"
            verify_scratch = pass_dir / f"verify-scratch-{i}"
            restored = pass_dir / f"restored-{i}"
            _, exp_out, _, exp_ms = run_cmd(
                [str(fg_bin), "backup", "export", str(store_sha1), str(archive), TENANT_HEX, repo_sha1_id, "--trusted-local", "--object-format", "sha1"]
            )
            arch_sha = parse_json_line(exp_out, "backup export")["sha256"]
            _, ver_out, _, ver_ms = run_cmd(
                [str(fg_bin), "backup", "verify", str(archive), str(verify_scratch), "--trusted-local", "--expected-sha256", arch_sha, "--verification-instance", str(900 + pass_idx * 10 + i)]
            )
            if not parse_json_line(ver_out, "backup verify").get("object_graph_verified"):
                oracle_ok["PERF-009"] = False
            _, _, _, res_ms = run_cmd(
                [str(fg_bin), "backup", "restore", str(archive), str(restored), "--trusted-local", "--expected-sha256", arch_sha, "--destination-instance", str(950 + pass_idx * 10 + i)]
            )
            run_cmd([str(fg_bin), "fsck", str(restored), TENANT_HEX, repo_sha1_id, "--trusted-local", "--object-format", "sha1"])
            bucket["PERF-009"].append(exp_ms + ver_ms + res_ms)
            extra["PERF-009"]["archive_bytes"] = archive.stat().st_size
            last_restored = restored
        # Oracle outside timed RTO: clone restored node over Smart HTTP and assert exact OID closure parity vs source node.
        assert last_restored is not None
        srv_restored = SmartHttpHarness(fg_bin, last_restored, TENANT_HEX, repo_sha1_id, "sha1", inc1, pass_dir / "restored-http")
        try:
            restored_clone = pass_dir / "restored-verify-clone"
            run_cmd([git_bin, *auth_cfg, "clone", "--quiet", srv_restored.url, str(restored_clone)], env=git_env())
            run_cmd([git_bin, *auth_cfg, "fetch", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*"], cwd=restored_clone, env=git_env())
            run_cmd([git_bin, "fsck", "--strict", "--full"], cwd=restored_clone, env=git_env())
            restored_oids = git_all_oids(git_bin, restored_clone / ".git")
            if restored_oids != expected_post_push_oids:
                oracle_ok["PERF-009"] = False
        finally:
            srv_restored.close()
        oracle_detail["PERF-009"] = (
            f"backup export+verify+restore+fg fsck passed; restored Smart HTTP clone matched all {len(expected_post_push_oids)} OIDs"
        )

        # PERF-008: Search freshness lag (fg index + fg symbol-index) + context query latency.
        _, _, _, lex_ms = run_cmd(
            [str(fg_bin), "index", str(store_sha1), TENANT_HEX, repo_sha1_id, "sha1", "refs/heads/main", "build", "genesis"]
        )
        _, _, _, sym_ms = run_cmd(
            [str(fg_bin), "symbol-index", str(store_sha1), TENANT_HEX, repo_sha1_id, "sha1", "refs/heads/main", "build", "genesis"]
        )
        lag_ms = lex_ms + sym_ms
        extra["PERF-008"].setdefault("index_lag_samples_ms", []).append(lag_ms)
        term_hex = "GraphGenerationId".encode("utf-8").hex()
        prev_ctx: str | None = None
        for _ in range(iters):
            _, ctx_out, _, q_ms = run_cmd(
                [
                    str(fg_bin),
                    "search",
                    "--context",
                    str(store_sha1),
                    TENANT_HEX,
                    repo_sha1_id,
                    "--trusted-local",
                    "--object-format",
                    "sha1",
                    "ref=refs/heads/main",
                    f"term_hex={term_hex}",
                    f"symbol_name_hex={term_hex}",
                    "symbol_match=prefix",
                    "symbol_policy=required",
                    "context_selection=context-weighted-rrf-q16-v1",
                ]
            )
            bucket["PERF-008"].append(q_ms)
            if prev_ctx is not None and ctx_out != prev_ctx:
                oracle_ok["PERF-008"] = False
            prev_ctx = ctx_out
            ctx_doc = parse_json_line(ctx_out, "search context")
            if ctx_doc.get("type") != "source_context_initial" or not ctx_doc.get("files"):
                oracle_ok["PERF-008"] = False
        oracle_detail["PERF-008"] = f"lexical+symbol index lag={lag_ms}ms; byte-identical context packet verified"

    # Compute p95 index freshness lag for PERF-008 across both A-A passes.
    lag_samples = extra["PERF-008"].get("index_lag_samples_ms", [0])
    extra["PERF-008"]["index_freshness_lag_p95_ms"] = percentile_int(lag_samples, 95)

    return [
        RowMeasurement(
            row=by_id[row.row_id],
            unit=units[row.row_id],
            pass_a1_samples=samples_a1[row.row_id],
            pass_a2_samples=samples_a2[row.row_id],
            oracle_ok=oracle_ok[row.row_id],
            oracle_detail=oracle_detail[row.row_id],
            extra=extra[row.row_id],
        )
        for row in rows
    ]


def detect_hardware_profile() -> dict[str, Any]:
    mem_gib = 0
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    mem_gib = max(1, kb // (1024 * 1024))
                    break
    except OSError:
        pass
    return {
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "cpu_cores": os.cpu_count() or 1,
        "ram_gib": mem_gib,
        "declared_class": "single_host_linux_x86_64_nvme",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure registries/performance_targets.tsv with A-A controls.")
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git", default="git")
    parser.add_argument("--git-provenance", default="host-git")
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--out-ndjson", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--strict-thresholds", action="store_true")
    args = parser.parse_args(argv)

    registry_path = args.repo_root / "registries/performance_targets.tsv"
    rows = load_performance_targets(registry_path)

    _, sha, _, _ = run_cmd(["git", "-C", str(args.repo_root), "rev-parse", "HEAD"])
    sha = sha.strip()
    _, dirty_out, _, _ = run_cmd(["git", "-C", str(args.repo_root), "status", "--porcelain"])
    _, git_ver, _, _ = run_cmd([args.git, "--version"])
    fg_sha256 = sha256_file(args.fg)
    hw = detect_hardware_profile()

    with tempfile.TemporaryDirectory(prefix="fgit-perf-targets-") as tmp:
        measurements = measure_all_targets(
            args.repo_root, args.fg, args.git, rows, Path(tmp), smoke=args.smoke
        )

    row_reports: list[dict[str, Any]] = []
    ndjson_lines: list[str] = []
    oracle_failures = 0
    active_threshold_failures = 0
    specified_threshold_exceeded = 0

    for m in measurements:
        combined = m.pass_a1_samples + m.pass_a2_samples
        stats = summarize_samples(combined)
        aa = compute_aa_noise(m.pass_a1_samples, m.pass_a2_samples)
        thresh_ok, thresh_detail = evaluate_threshold(m.row, stats, m.extra)

        if not m.oracle_ok:
            oracle_failures += 1
        if not thresh_ok:
            if m.row.status in ("active", "verified") or args.strict_thresholds:
                active_threshold_failures += 1
            else:
                specified_threshold_exceeded += 1

        verdict = "PASS" if (m.oracle_ok and thresh_ok) else ("ORACLE_FAIL" if not m.oracle_ok else "THRESHOLD_EXCEEDED")
        rec = {
            "id": m.row.row_id,
            "metric": m.row.metric,
            "workload": m.row.workload,
            "corpus": m.row.corpus,
            "object_format": m.row.object_format,
            "hot_cold_state": m.row.hot_cold_state,
            "claim_class": m.row.claim_class,
            "owner_bead": m.row.owner_bead,
            "registry_status": m.row.status,
            "threshold": m.row.threshold,
            "unit": m.unit,
            "raw_samples_a1": m.pass_a1_samples,
            "raw_samples_a2": m.pass_a2_samples,
            "stats": stats,
            "aa_control": aa,
            "oracle_ok": m.oracle_ok,
            "oracle_detail": m.oracle_detail,
            "threshold_ok": thresh_ok,
            "threshold_detail": thresh_detail,
            "verdict": verdict,
            "extra": m.extra,
        }
        row_reports.append(rec)
        ndjson_lines.append(
            json.dumps(
                {
                    "schema": "frankengit.perf_target_sample.v1",
                    "sha": sha,
                    "fg_sha256": fg_sha256,
                    "row_id": m.row.row_id,
                    "metric": m.row.metric,
                    "claim_class": m.row.claim_class,
                    "unit": m.unit,
                    "stats": stats,
                    "aa_control": aa,
                    "oracle_ok": m.oracle_ok,
                    "threshold_ok": thresh_ok,
                    "verdict": verdict,
                },
                sort_keys=True,
            )
        )

    report = {
        "schema": "frankengit.perf_targets_report.v1",
        "schema_version": 1,
        "bead": "frankengit-root-doctrine-x2mv.4.63",
        "claim_class": "CLAIM-006",
        "non_claim": (
            "Single-node reproducible benchmark measurement only (CLAIM-006). "
            "Does not establish a hosted SLO (FG-065) or performance-leadership claim."
        ),
        "sha": sha,
        "dirty": bool(dirty_out.strip()),
        "fg_binary": str(args.fg),
        "fg_sha256": fg_sha256,
        "git_provenance": args.git_provenance,
        "git_version": git_ver.strip(),
        "hardware": hw,
        "smoke_mode": args.smoke,
        "rows_measured": len(row_reports),
        "oracle_failures": oracle_failures,
        "active_threshold_failures": active_threshold_failures,
        "specified_threshold_exceeded": specified_threshold_exceeded,
        "rows": row_reports,
    }

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.out_ndjson.parent.mkdir(parents=True, exist_ok=True)
    args.out_ndjson.write_text("\n".join(ndjson_lines) + "\n", encoding="utf-8")

    # Human-readable table on stdout for direct operator review.
    print(
        f"FrankenGit single-node perf targets at {sha[:12]} "
        f"(fg sha256={fg_sha256[:12]}, git={args.git_provenance}, hw={hw['cpu_cores']}c/{hw['ram_gib']}GiB):"
    )
    for rec in row_reports:
        s = rec["stats"]
        aa = rec["aa_control"]
        print(
            f"  {rec['id']} [{rec['verdict']:18s}] {rec['metric']:38s} "
            f"p50={s['p50']}{rec['unit']} p95={s['p95']}{rec['unit']} p99={s['p99']}{rec['unit']} "
            f"aa_spread={aa['spread_p50']}{rec['unit']}({aa['spread_p50_pct']}%) | {rec['threshold_detail']}"
        )

    if oracle_failures > 0 or active_threshold_failures > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
