#!/usr/bin/env python3
"""Single-node performance and unit-economics benchmark lane (DoD 17, Plan §48).

Reads `registries/performance_targets.tsv` directly as its single source of
truth and measures EVERY registered row (`PERF-001`..`PERF-010`) against a
real prebuilt `fg` binary and pinned, sandboxed `git` oracle, with an A-A control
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
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any

import perf_transport as transport

# Use the existing closed storage map for this checkout's amplification ladder.
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "bench"))
try:
    import amplification_ladder as ladder
finally:
    sys.path.pop(0)

Sample = int | Fraction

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

REGISTRY = "registries/performance_targets.tsv"
WRITERS = 4


@dataclass(frozen=True)
class CorpusSize:
    commits: int
    issues: int
    pull_requests: int


FULL = CorpusSize(24, 32, 4)
SMOKE = CorpusSize(12, 16, 2)


@dataclass(frozen=True)
class Workload:
    """What the runner actually executes. Bounds and percentiles come from the registry."""
    metric: str
    workload: str
    hot_cold_state: str
    unit: str = "ms"
    object_format: str = "sha1"
    corpus_template: str = "dogfood_fgit_graph_{size.commits}commits_{fmt}"

    def corpus(self, size: CorpusSize) -> str:
        return self.corpus_template.format(size=size, fmt=self.object_format)


WORKLOADS = {
    "PERF-001": Workload("clone_latency_ms", "stock_git_clone_over_smart_http", "cold"),
    "PERF-002": Workload("clone_bytes_ratio_x100", "stock_git_clone_egress_bytes_vs_upstream", "cold", "pct"),
    "PERF-003": Workload("fetch_incremental_latency_ms", "stock_git_fetch_1commit_over_smart_http", "warm"),
    "PERF-004": Workload("push_admission_latency_ms_sha1", "stock_git_push_single_commit_smart_http", "warm"),
    "PERF-005": Workload("push_admission_latency_ms_sha256", "stock_git_push_single_commit_smart_http", "warm",
                         object_format="sha256"),
    "PERF-006": Workload("concurrent_writer_throughput_and_p99",
                         f"{WRITERS}_concurrent_disjoint_ref_pushes_smart_http", "warm"),
    "PERF-007": Workload(
        "forge_pr_issue_read_latency_ms", "canonical_issue_pr_page_read_near_finite_bound_plus_overbound_refusal",
        "warm", corpus_template="synthetic_forge_{size.issues}_issues_{size.pull_requests}_prs_bounded_under_16384_state_entries",
    ),
    "PERF-008": Workload("search_latency_and_freshness_lag_ms",
                         "lexical_and_symbol_index_build_plus_search_context_packet", "warm",
                         corpus_template="dogfood_fgit_graph_src_rust_corpus"),
    "PERF-009": Workload("backup_restore_rto_ms", "fg_backup_export_verify_and_clean_node_restore", "cold"),
    "PERF-010": Workload("storage_footprint_amplification_x100",
                         "stored_bytes_over_packed_git_bytes_via_fg_import_and_estimate", "cold", "pct"),
}

TENANT_HEX = "70707070707070707070707070707070"
PRINCIPAL_HEX = "71717171717171717171717171717171"
TOKEN_HEX = os.urandom(32).hex()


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
    pass_a1_samples: list[Sample]
    pass_a2_samples: list[Sample]
    oracle_ok: bool
    oracle_detail: str
    extra: dict[str, Any] = field(default_factory=dict)


def load_performance_targets(tsv_path: Path, *, expected_sha256: str | None = None) -> list[TargetRow]:
    """Parse registries/performance_targets.tsv strictly."""
    data = tsv_path.read_bytes()
    if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
        raise transport.Incomplete("target registry differs from recorded digest")
    lines = data.decode("utf-8").splitlines()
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
    if seen_ids != WORKLOADS.keys():
        raise transport.Incomplete("target registry differs from implemented workloads")
    for row in rows:
        actual = WORKLOADS[row.row_id]
        expected = dict(metric=actual.metric, workload=actual.workload, corpus=actual.corpus(FULL),
                        object_format=actual.object_format, hot_cold_state=actual.hot_cold_state,
                        owning_suite="scripts/e2e/suites/benchmark/perf_targets.sh", claim_class="CLAIM-006")
        for name, value in expected.items():
            if getattr(row, name) != value:
                raise transport.Incomplete(f"{row.row_id}: {name} differs from the implemented benchmark")
        if row.status not in ("specified", "active", "verified"):
            raise transport.Incomplete(f"{row.row_id}: unsupported target status")
    return rows


def byte_percent(observed: int, reference: int) -> Fraction:
    """Keep byte counts exact through sorting and comparison, including ties."""
    if any(type(n) is not int or not 0 < n < 1 << 64 for n in (observed, reference)):
        raise transport.Incomplete("missing or out-of-range byte measurement")
    return Fraction(100 * observed, reference)


def writer_rate(pushes: int, elapsed_ns: int) -> int:
    """Floor against the integer minimum without rounding up a slower run."""
    if any(type(n) is not int or n <= 0 for n in (pushes, elapsed_ns)):
        raise transport.Incomplete("invalid writer count or elapsed time")
    return pushes * 60_000_000_000 // elapsed_ns


def paired_upload_percent(observation: dict) -> Fraction:
    served = observation["fg"]
    matched = observation["upstream_same_requests"]
    fields = ("method", "protocol", "request_encoding", "request_bytes", "request_sha256")

    def sequence(sample):
        return [tuple(request[key] for key in fields) for request in sample["requests_detail"]]

    if not served["requests_detail"] or sequence(served) != sequence(matched):
        raise transport.Incomplete("upload-pack replay changed the measured requests")
    return byte_percent(served["http_bytes"], matched["http_bytes"])


def json_percent(value: Fraction) -> float:
    # Numeric JSON fields are for display. Each ratio also carries its original
    # byte counts, so a reader can reproduce decisions beyond float precision.
    if not isinstance(value, Fraction):
        raise TypeError(f"unsupported benchmark value {type(value).__name__}")
    return float(value)


def percentile_int(samples: list[Sample], pct: int) -> Sample:
    """Return the observed sample at the nearest rank without interpolation."""
    if not samples:
        raise ValueError("percentile requires at least one sample")
    ordered = sorted(samples)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return ordered[min(rank - 1, len(ordered) - 1)]


def summarize_samples(samples: list[Sample]) -> dict[str, Sample]:
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "min": ordered[0],
        "p50": percentile_int(ordered, 50),
        "p95": percentile_int(ordered, 95),
        "p99": percentile_int(ordered, 99),
        "max": ordered[-1],
    }


def compute_aa_noise(pass_a1: list[Sample], pass_a2: list[Sample]) -> dict[str, Any]:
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


def evaluate_threshold(row: TargetRow, combined_stats: dict[str, Sample], extra: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate a row's declarative TSV threshold string against measured stats.

    Supports:
    - Single upper bound: `<= N ms` or `<= N pct`
    - Single lower bound: `>= N <unit>`
    - Compound PERF-006: `>= T pushes/min and p99 <= L ms`
    - Compound PERF-008: `<= I ms index lag and <= Q ms query`
    """
    spec = row.threshold.strip()
    stat_key = row.percentile
    if stat_key not in ("p50", "p95", "p99") or stat_key not in combined_stats:
        raise transport.Incomplete(f"{row.row_id}: requested percentile is unavailable")

    # Compound PERF-006: throughput + p99 latency
    m_writer = re.fullmatch(r">=\s*(\d+)\s+pushes/min\s+and\s+p99\s*<=\s*(\d+)\s+ms", spec)
    if row.row_id in WORKLOADS and (row.row_id == "PERF-006") != bool(m_writer):
        raise transport.Incomplete(f"{row.row_id}: writer threshold differs from measured workload")
    if m_writer:
        if stat_key != "p99" or "accepted_pushes_per_min" not in extra:
            raise transport.Incomplete(f"{row.row_id}: missing writer throughput or p99")
        min_ppm = int(m_writer.group(1))
        max_p99 = int(m_writer.group(2))
        obs_ppm = extra["accepted_pushes_per_min"]
        obs_p99 = combined_stats["p99"]
        ok = (obs_ppm >= min_ppm) and (obs_p99 <= max_p99)
        detail = f"observed {obs_ppm} pushes/min (min {min_ppm}) and p99={obs_p99} ms (max {max_p99} ms)"
        return ok, detail

    # Compound PERF-008: index freshness lag + query latency
    m_search = re.fullmatch(r"<=\s*(\d+)\s+ms\s+index\s+lag\s+and\s*<=\s*(\d+)\s+ms\s+query", spec)
    if row.row_id in WORKLOADS and (row.row_id == "PERF-008") != bool(m_search):
        raise transport.Incomplete(f"{row.row_id}: search threshold differs from measured workload")
    if m_search:
        if stat_key != "p95" or "index_freshness_lag_p95_ms" not in extra:
            raise transport.Incomplete(f"{row.row_id}: missing index lag or p95")
        max_lag = int(m_search.group(1))
        max_query = int(m_search.group(2))
        obs_lag = extra["index_freshness_lag_p95_ms"]
        obs_query = combined_stats["p95"]
        ok = (obs_lag <= max_lag) and (obs_query <= max_query)
        detail = f"observed index_lag_p95={obs_lag} ms (max {max_lag} ms) and query_p95={obs_query} ms (max {max_query} ms)"
        return ok, detail

    # Single comparator bound: <= N unit | >= N unit
    m_single = re.fullmatch(r"(<=|>=|=)\s*(\d+)\s+(\S+)", spec)
    if not m_single:
        raise ValueError(f"Row {row.row_id}: unsupported threshold syntax {spec!r}")
    op, bound_str, unit = m_single.group(1), m_single.group(2), m_single.group(3)
    if row.row_id in WORKLOADS and unit != WORKLOADS[row.row_id].unit:
        raise transport.Incomplete(f"{row.row_id}: threshold unit differs from measured unit")
    bound = int(bound_str)
    observed = combined_stats[stat_key]
    if op == "<=":
        ok = observed <= bound
    elif op == ">=":
        ok = observed >= bound
    else:
        ok = observed == bound
    return ok, f"observed {stat_key}={observed} {unit} vs target {op} {bound} {unit}"


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
    check: bool = True,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic_ns()
    proc = transport.capture(argv, cwd=cwd, env=env, timeout=timeout)
    proc.stdout = proc.stdout.decode()
    proc.stderr = proc.stderr.decode()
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
    return {
        "GIT_AUTHOR_NAME": author.split("<")[0].strip(),
        "GIT_AUTHOR_EMAIL": author.split("<")[1].rstrip(">").strip(),
        "GIT_COMMITTER_NAME": author.split("<")[0].strip(),
        "GIT_COMMITTER_EMAIL": author.split("<")[1].rstrip(">").strip(),
        "GIT_AUTHOR_DATE": f"{ts} +0000",
        "GIT_COMMITTER_DATE": f"{ts} +0000",
        "GIT_TERMINAL_PROMPT": "0",
    }


CORPUS_FILES = [
    "crates/fgit-graph/src/lib.rs",
    "crates/fgit-graph/src/generation.rs",
    "crates/fgit-graph/src/algorithms.rs",
    "crates/fgit-graph/src/architecture.rs",
    "crates/fgit-graph/src/refinement.rs",
    "crates/fgit-graph/src/temporal.rs",
    "crates/fgit-graph/src/lexical.rs",
]
MAX_CORPUS_FILE_BYTES = 1 << 20
Corpus = tuple[tuple[str, bytes], ...]


INPUT_FILES = [
    *CORPUS_FILES, "Cargo.lock", "rust-toolchain.toml", REGISTRY,
    "scripts/bench/amplification_ladder.py",
    "scripts/e2e/oracle/oracle.sh", "scripts/e2e/oracle/pins.tsv",
    "scripts/e2e/suites/benchmark/perf_targets.py",
    "scripts/e2e/suites/benchmark/perf_transport.py",
    "scripts/e2e/suites/benchmark/perf_targets.sh",
    "scripts/e2e/suites/benchmark/runner.sh",
]


def input_digests(repo: Path) -> dict[str, str]:
    return {p: transport.digest(repo / p) for p in INPUT_FILES}


def check_driver_inputs(inputs: dict[str, str]) -> None:
    """A supplied corpus root must describe the code loaded by this process."""
    scripts = Path(__file__).resolve().parents[3]
    for name, path in (
        ("scripts/e2e/suites/benchmark/perf_targets.py", Path(__file__)),
        ("scripts/e2e/suites/benchmark/perf_transport.py", Path(transport.__file__)),
        ("scripts/bench/amplification_ladder.py", Path(ladder.__file__)),
        ("scripts/e2e/oracle/oracle.sh", scripts / "e2e/oracle/oracle.sh"),
    ):
        if inputs.get(name) != transport.digest(path):
            raise transport.Incomplete(f"recorded driver differs from running code: {name}")


def capture_corpus(repo: Path, inputs: dict[str, str]) -> Corpus:
    """Freeze the seven inputs shared by both hash formats against the report."""
    files = []
    for name in CORPUS_FILES:
        with (repo / name).open("rb") as source:
            data = source.read(MAX_CORPUS_FILE_BYTES + 1)
        if len(data) > MAX_CORPUS_FILE_BYTES:
            raise transport.Incomplete(f"corpus input too large: {name}")
        if hashlib.sha256(data).hexdigest() != inputs.get(name):
            raise transport.Incomplete(f"corpus input differs from recorded digest: {name}")
        files.append((name, data))
    return tuple(files)


def seed_corpus(corpus: Corpus, dst: Path) -> None:
    for name, data in corpus:
        out = dst / name
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("xb") as target:
            target.write(data)
        # Git records the executable bit. Host checkout permissions are not inputs.
        out.chmod(0o644)


def measured_store(store: Path) -> dict:
    """Sum one audited allocation snapshot, with the transport counter limits."""
    try:
        parts = ladder.measure_stable_storage_root(store)
    except ladder.UnknownStoragePathError as error:
        raise transport.Incomplete("unclassified storage component") from error
    except ladder.LadderError as error:
        raise transport.Incomplete(f"cannot reconcile closed storage: {error}") from error
    components = {
        name: dict(logical_bytes=part.apparent_bytes, allocated_bytes=part.allocated_bytes,
                   regular_inodes=part.file_count)
        for name, part in parts.items()
    }
    totals = dict(logical_bytes=0, allocated_bytes=0, regular_inodes=0)
    for part in components.values():
        for key, amount in part.items():
            totals[key] = transport.checked_add(totals[key], amount)
    if not totals["logical_bytes"]:
        raise transport.Incomplete("empty storage measurement")
    return dict(totals, components=components)


def allocation_changed(first: dict, later: dict) -> bool:
    """Compare closed snapshots. Writeback can change st_blocks without a write here."""
    def logical(snapshot):
        return snapshot["logical_bytes"], snapshot["regular_inodes"]

    def components(snapshot):
        return {name: logical(part) for name, part in snapshot.get("components", {}).items()}

    if logical(first) != logical(later) or components(first) != components(later):
        raise transport.Incomplete("closed storage logical footprint changed before first open")
    return first != later


def check_baseline_files(objects: Path) -> None:
    """The pinned SHA-1 repack produces one pack and its Git metadata.

    cat-file lists each OID once, even if it is also stored loose. Unrelated
    files would inflate the denominator without changing the object inventory.
    """
    paths = {path.relative_to(objects).as_posix() for path in transport.walk_files(objects)}
    packs = [p for p in paths if re.fullmatch(r"pack/pack-[0-9a-f]{40}\.pack", p)]
    if len(packs) != 1:
        raise transport.Incomplete("expected a single packed Git baseline")
    stem = packs[0].removesuffix(".pack")
    required = {packs[0], stem + ".idx"}
    allowed = required | {stem + ".rev", "info/packs", "info/commit-graph"}
    if not required <= paths <= allowed:
        raise transport.Incomplete("unexpected files in packed Git closure")


def packed_payload_bytes(listing: str, reachable: set[str]) -> int:
    """Count expanded Git bodies, including a check for unreachable baseline objects."""
    remaining = reachable.copy()
    total = 0
    for line in listing.splitlines():
        oid, _, size = line.partition(" ")
        if oid not in remaining or not re.fullmatch(r"[0-9]{1,20}", size):
            raise transport.Incomplete("packed Git objects differ from the reachable closure")
        remaining.remove(oid)
        total = transport.checked_add(total, int(size))
    if remaining or not total:
        raise transport.Incomplete("incomplete packed Git closure")
    return total


def check_import_integrity(receipt: dict, repo_id: str, objects: int, payload: int, *,
                           refs: int = 1) -> None:
    """Check the authority-selected import before the writers extend its history."""
    check_fsck(receipt, "import", repo_id, objects, payload, refs)


def check_receipt(receipt: dict, stage: str, **expected: Any) -> None:
    for key, value in expected.items():
        actual = receipt.get(key)
        if type(actual) is not type(value) or actual != value:
            raise transport.Incomplete(f"{stage} integrity check failed: {key}")


def check_fsck(receipt: dict, stage: str, repo_id: str, objects: int, payload: int, refs: int, *,
               object_format: str = "sha1") -> None:
    check_receipt(receipt, stage, type="repository_fsck", schema_version=1, scope="authority_selected_objects",
                  tenant_id=TENANT_HEX, repository_id=repo_id, object_format=object_format,
                  objects_verified=objects, payload_bytes_verified=payload, references_checked=refs,
                  complete=True, object_graph_verified=True, head_revalidated=True,
                  repository_changed=False, node_closed=True)


def check_restore_receipts(exported: dict, verified: dict, restored: dict, audit: dict, *,
                           repo_id: str, incarnation: str, archive_sha: str, archive_bytes: int,
                           objects: int, refs: int, verify_instance: int, restore_instance: int,
                           object_format: str = "sha1") -> None:
    """Bind all four commands to this archive and its clean destination."""
    generation, payload = exported.get("head_generation"), exported.get("payload_bytes")
    if any(type(n) is not int or n <= 0 for n in (generation, payload)):
        raise transport.Incomplete("restore export lacks a positive generation or payload size")
    common = dict(schema_version=1, tenant_id=TENANT_HEX, repository_id=repo_id, incarnation_id=incarnation,
                  object_format=object_format, scope="authority_and_selected_git_objects", sha256=archive_sha,
                  head_generation=generation, objects=objects, references=refs, payload_bytes=payload,
                  complete=True, object_graph_verified=True, original_payload_commitments_verified=True,
                  node_closed=True)
    check_receipt(exported, "restore export", **common, type="repository_source_backup_export",
                  bytes=archive_bytes, source_head_revalidated=True)
    check_receipt(verified, "restore verification", **common, type="repository_source_backup_verify",
                  archive_bytes=archive_bytes, verification_instance=verify_instance, scratch_removed=True,
                  authority_import_verified=True, destination_authority_published=False)
    check_receipt(restored, "restore", **common, type="repository_source_backup_restore",
                  archive_bytes=archive_bytes, destination_instance=restore_instance,
                  reopened_and_verified=True, already_published=False, routing_published=False)
    check_fsck(audit, "restored node", repo_id, objects, payload, refs, object_format=object_format)
    check_receipt(audit, "restored node", authority_generation=generation)


def storage_prediction(estimate: dict, objects: int, packed: int, commits: int, payload: int) -> dict:
    try:
        return ladder.storage_prediction(estimate, objects, packed, commits, payload)
    except ladder.LadderError as error:
        raise transport.Incomplete(str(error)) from error


CORPUS_BASE_TAG = "v0-base"
MAX_ORACLE_DISCREPANCIES = 16
MAX_DISCREPANCY_CHARS = 240


def bound_discrepancies(errors: list[str]) -> list[str]:
    """Return a bounded, redacted list of oracle discrepancies."""
    cleaned: list[str] = []
    for err in errors:
        text = str(err).replace(TOKEN_HEX, "<redacted>")
        text = " ".join(text.splitlines()).strip()
        if len(text) > MAX_DISCREPANCY_CHARS:
            text = text[: MAX_DISCREPANCY_CHARS - 3] + "..."
        cleaned.append(text)
    if len(cleaned) <= MAX_ORACLE_DISCREPANCIES:
        return cleaned
    omitted = len(cleaned) - (MAX_ORACLE_DISCREPANCIES - 1)
    return [*cleaned[: MAX_ORACLE_DISCREPANCIES - 1], f"... (+{omitted} more discrepancies omitted)"]


def oracle_failure_detail(errors: list[str]) -> str:
    """Format a bounded, non-affirmative oracle failure summary."""
    bounded = bound_discrepancies(errors)
    if not bounded:
        return "equivalence failed"
    noun = "discrepancy" if len(errors) == 1 else "discrepancies"
    return f"equivalence failed ({len(errors)} {noun}): {bounded[0]}"


def _is_canonical_oid(value: Any, oid_width: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == oid_width
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _decode_strict_hex(value: Any, label: str) -> tuple[bytes | None, str | None]:
    if not isinstance(value, str) or len(value) % 2 != 0:
        return None, f"{label}: invalid hex string"
    if not all(ch in "0123456789abcdef" for ch in value):
        return None, f"{label}: non-canonical hex string"
    try:
        return bytes.fromhex(value), None
    except ValueError:
        return None, f"{label}: malformed hex string"


def parse_raw_refs(listing: str, *, oid_width: int) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Parse sorted `for-each-ref --include-root-refs` output strictly."""
    errors: list[str] = []
    refs: dict[str, tuple[str, str]] = {}
    if not isinstance(listing, str) or not listing:
        return refs, ["raw ref listing is empty or malformed"]
    if not listing.endswith("\n"):
        errors.append("raw ref listing is missing trailing newline")
    prev_name: str | None = None
    for idx, line in enumerate(listing.splitlines(), 1):
        parts = line.split("\t")
        if len(parts) != 3:
            errors.append(f"raw ref line {idx} does not have 3 tab-separated fields")
            continue
        refname, oid, symref = parts
        if not refname:
            errors.append(f"raw ref line {idx} has empty refname")
            continue
        if prev_name is not None:
            if refname == prev_name:
                errors.append(f"duplicate raw ref: {refname}")
                continue
            if refname < prev_name:
                errors.append(f"unsorted raw refs: {refname!r} after {prev_name!r}")
        if refname in refs:
            errors.append(f"duplicate raw ref: {refname}")
            continue
        if not _is_canonical_oid(oid, oid_width):
            errors.append(f"raw ref {refname} has invalid {oid_width}-hex OID: {oid!r}")
            continue
        if symref and not symref.startswith("refs/"):
            errors.append(f"raw ref {refname} has invalid symref target: {symref!r}")
            continue
        refs[refname] = (oid, symref)
        prev_name = refname
    return refs, errors


def parse_advertised_refs(listing: str, *, oid_width: int) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Parse `git ls-remote --symref` output strictly, retaining symbolic HEAD and tags."""
    errors: list[str] = []
    refs: dict[str, tuple[str, str]] = {}
    symrefs: dict[str, str] = {}
    if not isinstance(listing, str) or not listing.strip():
        return refs, ["advertised ref listing is empty or malformed"]
    for idx, line in enumerate(listing.splitlines(), 1):
        parts = line.split("\t")
        if len(parts) != 2:
            errors.append(f"advertised ref line {idx} does not have 2 tab-separated fields")
            continue
        left, refname = parts
        if not refname:
            errors.append(f"advertised ref line {idx} has empty refname")
            continue
        if left.startswith("ref: "):
            target = left[5:]
            if not target.startswith("refs/"):
                errors.append(f"advertised symref {refname} has invalid target: {target!r}")
                continue
            if refname in symrefs:
                errors.append(f"duplicate advertised symref for {refname}")
                continue
            symrefs[refname] = target
            continue
        if not _is_canonical_oid(left, oid_width):
            errors.append(f"advertised ref {refname} has invalid {oid_width}-hex OID: {left!r}")
            continue
        if refname in refs:
            errors.append(f"duplicate advertised ref: {refname}")
            continue
        refs[refname] = (left, "")
    for sym_name, target in symrefs.items():
        if sym_name not in refs:
            errors.append(f"advertised symref {sym_name} -> {target} has no matching OID entry")
            continue
        oid, _ = refs[sym_name]
        refs[sym_name] = (oid, target)
    return refs, errors


def expected_cloned_refs(
    source_refs: dict[str, tuple[str, str]],
    *,
    remote: str = "origin",
    local_head_oid: str | None = None,
) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Derive exact post-clone raw refs from source raw refs with remote-tracking mapping."""
    errors: list[str] = []
    head = source_refs.get("HEAD")
    if head is None:
        return {}, ["source refs missing HEAD"]
    head_oid, head_sym = head
    if not head_sym or not head_sym.startswith("refs/heads/"):
        return {}, [f"source HEAD is not symbolic to a branch: {head_sym!r}"]
    if head_sym not in source_refs:
        return {}, [f"source HEAD target {head_sym} is missing from source refs"]
    target_oid, target_sym = source_refs[head_sym]
    if target_sym:
        return {}, [f"source default branch {head_sym} must not be symbolic"]
    if target_oid != head_oid:
        return {}, [f"source HEAD OID {head_oid} disagrees with {head_sym} OID {target_oid}"]

    default_branch = head_sym.removeprefix("refs/heads/")
    local_oid = head_oid if local_head_oid is None else local_head_oid
    expected: dict[str, tuple[str, str]] = {
        "HEAD": (local_oid, head_sym),
        head_sym: (local_oid, ""),
        f"refs/remotes/{remote}/HEAD": (head_oid, f"refs/remotes/{remote}/{default_branch}"),
    }
    for refname, (oid, sym) in sorted(source_refs.items()):
        if refname == "HEAD":
            continue
        if sym:
            errors.append(f"unexpected symbolic non-HEAD source ref: {refname} -> {sym}")
            continue
        if refname.startswith("refs/heads/"):
            branch = refname.removeprefix("refs/heads/")
            expected[f"refs/remotes/{remote}/{branch}"] = (oid, "")
        elif refname.startswith("refs/tags/"):
            expected[refname] = (oid, "")
        else:
            errors.append(f"unsupported source ref namespace for clone mapping: {refname}")
    return expected, errors


def _diff_ref_maps(
    label: str,
    actual: dict[str, tuple[str, str]],
    expected: dict[str, tuple[str, str]],
) -> list[str]:
    errors: list[str] = []
    for name in sorted(set(expected) - set(actual)):
        errors.append(f"{label}: missing ref {name} (expected {expected[name][0]})")
    for name in sorted(set(actual) - set(expected)):
        errors.append(f"{label}: unexpected extra ref {name} (got {actual[name][0]})")
    for name in sorted(set(expected) & set(actual)):
        if actual[name] != expected[name]:
            exp_oid, exp_sym = expected[name]
            act_oid, act_sym = actual[name]
            errors.append(
                f"{label}: ref {name} mismatch (expected oid={exp_oid} sym={exp_sym!r}, "
                f"got oid={act_oid} sym={act_sym!r})"
            )
    return errors


def verify_perf001_ref_parity(
    source_listing: str,
    advertised_listing: str,
    cloned_listing: str,
    expected_oids: set[str],
    cloned_oids: set[str],
    *,
    oid_width: int,
    upstream_advertised_listing: str | None = None,
    remote: str = "origin",
    local_head_oid: str | None = None,
) -> list[str]:
    """Compare independent expected raw refs (including HEAD symref and tags) against advertised and cloned refs."""
    errors: list[str] = []
    source_refs, src_errs = parse_raw_refs(source_listing, oid_width=oid_width)
    errors.extend(f"source: {e}" for e in src_errs)
    advertised_refs, adv_errs = parse_advertised_refs(advertised_listing, oid_width=oid_width)
    errors.extend(f"advertised: {e}" for e in adv_errs)
    cloned_refs, clone_errs = parse_raw_refs(cloned_listing, oid_width=oid_width)
    errors.extend(f"cloned: {e}" for e in clone_errs)

    if source_refs and not src_errs:
        errors.extend(_diff_ref_maps("advertised vs source", advertised_refs, source_refs))
        if upstream_advertised_listing is not None:
            up_refs, up_errs = parse_advertised_refs(upstream_advertised_listing, oid_width=oid_width)
            errors.extend(f"upstream advertised: {e}" for e in up_errs)
            if not up_errs:
                errors.extend(_diff_ref_maps("advertised vs upstream", advertised_refs, up_refs))
        expected_clone, map_errs = expected_cloned_refs(
            source_refs, remote=remote, local_head_oid=local_head_oid
        )
        errors.extend(map_errs)
        if not map_errs:
            errors.extend(_diff_ref_maps("cloned vs expected", cloned_refs, expected_clone))

    if cloned_oids != expected_oids:
        missing = len(expected_oids - cloned_oids)
        extra_oids = len(cloned_oids - expected_oids)
        errors.append(
            f"reachable OID set mismatch (missing={missing}, extra={extra_oids}, "
            f"expected={len(expected_oids)}, got={len(cloned_oids)})"
        )
    return bound_discrepancies(errors)


def expected_perf007_issues(issue_count: int, principal: str) -> list[dict[str, Any]]:
    return [
        {
            "number": n,
            "version": 1,
            "state": "open",
            "title": f"Perf Issue {n}",
            "body": f"Bounded canonical forge event {n} under 16384 state-entry ceiling.",
            "opened_by": principal,
            "last_actor": principal,
        }
        for n in range(1, issue_count + 1)
    ]


def expected_perf007_prs(
    pr_branches: list[tuple[str, str]],
    pr_count: int,
    target_tip: str,
    principal: str,
) -> list[dict[str, Any]]:
    return [
        {
            "number": idx + 1,
            "version": 1,
            "kind": "pull_request",
            "state": "open",
            "last_action": "open",
            "opened_by": principal,
            "title": f"Perf PR {idx + 1}",
            "body": f"Bounded canonical PR {idx + 1} from {branch} to main.",
            "source_reference_hex": f"refs/heads/{branch}".encode("utf-8").hex(),
            "source_tip": branch_tip,
            "target_reference_hex": b"refs/heads/main".hex(),
            "target_tip": target_tip,
        }
        for idx, (branch, branch_tip) in enumerate(pr_branches[:pr_count])
    ]


def verify_perf007_limit_refusal(surface: str, rc: int, stdout: str, stderr: str) -> list[str]:
    """Prove the actual --limit 101 refusal exit code and documented reason on a forge list surface."""
    errors: list[str] = []
    if type(rc) is not int or rc != 2:
        errors.append(f"{surface} --limit 101 exited {rc!r} (expected refusal exit 2)")
    if not isinstance(stdout, str) or stdout.strip():
        errors.append(f"{surface} --limit 101 emitted unexpected stdout payload")
    if not isinstance(stderr, str) or "--limit must be 1..100" not in stderr:
        errors.append(f"{surface} --limit 101 missing documented refusal '--limit must be 1..100'")
    return bound_discrepancies(errors)


def verify_perf007_issue_page(
    doc: Any,
    expected_issues: list[dict[str, Any]],
    *,
    tenant_id: str,
    repo_id: str,
    object_format: str,
    limit: int = 100,
    after: int = 0,
    next_after: int | None = None,
) -> list[str]:
    """Verify ordered issue identities, versions, state, and pagination envelope."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["issue list response is not a JSON object"]
    expected_env = {
        "type": "issue_page",
        "schema_version": 1,
        "scope": "repository_issues",
        "tenant_id": tenant_id,
        "repository_id": repo_id,
        "object_format": object_format,
        "after": after,
        "limit": limit,
        "count": len(expected_issues),
        "has_more": next_after is not None,
        "next_after": next_after,
        "node_closed": True,
    }
    for key, exp in expected_env.items():
        actual = doc.get(key)
        if key not in doc or type(actual) is not type(exp) or actual != exp:
            errors.append(f"issue_page.{key} mismatch (expected {exp!r}, got {actual!r})")
    rows = doc.get("issues")
    if not isinstance(rows, list):
        errors.append("issue_page.issues is missing or not a list")
        return bound_discrepancies(errors)
    if len(rows) != len(expected_issues):
        errors.append(f"issue_page length mismatch (expected {len(expected_issues)}, got {len(rows)})")
    seen_numbers: set[int] = set()
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"issue_page.issues[{idx}] is not an object")
            continue
        num = row.get("number")
        if type(num) is int:
            if num in seen_numbers:
                errors.append(f"issue_page.issues[{idx}] duplicate issue number {num}")
            seen_numbers.add(num)
        if idx < len(expected_issues):
            exp = expected_issues[idx]
            for field, exp_val in exp.items():
                got_val = row.get(field)
                if type(got_val) is not type(exp_val) or got_val != exp_val:
                    errors.append(
                        f"issue_page.issues[{idx}].{field} mismatch (expected {exp_val!r}, got {got_val!r})"
                    )
    return bound_discrepancies(errors)


def verify_perf007_pr_page(
    doc: Any,
    expected_prs: list[dict[str, Any]],
    *,
    tenant_id: str,
    repo_id: str,
    object_format: str,
    limit: int = 100,
    after: int = 0,
    next_after: int | None = None,
) -> list[str]:
    """Verify ordered PR identities, versions, state, ref tips, and pagination envelope."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["pr list response is not a JSON object"]
    expected_env = {
        "type": "pull_request_page",
        "schema_version": 1,
        "scope": "native_prs_and_merge_receipts",
        "tenant_id": tenant_id,
        "repository_id": repo_id,
        "object_format": object_format,
        "after": after,
        "limit": limit,
        "count": len(expected_prs),
        "has_more": next_after is not None,
        "next_after": next_after,
        "node_closed": True,
    }
    for key, exp in expected_env.items():
        actual = doc.get(key)
        if key not in doc or type(actual) is not type(exp) or actual != exp:
            errors.append(f"pull_request_page.{key} mismatch (expected {exp!r}, got {actual!r})")
    rows = doc.get("pull_requests")
    if not isinstance(rows, list):
        errors.append("pull_request_page.pull_requests is missing or not a list")
        return bound_discrepancies(errors)
    if len(rows) != len(expected_prs):
        errors.append(f"pull_request_page length mismatch (expected {len(expected_prs)}, got {len(rows)})")
    seen_numbers: set[int] = set()
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"pull_request_page.pull_requests[{idx}] is not an object")
            continue
        num = row.get("number")
        if type(num) is int:
            if num in seen_numbers:
                errors.append(f"pull_request_page.pull_requests[{idx}] duplicate PR number {num}")
            seen_numbers.add(num)
        if idx < len(expected_prs):
            exp = expected_prs[idx]
            for field in ("number", "version", "kind", "state", "last_action", "opened_by"):
                got_val = row.get(field)
                exp_val = exp[field]
                if type(got_val) is not type(exp_val) or got_val != exp_val:
                    errors.append(
                        f"pull_request_page.pull_requests[{idx}].{field} mismatch "
                        f"(expected {exp_val!r}, got {got_val!r})"
                    )
            data = row.get("data")
            if not isinstance(data, dict):
                errors.append(f"pull_request_page.pull_requests[{idx}].data is missing or not an object")
                continue
            for field in (
                "title",
                "body",
                "source_reference_hex",
                "source_tip",
                "target_reference_hex",
                "target_tip",
            ):
                got_val = data.get(field)
                exp_val = exp[field]
                if type(got_val) is not type(exp_val) or got_val != exp_val:
                    errors.append(
                        f"pull_request_page.pull_requests[{idx}].data.{field} mismatch "
                        f"(expected {exp_val!r}, got {got_val!r})"
                    )
    return bound_discrepancies(errors)


@dataclass(frozen=True)
class ForgeFixture:
    repo_id: str
    object_format: str
    issues: list[dict]
    pulls: list[dict]


def seed_forge(fg_bin: Path, store: Path, repo_id: str, fmt: str, writers: dict[str, str],
               tip: str, issues: int, pulls: int, *, previous: ForgeFixture | None = None) -> ForgeFixture:
    # The companion traversal reuses known writer refs across distinct PRs.
    branches = list(writers.items())
    if not branches:
        raise transport.Incomplete("forge fixture requires an independent source ref")
    sources = [branches[i % len(branches)] for i in range(pulls)]
    fixture = ForgeFixture(repo_id, fmt, expected_perf007_issues(issues, PRINCIPAL_HEX),
                           expected_perf007_prs(sources, pulls, tip, PRINCIPAL_HEX))
    for kind, rows in (("issue", fixture.issues), ("pr", fixture.pulls)):
        start = 0
        if previous:
            start = len(previous.issues if kind == "issue" else previous.pulls)
        for row in rows[start:]:
            n = str(row["number"])
            args = [str(fg_bin), kind, "open", str(store), TENANT_HEX, repo_id, n,
                    "--trusted-local", "--object-format", fmt, "--principal", PRINCIPAL_HEX,
                    "--idempotency-key", f"perf7-{kind}-{n}", "--expected-version", "0",
                    "--title", row["title"], "--body", row["body"]]
            if kind == "pr":
                branch, source = sources[row["number"] - 1]
                args.extend(["--source-ref", f"refs/heads/{branch}", "--expected-source", source,
                             "--target-ref", "refs/heads/main", "--expected-target", tip])
            run_cmd(args)
    return fixture


def read_forge(fg_bin: Path, store: Path, fixture: ForgeFixture, *, limit: int = 25,
               before: dict | None = None) -> dict:
    """Traverse both collections at one head. The fixture bounds every request."""
    token = before["snapshot_token"] if before else None
    result = {"object_format": fixture.object_format, "limit": limit}
    for kind, key, rows, verify in (
        ("issue", "issues", fixture.issues, verify_perf007_issue_page),
        ("pr", "pull_requests", fixture.pulls, verify_perf007_pr_page),
    ):
        times = []
        observed = []
        after = 0
        for start in range(0, max(1, len(rows)), limit):
            expected = rows[start:start + limit]
            next_after = expected[-1]["number"] if start + limit < len(rows) else None
            args = [str(fg_bin), kind, "list", str(store), TENANT_HEX, fixture.repo_id,
                    "--trusted-local", "--object-format", fixture.object_format,
                    "--after", str(after), "--limit", str(limit)]
            if token is not None:
                args.extend(["--expected-head", token])
            _, out, _, elapsed = run_cmd(args)
            doc = parse_json_line(out, f"{kind} list")
            errors = verify(doc, expected, tenant_id=TENANT_HEX, repo_id=fixture.repo_id,
                            object_format=fixture.object_format, limit=limit,
                            after=after, next_after=next_after)
            if errors:
                raise transport.Incomplete(oracle_failure_detail(errors))
            if token is None:
                token = doc.get("snapshot_token")
            if (not isinstance(token, str) or not re.fullmatch(r"alg:2:[0-9a-f]{64}", token)
                    or doc.get("snapshot_token") != token
                    or doc.get("source_head") != "frankengit/authority-head/v1/v1.0/alg:2/" + token[6:]):
                raise transport.Incomplete(f"{kind} page does not match pinned source head")
            times.append(elapsed)
            observed.extend(doc[key])
            after = doc["next_after"]
        # Include unprojected fields as well as those checked against the seed.
        encoded = json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        if before and digest != before[f"{kind}_sha256"]:
            raise transport.Incomplete(f"{kind} rows differ from pre-backup snapshot")
        result[f"{kind}_sha256"] = digest
        result[f"{kind}_count"] = len(observed)
        result[f"{kind}_page_ms"] = times
    return dict(result, snapshot_token=token)


def parse_index_activation(
    doc: Any,
    *,
    expected_type: str,
    expected_commit: str,
    expected_root_tree: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Extract and validate a current lexical or symbol index generation pin."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return None, [f"{expected_type}: output is not a JSON object"]
    if doc.get("type") != expected_type:
        errors.append(f"{expected_type}: unexpected type {doc.get('type')!r}")
    if doc.get("source_commit") != expected_commit:
        errors.append(
            f"{expected_type}: source_commit {doc.get('source_commit')!r} != expected {expected_commit!r}"
        )
    if doc.get("root_tree") != expected_root_tree:
        errors.append(
            f"{expected_type}: root_tree {doc.get('root_tree')!r} != expected {expected_root_tree!r}"
        )
    idx_token = doc.get("index_token")
    idx_num = doc.get("index_number")
    if not isinstance(idx_token, str) or not idx_token:
        errors.append(f"{expected_type}: missing index_token")
    if type(idx_num) is not int or idx_num <= 0:
        errors.append(f"{expected_type}: invalid index_number {idx_num!r}")
    if errors:
        return None, bound_discrepancies(errors)
    return {"index_token": idx_token, "index_number": idx_num}, []


def activate_indexes(fg_bin: Path, store: Path, repo_id: str, tip: str, tree: str,
                     previous: dict | None = None) -> dict:
    """Time only the two CLI operations. Check the source and reuse outside each timer."""
    result = {"lag_ms": 0, "source_commit": tip, "root_tree": tree, "measurements": {}}
    for kind, counters in (("index", ("reused_documents", "rebuilt_documents")),
                           ("symbol-index", ("reused_files", "source_blobs_read"))):
        action = ["refresh", previous[kind]["index_token"]] if previous else ["build", "genesis"]
        _, out, _, elapsed = run_cmd([str(fg_bin), kind, str(store), TENANT_HEX, repo_id,
                                      "sha1", "refs/heads/main", *action])
        doc = parse_json_line(out, kind)
        event = kind.replace("-", "_") + ("_refresh" if previous else "_activation")
        pin, errors = parse_index_activation(doc, expected_type=event, expected_commit=tip,
                                             expected_root_tree=tree)
        if errors or pin is None:
            raise transport.Incomplete(oracle_failure_detail(errors))
        token = doc.get("snapshot_token")
        if (not isinstance(token, str) or not token or token != result.setdefault("snapshot_token", token)
                or doc.get("repository_transaction_created") is not False):
            raise transport.Incomplete(f"{kind} changed the source head or used another snapshot")
        # The context packet compares the complete pin. Keep timing and reuse
        # counters out of both generation identities.
        result[kind] = pin
        measurement = {"elapsed_ms": elapsed}
        if previous:
            old = previous[kind]
            if (token == previous["snapshot_token"] or pin["index_token"] == old["index_token"]
                    or pin["index_number"] != old["index_number"] + 1):
                raise transport.Incomplete(f"{kind} failed to advance exactly one generation")
            for field in counters:
                if type(doc.get(field)) is not int or doc[field] <= 0:
                    raise transport.Incomplete(f"{kind} refresh lacks positive {field}")
                measurement[field] = doc[field]
        result["measurements"][kind] = measurement
        result["lag_ms"] += elapsed
    return result


def git_commit_blobs(
    git: transport.PinnedGit,
    git_dir: Path,
    commit: str,
) -> tuple[str, dict[bytes, tuple[str, bytes]]]:
    """Read exact root tree OID and raw blob bytes at `commit` via pinned networkless Git."""
    base_cmd = git.file_command(git_dir, readonly=True)
    tree_proc = transport.capture([*base_cmd, "rev-parse", f"{commit}^{{tree}}"], timeout=30)
    if tree_proc.returncode:
        raise transport.Incomplete("unable to resolve root tree from pinned Git")
    root_tree = tree_proc.stdout.decode("ascii").strip()
    ls_proc = transport.capture([*base_cmd, "ls-tree", "-r", "-z", commit], timeout=30)
    if ls_proc.returncode:
        raise transport.Incomplete("unable to enumerate commit tree from pinned Git")
    blobs: dict[bytes, tuple[str, bytes]] = {}
    for entry in ls_proc.stdout.split(b"\0"):
        if not entry:
            continue
        meta, sep, raw_path = entry.partition(b"\t")
        if not sep or not raw_path:
            raise transport.Incomplete("malformed ls-tree entry")
        meta_parts = meta.split(b" ")
        if len(meta_parts) != 3:
            raise transport.Incomplete("malformed ls-tree metadata")
        _, kind, oid_bytes = meta_parts
        if kind != b"blob":
            continue
        oid = oid_bytes.decode("ascii")
        blob_proc = transport.capture([*base_cmd, "cat-file", "blob", oid], timeout=30)
        if blob_proc.returncode:
            raise transport.Incomplete(f"unable to read pinned Git blob {oid}")
        blobs[raw_path] = (oid, blob_proc.stdout)
    if not blobs:
        raise transport.Incomplete("commit tree contained no blobs")
    return root_tree, blobs


def _span_matches_term(channel: str, span_bytes: bytes, term_bytes: bytes) -> bool:
    if not span_bytes or not term_bytes:
        return False
    if channel == "symbol":
        candidate = span_bytes.removeprefix(b"r#")
        return candidate.startswith(term_bytes)
    return span_bytes.lower() == term_bytes.lower()


def verify_perf008_context_packet(
    packet_text: str,
    prev_packet_text: str | None,
    *,
    expected_tenant: str,
    expected_repo: str,
    expected_format: str,
    expected_ref: str,
    expected_commit: str,
    expected_root_tree: str,
    expected_lex_gen: dict[str, Any],
    expected_sym_gen: dict[str, Any],
    expected_blobs: dict[bytes, tuple[str, bytes]],
    expected_term_bytes: bytes,
) -> list[str]:
    """Verify search context packet against exact Git blobs, raw byte spans, current generations, and repeatability."""
    errors: list[str] = []
    if prev_packet_text is not None and packet_text != prev_packet_text:
        errors.append("repeated search context packet diverged byte-for-byte")
    if not isinstance(packet_text, str) or not packet_text.strip():
        return bound_discrepancies([*errors, "empty search context packet"])
    try:
        doc = parse_json_line(packet_text, "search context")
    except (ValueError, transport.Incomplete) as error:
        return bound_discrepancies([*errors, f"malformed search context JSON: {error}"])
    if not isinstance(doc, dict):
        return bound_discrepancies([*errors, "search context response is not a JSON object"])

    for key, exp in (
        ("type", "source_context_initial"),
        ("read_only", True),
        ("transaction_created", False),
        ("source_material_untrusted", True),
    ):
        if type(doc.get(key)) is not type(exp) or doc.get(key) != exp:
            errors.append(f"context.{key} mismatch (expected {exp!r}, got {doc.get(key)!r})")

    retrieval = doc.get("retrieval")
    if not isinstance(retrieval, dict):
        errors.append("context.retrieval is missing or not an object")
    else:
        for key, exp in (
            ("type", "source_search_initial"),
            ("tenant_id", expected_tenant),
            ("repository_id", expected_repo),
            ("object_format", expected_format),
            ("ref", expected_ref),
            ("source_commit", expected_commit),
            ("root_tree", expected_root_tree),
        ):
            if retrieval.get(key) != exp:
                errors.append(f"retrieval.{key} mismatch (expected {exp!r}, got {retrieval.get(key)!r})")
        gen_vec = retrieval.get("generation_vector")
        if not isinstance(gen_vec, dict):
            errors.append("retrieval.generation_vector is missing or not an object")
        else:
            if gen_vec.get("lexical") != expected_lex_gen:
                errors.append(
                    f"stale or mismatched lexical generation (expected {expected_lex_gen!r}, got {gen_vec.get('lexical')!r})"
                )
            if gen_vec.get("symbols") != expected_sym_gen:
                errors.append(
                    f"stale or mismatched symbol generation (expected {expected_sym_gen!r}, got {gen_vec.get('symbols')!r})"
                )

        # Verify inner channel generation pins and reported hits against exact Git blobs.
        verified_channel_matches = 0
        for channel_name in ("content", "path"):
            chan_doc = retrieval.get(channel_name)
            if not isinstance(chan_doc, dict):
                errors.append(f"retrieval.{channel_name} is missing or not an object")
                continue
            if (
                chan_doc.get("index_token") != expected_lex_gen["index_token"]
                or chan_doc.get("index_number") != expected_lex_gen["index_number"]
            ):
                errors.append(f"retrieval.{channel_name} generation pin disagrees with current lexical index")
            if chan_doc.get("source_commit") != expected_commit or chan_doc.get("root_tree") != expected_root_tree:
                errors.append(f"retrieval.{channel_name} source commit/tree pin mismatch")
            hits = chan_doc.get("hits")
            if not isinstance(hits, list):
                errors.append(f"retrieval.{channel_name}.hits is missing or not a list")
                continue
            for h_idx, hit in enumerate(hits):
                if not isinstance(hit, dict):
                    errors.append(f"retrieval.{channel_name}.hits[{h_idx}] is not an object")
                    continue
                raw_path, p_err = _decode_strict_hex(hit.get("path_hex"), f"{channel_name}.hits[{h_idx}].path_hex")
                if p_err or raw_path is None:
                    errors.append(p_err or f"{channel_name}.hits[{h_idx}]: invalid path")
                    continue
                if raw_path not in expected_blobs:
                    errors.append(f"retrieval.{channel_name}.hits[{h_idx}] path not in commit tree")
                    continue
                exp_blob_oid, exp_blob_bytes = expected_blobs[raw_path]
                if hit.get("blob") != exp_blob_oid:
                    errors.append(
                        f"retrieval.{channel_name}.hits[{h_idx}] blob mismatch "
                        f"(expected {exp_blob_oid}, got {hit.get('blob')!r})"
                    )
                if type(hit.get("content_bytes")) is not int or hit.get("content_bytes") != len(exp_blob_bytes):
                    errors.append(f"retrieval.{channel_name}.hits[{h_idx}] content_bytes mismatch")
                spans = hit.get("spans")
                if not isinstance(spans, list) or not spans:
                    errors.append(f"retrieval.{channel_name}.hits[{h_idx}] missing spans")
                    continue
                target_bytes = raw_path if channel_name == "path" else exp_blob_bytes
                for s_idx, span in enumerate(spans):
                    if not isinstance(span, dict):
                        errors.append(f"retrieval.{channel_name}.hits[{h_idx}].spans[{s_idx}] is not an object")
                        continue
                    off = span.get("byte_offset")
                    length = span.get("byte_length")
                    if (
                        type(off) is not int
                        or type(length) is not int
                        or off < 0
                        or length <= 0
                        or off + length > len(target_bytes)
                    ):
                        errors.append(
                            f"retrieval.{channel_name}.hits[{h_idx}].spans[{s_idx}] out-of-range offset/length "
                            f"({off!r}, {length!r}) for {len(target_bytes)} bytes"
                        )
                        continue
                    if not _span_matches_term(channel_name, target_bytes[off : off + length], expected_term_bytes):
                        errors.append(
                            f"retrieval.{channel_name}.hits[{h_idx}].spans[{s_idx}] raw bytes at [{off}:{off + length}] "
                            "do not match query term"
                        )
                    else:
                        verified_channel_matches += 1

        sym_wrapper = retrieval.get("symbols")
        if not isinstance(sym_wrapper, dict) or sym_wrapper.get("state") != "available":
            errors.append("retrieval.symbols is not available")
        else:
            sym_res = sym_wrapper.get("result")
            if not isinstance(sym_res, dict):
                errors.append("retrieval.symbols.result is missing or not an object")
            else:
                if (
                    sym_res.get("index_token") != expected_sym_gen["index_token"]
                    or sym_res.get("index_number") != expected_sym_gen["index_number"]
                ):
                    errors.append("retrieval.symbols.result generation pin disagrees with current symbol index")
                if sym_res.get("source_commit") != expected_commit or sym_res.get("root_tree") != expected_root_tree:
                    errors.append("retrieval.symbols.result source commit/tree pin mismatch")
                matches = sym_res.get("matches")
                if not isinstance(matches, list):
                    errors.append("retrieval.symbols.result.matches is missing or not a list")
                else:
                    for m_idx, match in enumerate(matches):
                        if not isinstance(match, dict):
                            errors.append(f"retrieval.symbols.matches[{m_idx}] is not an object")
                            continue
                        raw_path, p_err = _decode_strict_hex(match.get("path_hex"), f"symbols.matches[{m_idx}].path_hex")
                        if p_err or raw_path is None or raw_path not in expected_blobs:
                            errors.append(p_err or f"symbols.matches[{m_idx}] path not in commit tree")
                            continue
                        exp_blob_oid, exp_blob_bytes = expected_blobs[raw_path]
                        if match.get("blob") != exp_blob_oid:
                            errors.append(f"symbols.matches[{m_idx}] blob mismatch")
                        off = match.get("byte_offset")
                        mlen = match.get("match_length")
                        if (
                            type(off) is not int
                            or type(mlen) is not int
                            or off < 0
                            or mlen <= 0
                            or off + mlen > len(exp_blob_bytes)
                        ):
                            errors.append(f"symbols.matches[{m_idx}] out-of-range offset/length ({off!r}, {mlen!r})")
                            continue
                        if not _span_matches_term("symbol", exp_blob_bytes[off : off + mlen], expected_term_bytes):
                            errors.append(
                                f"symbols.matches[{m_idx}] raw bytes at [{off}:{off + mlen}] do not match symbol prefix"
                            )
                        ex_off = match.get("excerpt_offset")
                        ex_bytes, ex_err = _decode_strict_hex(match.get("excerpt_hex"), f"symbols.matches[{m_idx}].excerpt_hex")
                        if ex_err or ex_bytes is None or type(ex_off) is not int or ex_off < 0 or ex_off + len(ex_bytes) > len(exp_blob_bytes):
                            errors.append(ex_err or f"symbols.matches[{m_idx}] invalid excerpt span")
                        elif exp_blob_bytes[ex_off : ex_off + len(ex_bytes)] != ex_bytes:
                            errors.append(f"symbols.matches[{m_idx}] excerpt bytes differ from Git blob")
                        else:
                            verified_channel_matches += 1
        if verified_channel_matches == 0:
            errors.append("retrieval reported zero verified lexical or symbol matches")

    files = doc.get("files")
    if not isinstance(files, list) or not files:
        errors.append("context.files is missing or empty")
        return bound_discrepancies(errors)
    if type(doc.get("returned_files")) is not int or doc.get("returned_files") != len(files):
        errors.append(
            f"context.returned_files mismatch (expected {len(files)}, got {doc.get('returned_files')!r})"
        )

    seen_paths: set[bytes] = set()
    for f_idx, item in enumerate(files):
        if not isinstance(item, dict):
            errors.append(f"context.files[{f_idx}] is not an object")
            continue
        raw_path, p_err = _decode_strict_hex(item.get("path_hex"), f"context.files[{f_idx}].path_hex")
        if p_err or raw_path is None:
            errors.append(p_err or f"context.files[{f_idx}] invalid path_hex")
            continue
        if raw_path in seen_paths:
            errors.append(f"context.files[{f_idx}] duplicate path entry")
            continue
        seen_paths.add(raw_path)
        if raw_path not in expected_blobs:
            errors.append(f"context.files[{f_idx}] path does not exist in pinned commit tree")
            continue
        exp_blob_oid, exp_blob_bytes = expected_blobs[raw_path]
        if item.get("blob") != exp_blob_oid:
            errors.append(
                f"context.files[{f_idx}] blob mismatch (expected {exp_blob_oid}, got {item.get('blob')!r})"
            )
        if type(item.get("source_bytes")) is not int or item.get("source_bytes") != len(exp_blob_bytes):
            errors.append(
                f"context.files[{f_idx}] source_bytes mismatch "
                f"(expected {len(exp_blob_bytes)}, got {item.get('source_bytes')!r})"
            )
        if item.get("position_domain") != "source-blob-bytes":
            errors.append(f"context.files[{f_idx}] invalid position_domain {item.get('position_domain')!r}")

        excerpts = item.get("excerpts")
        excerpt_ranges: list[tuple[int, int]] = []
        if not isinstance(excerpts, list):
            errors.append(f"context.files[{f_idx}].excerpts is missing or not a list")
        else:
            for e_idx, ex in enumerate(excerpts):
                if not isinstance(ex, dict):
                    errors.append(f"context.files[{f_idx}].excerpts[{e_idx}] is not an object")
                    continue
                if ex.get("position_domain") != "source-blob-bytes":
                    errors.append(f"context.files[{f_idx}].excerpts[{e_idx}] invalid position_domain")
                e_off = ex.get("byte_offset")
                ex_bytes, ex_err = _decode_strict_hex(
                    ex.get("untrusted_bytes_hex"), f"context.files[{f_idx}].excerpts[{e_idx}].untrusted_bytes_hex"
                )
                if ex_err or ex_bytes is None or not ex_bytes:
                    errors.append(ex_err or f"context.files[{f_idx}].excerpts[{e_idx}] empty excerpt")
                    continue
                if type(e_off) is not int or e_off < 0 or e_off + len(ex_bytes) > len(exp_blob_bytes):
                    errors.append(
                        f"context.files[{f_idx}].excerpts[{e_idx}] out-of-range byte_offset "
                        f"({e_off!r}, len={len(ex_bytes)}, blob_len={len(exp_blob_bytes)})"
                    )
                    continue
                if exp_blob_bytes[e_off : e_off + len(ex_bytes)] != ex_bytes:
                    errors.append(
                        f"context.files[{f_idx}].excerpts[{e_idx}] bytes at [{e_off}:{e_off + len(ex_bytes)}] "
                        "differ from pinned Git blob"
                    )
                    continue
                excerpt_ranges.append((e_off, e_off + len(ex_bytes)))

        anchors = item.get("anchors")
        if not isinstance(anchors, list) or not anchors:
            errors.append(f"context.files[{f_idx}].anchors is missing or empty")
            continue
        for a_idx, anchor in enumerate(anchors):
            if not isinstance(anchor, dict):
                errors.append(f"context.files[{f_idx}].anchors[{a_idx}] is not an object")
                continue
            channel = anchor.get("channel")
            if channel not in ("content", "path", "symbol"):
                errors.append(f"context.files[{f_idx}].anchors[{a_idx}] invalid channel {channel!r}")
                continue
            expected_domain = "raw-path-bytes" if channel == "path" else "source-blob-bytes"
            if anchor.get("position_domain") != expected_domain:
                errors.append(
                    f"context.files[{f_idx}].anchors[{a_idx}] position_domain mismatch "
                    f"(expected {expected_domain!r}, got {anchor.get('position_domain')!r})"
                )
            a_off = anchor.get("byte_offset")
            a_len = anchor.get("byte_length")
            target_bytes = raw_path if channel == "path" else exp_blob_bytes
            if (
                type(a_off) is not int
                or type(a_len) is not int
                or a_off < 0
                or a_len <= 0
                or a_off + a_len > len(target_bytes)
            ):
                errors.append(
                    f"context.files[{f_idx}].anchors[{a_idx}] out-of-range offset/length "
                    f"({a_off!r}, {a_len!r}) for {len(target_bytes)} bytes"
                )
                continue
            span = target_bytes[a_off : a_off + a_len]
            if not _span_matches_term(channel, span, expected_term_bytes):
                errors.append(
                    f"context.files[{f_idx}].anchors[{a_idx}] raw bytes at [{a_off}:{a_off + a_len}] "
                    f"do not match query term for channel {channel}"
                )
            if channel != "path" and not any(start <= a_off and a_off + a_len <= end for start, end in excerpt_ranges):
                errors.append(
                    f"context.files[{f_idx}].anchors[{a_idx}] span [{a_off}:{a_off + a_len}] is not covered by any excerpt"
                )
    return bound_discrepancies(errors)


def advertised_refs_observation(git: transport.PinnedGit, exchange) -> tuple[str, int]:
    """Query advertised refs (including symbolic HEAD and tags) outside timed clone intervals."""
    with transport.CloneMeter(exchange) as meter:
        _, out, _, _ = git.run(["ls-remote", "--symref", meter.url])
    return out, len(meter.messages)


def build_dogfood_git_repo(corpus: Corpus, git: transport.PinnedGit, dst: Path, obj_format: str, commits: int) -> Path:
    """Create a deterministic multi-commit Git repository seeded with real crates/fgit-graph/src/ files."""
    dst.mkdir(parents=True)
    init_args = ["init", "-b", "main"]
    if obj_format == "sha256":
        init_args.append("--object-format=sha256")
    git.run(init_args, cwd=dst, env=git_env())

    seed_corpus(corpus, dst)

    marker = dst / "crates/fgit-graph/src/perf_changelog.txt"
    for i in range(1, commits + 1):
        with marker.open("a", encoding="utf-8") as fh:
            fh.write(f"revision {i}: deterministic dogfood payload line for single-node perf target measurement\n")
        git.run(["add", "."], cwd=dst, env=git_env(ts=1734177600 + i * 10))
        git.run(
            ["commit", "-q", "-m", f"dogfood commit {i}"],
            cwd=dst,
            env=git_env(ts=1734177600 + i * 10),
        )
        if i == 1:
            git.run(["tag", CORPUS_BASE_TAG], cwd=dst, env=git_env(ts=1734177600 + i * 10))
    # PERF-010 uses the complete packed objects directory.
    git.run(["gc", "--aggressive", "--quiet"], cwd=dst, env=git_env())
    return dst / ".git"


def git_all_oids(git: transport.PinnedGit, git_dir: Path) -> set[str]:
    _, out, _, _ = git.run(["--git-dir", str(git_dir), "rev-list", "--objects", "--all"])
    return {line.split()[0] for line in out.splitlines() if line.strip()}


def corpus_refs(git: transport.PinnedGit, git_dir: Path) -> str:
    # Include HEAD and preserve symbolic targets even when every OID agrees.
    return git.run(["--git-dir", str(git_dir), "for-each-ref", "--include-root-refs",
                    "--sort=refname", "--format=%(refname)%09%(objectname)%09%(symref)"])[1]


def check_corpus_refs(listing: str, tip: str, *, cloned: bool, writers: dict[str, str] | None = None,
                      local_tip: str | None = None, tags: dict[str, str] | None = None) -> None:
    """After fetch, only the tracking refs advance. HEAD still names the original checkout."""
    local = tip if local_tip is None else local_tip
    rows: dict[str, tuple[str, str]] = {
        "HEAD": (local, "refs/heads/main"),
        "refs/heads/main": (local, ""),
    }
    if cloned:
        rows["refs/remotes/origin/HEAD"] = (tip, "refs/remotes/origin/main")
        for branch, oid in sorted({**(writers or {}), "main": tip}.items()):
            rows[f"refs/remotes/origin/{branch}"] = (oid, "")
    for tag, oid in sorted((tags or {}).items()):
        rows[f"refs/tags/{tag}"] = (oid, "")
    expected = "".join(f"{name}\t{oid}\t{sym}\n" for name, (oid, sym) in sorted(rows.items()))
    if listing != expected:
        stage = "clone" if cloned else "source"
        raise transport.Incomplete(f"{stage} refs differ from the dogfood corpus")


def check_client_history(listing: str, oids: set[str], tip: str, expected_oids: set[str], *,
                         local_tip: str | None = None, writers: dict[str, str] | None = None,
                         tags: dict[str, str] | None = None) -> None:
    check_corpus_refs(listing, tip, cloned=True, writers=writers, local_tip=local_tip, tags=tags)
    if oids != expected_oids:
        raise transport.Incomplete("client objects differ from the pinned writer history")


def verify_client(git: transport.PinnedGit, client: Path, tip: str, expected_oids: set[str], *,
                  local_tip: str | None = None, writers: dict[str, str] | None = None,
                  tags: dict[str, str] | None = None) -> dict:
    """Check each readback before any later fetch can repair its contents."""
    _, _, _, fsck_ms = git.run(["fsck", "--strict", "--full"], cwd=client, env=git_env())
    listing = corpus_refs(git, client / ".git")
    oids = git_all_oids(git, client / ".git")
    check_client_history(listing, oids, tip, expected_oids, local_tip=local_tip, writers=writers, tags=tags)
    sizes = git.run(["cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objectsize)"],
                    cwd=client)[1]
    return dict(fsck_ms=fsck_ms, objects=len(oids), payload_bytes=packed_payload_bytes(sizes, expected_oids),
                refs_sha256=hashlib.sha256(listing.encode()).hexdigest(),
                oids_sha256=hashlib.sha256("\n".join(sorted(oids)).encode()).hexdigest())


def check_restored_clone(listing: str, oids: set[str], tip: str, writers: dict[str, str],
                         expected_oids: set[str], *, tags: dict[str, str] | None = None) -> None:
    if oids != expected_oids:
        raise transport.Incomplete("restored clone objects differ from the source clone")
    try:
        check_corpus_refs(listing, tip, cloned=True, writers=writers, tags=tags)
    except transport.Incomplete as error:
        raise transport.Incomplete("restored clone refs differ from the writer tips") from error


def corpus_tip(git: transport.PinnedGit, git_dir: Path, *, tags: dict[str, str] | None = None) -> str:
    tip = git.run(["rev-parse", "refs/heads/main"], cwd=git_dir)[1].strip()
    check_corpus_refs(corpus_refs(git, git_dir), tip, cloned=False, tags=tags)
    return tip


def corpus_tags(git: transport.PinnedGit, git_dir: Path) -> dict[str, str]:
    base = git.run(["rev-parse", f"refs/tags/{CORPUS_BASE_TAG}"], cwd=git_dir)[1].strip()
    return {CORPUS_BASE_TAG: base}


def advance_writer(git: transport.PinnedGit, writer: Path, upstream: Path, fmt: str,
                   iteration: int, *, tags: dict[str, str] | None = None) -> tuple[str, set[str]]:
    """Create the same single commit independently on the writer and pinned upstream."""
    timestamp = 1734180000 if fmt == "sha1" else 1734181000
    env = git_env(ts=timestamp + iteration)
    for directory in (writer, upstream):
        marker = directory / "crates/fgit-graph/src/perf_changelog.txt"
        with marker.open("a", encoding="utf-8") as fh:
            fh.write(f"push-{fmt} iter={iteration}\n")
        git.run(["add", str(marker)], cwd=directory, env=env)
        git.run(["commit", "-q", "-m", f"{fmt} push {iteration}"], cwd=directory, env=env)
    tip = corpus_tip(git, upstream / ".git", tags=tags)
    if git.run(["rev-parse", "refs/heads/main"], cwd=writer)[1].strip() != tip:
        raise transport.Incomplete(f"{fmt} writer tip differs from pinned upstream before push")
    return tip, git_all_oids(git, upstream / ".git")


def incremental_pair(git: transport.PinnedGit, clients: Path, exchange, upstream: Path,
                     base: str, tip: str, oids: set[str], *, tags: dict[str, str] | None = None) -> dict:
    """Separate byte controls, outside the direct fetch and push timers."""
    def reference(*args):
        return git.backend(upstream / ".git", *args)

    sequence = []
    result = {}
    for name, backend, options in (("fg", exchange, {"record": sequence}),
                                   ("upstream_same_requests", reference, {"replay": sequence})):
        client = clients / name
        with transport.CloneMeter(backend, measure_fetch=True, **options) as meter:
            git.run(["remote", "set-url", "origin", meter.url], cwd=client)
            _, _, _, elapsed = git.run(["fetch", "--quiet", "origin"], cwd=client, env=git_env())
        checked = verify_client(git, client, tip, oids, local_tip=base, tags=tags)
        fetches = [msg["fetch"] for msg in meter.messages if "fetch" in msg]
        packs = [cost for cost in fetches if cost["pack_objects"] is not None]
        if len(packs) != 1 or not packs[0]["pack_objects"]:
            raise transport.Incomplete("expected one nonempty pack for a one-commit update")
        result[name] = dict(fetch_ms=elapsed, requests_detail=meter.messages,
                            ack_count=sum(cost["ack_count"] for cost in fetches),
                            ack_bytes=sum(cost["ack_bytes"] for cost in fetches),
                            pack_bytes=packs[0]["pack_bytes"], pack_objects=packs[0]["pack_objects"],
                            pack_sha256=packs[0]["pack_sha256"], **checked,
                            **transport.response_totals(meter.messages))
    result["same_request_ratio_pct"] = paired_upload_percent(result)
    return result


def read_back_push(git: transport.PinnedGit, server: SmartHttpHarness, destination: Path,
                   tip: str, oids: set[str], pass_idx: int, iteration: int, *,
                   tags: dict[str, str] | None = None) -> dict:
    git.run(["clone", "--quiet", server.url, str(destination)], authenticated=True, env=git_env())
    return {"pass": pass_idx, "iteration": iteration, "tip": tip,
            **verify_client(git, destination, tip, oids, tags=tags)}


def direct_clone(git, dst, url, tip, oids, tags):
    if dst.exists():
        raise transport.Incomplete("direct clone destination is not fresh")
    _, _, _, elapsed = git.run(["clone", "--quiet", url, str(dst)], authenticated=True, env=git_env())
    return dict(clone_ms=elapsed, **verify_client(git, dst, tip, oids, tags=tags))


def clone_observation(git, dst, exchange, expected_tip, expected_oids, *, record=None, replay=None,
                      writers: dict[str, str] | None = None, tags: dict[str, str] | None = None,
                      parity_out: dict[str, Any] | None = None):
    if dst.exists():
        raise transport.Incomplete("clone destination is not fresh")
    with transport.CloneMeter(exchange, record=record, replay=replay) as meter:
        _, _, _, elapsed = git.run(["clone", "--quiet", meter.url, str(dst)])
    _, _, _, fsck_ms = git.run(["fsck", "--strict", "--full"], cwd=dst)
    listing = corpus_refs(git, dst / ".git")
    oids = git_all_oids(git, dst / ".git")
    if parity_out is not None:
        parity_out["refs_listing"] = listing
        parity_out["cloned_oids"] = oids
    if writers is not None:
        check_restored_clone(listing, oids, expected_tip, writers, expected_oids, tags=tags)
    else:
        check_corpus_refs(listing, expected_tip, cloned=True, tags=tags)
        if oids != expected_oids:
            raise transport.Incomplete("clone differs from the pinned source closure")
    return dict(clone_ms=elapsed, fsck_ms=fsck_ms, requests_detail=meter.messages,
                client_pack_bytes=transport.pack_bytes(dst / ".git/objects"),
                **transport.response_totals(meter.messages))


def listener_drain(output: bytes, expected_requests: int | None) -> dict:
    """The continuous listener emits one terminal receipt after readiness."""
    try:
        receipt = json.loads(output)
    except ValueError as error:
        raise transport.Incomplete("missing or malformed HTTP drain receipt") from error
    if (not isinstance(receipt, dict) or receipt.get("type") != "smart_http_drained"
            or type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 1):
        raise transport.Incomplete("unexpected HTTP drain receipt")
    keys = ("accepted", "completed_transports", "refused_transports")
    accepted, completed, refused = counts = [receipt.get(key) for key in keys]
    if (any(type(n) is not int or not 0 <= n < 1 << 64 for n in counts)
            or accepted != completed + refused):
        raise transport.Incomplete("unbalanced HTTP drain receipt")
    if expected_requests is not None and (refused or completed != expected_requests):
        raise transport.Incomplete("HTTP drain differs from measured clone traffic")
    return receipt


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
        # Keep the listening receipt separate from diagnostic output. The
        # latter must not block a busy listener on an unread pipe.
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, start_new_session=True)
        self.expected_requests = None
        try:
            self.url = self._wait_ready()
            transport.loopback(self.url)
        except BaseException:
            self._stop()
            raise

    def _wait_ready(self) -> str:
        deadline = time.monotonic() + 20
        buf = b""
        with selectors.DefaultSelector() as sel:
            sel.register(self.proc.stdout, selectors.EVENT_READ)
            while sel.select(max(0, deadline - time.monotonic())):
                chunk = os.read(self.proc.stdout.fileno(), 4096)
                if not chunk or len(buf) + len(chunk) > 65536 or time.monotonic() >= deadline:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.startswith(b"{"):
                        rec = json.loads(line)
                        if rec.get("type") == "smart_http_listening":
                            self.after_ready = buf
                            return rec["url"]
        raise transport.Incomplete("fg listener did not signal readiness")

    def _stop(self) -> bytes:
        try:
            self.stop_file.write_text("stop\n", encoding="utf-8")
            output, _ = self.proc.communicate(timeout=10)
            return output
        finally:
            if self.proc.poll() is None:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.communicate(timeout=5)

    def close(self) -> None:
        output = self._stop()
        if self.proc.returncode:
            raise transport.Incomplete(f"fg listener exited {self.proc.returncode}")
        self.drain = listener_drain(self.after_ready + output, self.expected_requests)


def import_corpus(fg_bin: Path, store: Path, repo_id: str, fmt: str, source: Path) -> str:
    run_cmd([str(fg_bin), "init", str(store), TENANT_HEX, repo_id, fmt])
    _, output, _, _ = run_cmd([str(fg_bin), "import", str(store), TENANT_HEX, repo_id,
                               PRINCIPAL_HEX, f"imp-{fmt}", str(source), "--json"])
    result = parse_json_line(output, f"import {fmt}")
    if (result.get("state") != "committed" or result.get("terminal") is not True
            or result.get("node_closed") is not True or result.get("repository_id") != repo_id):
        raise transport.Incomplete(f"no closed committed {fmt} import")
    return result["repository_incarnation_id"]


def measure_restore(fg_bin: Path, git: transport.PinnedGit, store: Path, repo_id: str,
                    incarnation: str, clients: Path, pass_idx: int, iteration: int,
                    tip: str, writers: dict[str, str], expected_oids: set[str], *,
                    fixture: ForgeFixture, before: dict, tags: dict[str, str] | None = None) -> dict:
    """Return one RTO sample only after checking this exact destination."""
    fmt = fixture.object_format
    work = store.parent
    archive = work / f"backup-{iteration}.fgitcap"
    scratch = work / f"verify-scratch-{iteration}"
    restored = work / f"restored-{iteration}"
    verify_instance = 900 + pass_idx * 10 + iteration
    restore_instance = 950 + pass_idx * 10 + iteration
    backup = [str(fg_bin), "backup"]
    _, out, _, export_ms = run_cmd([*backup, "export", str(store), str(archive), TENANT_HEX,
                                    repo_id, "--trusted-local", "--object-format", fmt])
    exported = parse_json_line(out, "backup export")
    archive_sha = transport.digest(archive)
    check_receipt(exported, "restore export", sha256=archive_sha)
    pin = ["--trusted-local", "--expected-sha256", archive_sha]
    _, out, _, verify_ms = run_cmd([*backup, "verify", str(archive), str(scratch), *pin,
                                    "--verification-instance", str(verify_instance)])
    verified = parse_json_line(out, "backup verify")
    _, out, _, restore_ms = run_cmd([*backup, "restore", str(archive), str(restored), *pin,
                                     "--destination-instance", str(restore_instance)])
    receipt = parse_json_line(out, "backup restore")

    # Only export, verify and restore contribute to recovery time. Every
    # sample has a distinct listener, stop file and pinned client checkout.
    storage_at_close = measured_store(restored)
    _, out, _, fsck_ms = run_cmd([str(fg_bin), "fsck", str(restored), TENANT_HEX, repo_id,
                                  "--trusted-local", "--object-format", fmt])
    audit = parse_json_line(out, "restored node fsck")
    size = archive.stat().st_size
    expected_refs = 1 + len(writers) + len(tags or {})
    check_restore_receipts(exported, verified, receipt, audit, repo_id=repo_id, incarnation=incarnation,
                           archive_sha=archive_sha, archive_bytes=size,
                           objects=len(expected_oids), refs=expected_refs,
                           verify_instance=verify_instance, restore_instance=restore_instance,
                           object_format=fmt)
    forge = read_forge(fg_bin, restored, fixture, limit=before["limit"], before=before)
    client = clients / f"restored-verify-clone-{iteration}"
    with closing(SmartHttpHarness(fg_bin, restored, TENANT_HEX, repo_id, fmt, incarnation,
                                  work / f"restored-http-{iteration}")) as srv:
        exchange = transport.fg_response(srv.url, TOKEN_HEX)
        # Verify the first clone before a fetch can repair it. Give each
        # command its own meter so retries stay with the right operation.
        clone = clone_observation(git, client, exchange, tip, expected_oids, writers=writers, tags=tags)
        with transport.CloneMeter(exchange) as meter:
            git.run(["remote", "set-url", "origin", meter.url], cwd=client)
            _, _, _, fetch_ms = git.run(["fetch", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*"],
                                        cwd=client, env=git_env())
        fetch = dict(fetch_ms=fetch_ms, requests_detail=meter.messages, **transport.response_totals(meter.messages))
        srv.expected_requests = clone["requests"] + fetch["requests"]
        git.run(["fsck", "--strict", "--full"], cwd=client, env=git_env())
        listing = corpus_refs(git, client / ".git")
        oids = git_all_oids(git, client / ".git")
        check_restored_clone(listing, oids, tip, writers, expected_oids, tags=tags)
    # Capture the cost of reopening and serving only after the server drains.
    storage_after_readback = measured_store(restored)
    return {"pass": pass_idx, "iteration": iteration, "archive_bytes": size, "sha256": archive_sha,
            "storage_at_close": storage_at_close, "storage_after_readback": storage_after_readback,
            "clone": clone, "fetch": fetch, "forge": forge,
            "head_generation": audit["authority_generation"], "objects": len(oids), "refs": audit["references_checked"],
            "refs_sha256": hashlib.sha256(listing.encode()).hexdigest(),
            "oids_sha256": hashlib.sha256("\n".join(sorted(oids)).encode()).hexdigest(),
            "export_ms": export_ms, "verify_ms": verify_ms, "restore_ms": restore_ms,
            "rto_ms": export_ms + verify_ms + restore_ms, "fsck_ms": fsck_ms, "drain": srv.drain}


def measure_index_pair(fg_bin: Path, git: transport.PinnedGit, store: Path, repo: str,
                       incarnation: str, client: Path, tip: str, tree: str) -> dict:
    """Each restore starts index-free. Refresh exactly that predecessor after one push."""
    cold = activate_indexes(fg_bin, store, repo, tip, tree)
    env = git_env(ts=1734182000)
    marker = client / "crates/fgit-graph/src/perf_refresh.rs"
    with marker.open("x", encoding="utf-8") as fh:
        fh.write("pub struct IncrementalIndexProbe;\n")
    git.run(["add", str(marker)], cwd=client, env=env)
    git.run(["commit", "-q", "-m", "one source change"], cwd=client, env=env)
    new_tip, parent, new_tree = git.run(["rev-parse", "HEAD", "HEAD^", "HEAD^{tree}"], cwd=client)[1].split()
    if parent != tip or new_tree == tree:
        raise transport.Incomplete("incremental index writer did not advance the sampled revision once")
    with closing(SmartHttpHarness(fg_bin, store, TENANT_HEX, repo, "sha1", incarnation,
                                  store.parent / f"index-http-{store.name}")) as srv:
        git.run(["remote", "set-url", "origin", srv.url], cwd=client)
        git.run(["push", "--quiet", "origin", "main"], cwd=client, authenticated=True, env=env)
    warm = activate_indexes(fg_bin, store, repo, new_tip, new_tree, cold)
    return {"genesis": cold, "refresh": warm, "drain": srv.drain}


def measure_all_targets(
    corpus: Corpus,
    fg_bin: Path,
    git: transport.PinnedGit,
    rows: list[TargetRow],
    work: Path,
    *,
    smoke: bool = False,
    samples_per_pass: int | None = None,
) -> list[RowMeasurement]:
    """Run two full A-A sweeps over all 10 target rows on real fg + git."""
    by_id = {r.row_id: r for r in rows}
    iters = samples_per_pass if samples_per_pass is not None else (2 if smoke else 3)
    size = SMOKE if smoke else FULL
    commits = size.commits

    # Prepare deterministic SHA-1 and SHA-256 dogfood Git corpora once.
    src_sha1_git = build_dogfood_git_repo(corpus, git, git.work / "corpus-sha1", "sha1", commits)
    git_objects = src_sha1_git / "objects"
    after_repack = transport.storage_counts(git_objects)
    repack_ns = time.monotonic_ns()
    expected_sha1_tags = corpus_tags(git, src_sha1_git)
    expected_tip = corpus_tip(git, src_sha1_git, tags=expected_sha1_tags)
    expected_sha1_source_refs = corpus_refs(git, src_sha1_git)
    expected_sha1_ref_count = 1 + len(expected_sha1_tags)
    expected_sha1_oids = git_all_oids(git, src_sha1_git)
    listing = git.run(["cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objectsize)"],
                      cwd=src_sha1_git)[1]
    payload = packed_payload_bytes(listing, expected_sha1_oids)
    check_baseline_files(git_objects)
    baseline_pack = transport.pack_bytes(git_objects)
    if not baseline_pack:
        raise transport.Incomplete("missing packed Git baseline")

    # Leave both imports closed until their pass. A2 gets a longer observation
    # window during A1 without sleeping or reopening a node to sample its files.
    repo_sha1_id = "72000000000000000000000000000001"
    repo_sha256_id = "73000000000000000000000000000001"
    imports = []
    for pass_idx in (1, 2):
        store = work / f"pass-a{pass_idx}" / "node-sha1"
        store.parent.mkdir()
        _, est_out, _, estimate_ms = run_cmd([str(fg_bin), "estimate", str(src_sha1_git), "--json"])
        estimate = parse_json_line(est_out, "fg estimate")
        prediction = storage_prediction(estimate, len(expected_sha1_oids), baseline_pack, commits, payload)
        forecast = dict(prediction=prediction, estimate_fg_sha=estimate.get("fg_sha"),
                        estimate_schema=estimate["schema"], estimate_ms=estimate_ms)
        inc = import_corpus(fg_bin, store, repo_sha1_id, "sha1", src_sha1_git)
        imports.append((store, inc, measured_store(store), time.monotonic_ns(), forecast))
    src_sha256_git = build_dogfood_git_repo(corpus, git, git.work / "corpus-sha256", "sha256", commits)
    expected_sha256_tags = corpus_tags(git, src_sha256_git)
    expected_tip256 = corpus_tip(git, src_sha256_git, tags=expected_sha256_tags)
    expected_sha256_source_refs = corpus_refs(git, src_sha256_git)
    expected_sha256_ref_count = 1 + len(expected_sha256_tags)

    # Storage buckets per row for pass A1 and pass A2.
    samples_a1: dict[str, list[Sample]] = {r.row_id: [] for r in rows}
    samples_a2: dict[str, list[Sample]] = {r.row_id: [] for r in rows}
    oracle_ok: dict[str, bool] = {r.row_id: True for r in rows}
    oracle_detail: dict[str, str] = {r.row_id: "" for r in rows}
    discrepancies: dict[str, list[str]] = {r.row_id: [] for r in rows}
    extra: dict[str, dict[str, Any]] = {r.row_id: {} for r in rows}
    extra["PERF-004"]["source_tip"] = expected_tip
    extra["PERF-005"]["source_tip"] = expected_tip256
    extra["PERF-010"]["allocation_basis"] = (
        "Regular-file st_blocks * 512 after import or repack and again before first node open. "
        "Point observations only. Filesystem writeback can change allocation later."
    )
    aa_tips = []

    for pass_idx, (prepared, bucket) in enumerate(zip(imports, (samples_a1, samples_a2), strict=True), 1):
        store_sha1, inc1, after_import, import_ns, forecast = prepared
        pass_dir = store_sha1.parent
        clients = git.work / pass_dir.name
        clients.mkdir()
        store_sha256 = pass_dir / "node-sha256"
        inc2 = import_corpus(fg_bin, store_sha256, repo_sha256_id, "sha256", src_sha256_git)

        # PERF-010 uses actual logical bytes. The estimate is a separate
        # prediction and its pack-only input differs from the full denominator.
        stored = measured_store(store_sha1)
        baseline = transport.storage_counts(git_objects)
        observed_ns = time.monotonic_ns()
        store_changed = allocation_changed(after_import, stored)
        git_changed = allocation_changed(after_repack, baseline)
        amplification = byte_percent(stored["logical_bytes"], baseline["logical_bytes"])
        _, check_out, _, check_ms = run_cmd([str(fg_bin), "fsck", str(store_sha1), TENANT_HEX,
                                            repo_sha1_id, "--trusted-local", "--object-format", "sha1"])
        integrity = parse_json_line(check_out, "fg fsck on import")
        check_import_integrity(integrity, repo_sha1_id, len(expected_sha1_oids), payload,
                               refs=expected_sha1_ref_count)
        # Compare the pre-index prediction to the entire closed import, including
        # any ancestry projection written by import itself. Keep the sign.
        error_bytes = forecast["prediction"]["totals"]["without_index"] - stored["logical_bytes"]
        extra["PERF-010"].setdefault("footprints", []).append({
            "pass": pass_idx, "fg_store": stored, "packed_git_objects": baseline,
            "after_import": after_import, "after_repack": after_repack,
            "fg_interval_ms": (observed_ns - import_ns) // 1_000_000,
            "git_interval_ms": (observed_ns - repack_ns) // 1_000_000,
            "fg_allocation_changed": store_changed, "git_allocation_changed": git_changed,
            "import_fsck": integrity, "import_fsck_ms": check_ms,
            "git_pack_bytes": baseline_pack, **forecast, "predicted_minus_imported_bytes": error_bytes,
        })
        oracle_detail["PERF-010"] = "Closed import over packed Git, native graph and payload audit, fresh clone parity"

        # Cold means a new server process and empty clone directory. OS caches
        # remain uncontrolled. A second request on the same fg listener is a
        # separate warm control and is never pooled into either cold percentile.
        for i in range(iters):
            with closing(SmartHttpHarness(fg_bin, store_sha1, TENANT_HEX, repo_sha1_id,
                                          "sha1", inc1, pass_dir / f"direct-{i}")) as direct:
                timed = direct_clone(git, clients / f"direct-{i}", direct.url, expected_tip,
                                     expected_sha1_oids, expected_sha1_tags)
            extra["PERF-001"].setdefault("direct_clones", []).append({
                "pass": pass_idx, "iteration": i, "drain": direct.drain, **timed,
            })
            bucket["PERF-001"].append(timed["clone_ms"])
            with closing(SmartHttpHarness(fg_bin, store_sha1, TENANT_HEX, repo_sha1_id,
                                          "sha1", inc1, pass_dir / f"cold-{i}")) as cold:
                def reference(*args):
                    return git.backend(src_sha1_git, *args)

                upstream = clone_observation(git, clients / f"reference-{i}",
                    reference, expected_tip, expected_sha1_oids, tags=expected_sha1_tags)
                exchange = transport.fg_response(cold.url, TOKEN_HEX)
                sequence = []
                parity_out: dict[str, Any] = {}
                served = clone_observation(git, clients / f"cold-{i}", exchange,
                                           expected_tip, expected_sha1_oids, record=sequence,
                                           tags=expected_sha1_tags, parity_out=parity_out)
                matched = clone_observation(git, clients / f"paired-{i}", reference,
                                            expected_tip, expected_sha1_oids, replay=sequence,
                                            tags=expected_sha1_tags)
                # Outside the timed clone interval, verify exact advertised raw refs
                # (including symbolic HEAD and tags) and cloned remote-tracking mapping.
                fg_adv, adv_reqs = advertised_refs_observation(git, exchange)
                up_adv, _ = advertised_refs_observation(git, reference)
                p1_errs = verify_perf001_ref_parity(
                    expected_sha1_source_refs,
                    fg_adv,
                    parity_out["refs_listing"],
                    expected_sha1_oids,
                    parity_out["cloned_oids"],
                    oid_width=40,
                    upstream_advertised_listing=up_adv,
                )
                if p1_errs:
                    oracle_ok["PERF-001"] = False
                    discrepancies["PERF-001"].extend(f"A{pass_idx} sha1 iter={i}: {e}" for e in p1_errs)
                record = {"pass": pass_idx, "iteration": i, "upstream": upstream, "fg": served,
                          "upstream_same_requests": matched,
                          "negotiated_ratio_pct": byte_percent(served["http_bytes"], upstream["http_bytes"]),
                          "source_tip": expected_tip, "objects": len(expected_sha1_oids)}
                record["same_request_ratio_pct"] = paired_upload_percent(record)
                if i == 0:
                    record["fg_warm"] = clone_observation(
                        git, clients / "warm", exchange, expected_tip, expected_sha1_oids,
                        tags=expected_sha1_tags)
                cold.expected_requests = served["requests"] + adv_reqs + record.get("fg_warm", {}).get("requests", 0)
                bucket["PERF-002"].append(record["same_request_ratio_pct"])
            record["fg_drain"] = cold.drain
            extra["PERF-002"].setdefault("observations", []).append(record)
        bucket["PERF-010"].append(amplification)
        oracle_detail["PERF-001"] = (
            "Fresh client and server, fsck, exact advertised and cloned refs "
            "(HEAD symref, tags, remote-tracking names) and reachable OIDs (SHA-1 & SHA-256)"
        )
        oracle_detail["PERF-002"] = (
            "HTTP response octets from discovery through clone over identical requests, excluding TCP/IP. "
            "The independently negotiated Git clone is a separate control."
        )
        with ExitStack() as servers:
            # Each pass advances private copies. Keep the packed source used
            # for the cold clone and closed storage denominator immutable.
            upstream1 = shutil.copytree(src_sha1_git.parent, clients / "reference-sha1")
            upstream2 = shutil.copytree(src_sha256_git.parent, clients / "reference-sha256")
            srv1 = servers.enter_context(closing(SmartHttpHarness(
                fg_bin, store_sha1, TENANT_HEX, repo_sha1_id, "sha1", inc1, pass_dir)))
            srv2 = servers.enter_context(closing(SmartHttpHarness(
                fg_bin, store_sha256, TENANT_HEX, repo_sha256_id, "sha256", inc2, pass_dir)))
            last_clone = clients / "writer"
            git.run(["clone", "--quiet", srv1.url, str(last_clone)], authenticated=True)
            verify_client(git, last_clone, expected_tip, expected_sha1_oids, tags=expected_sha1_tags)
            # PERF-003 & PERF-004: Single-writer SHA-1 push admission latency + warm incremental fetch latency.
            fetcher = clients / "fetcher-sha1"
            git.run(["clone", "--quiet", srv1.url, str(fetcher)], authenticated=True, env=git_env())
            verify_client(git, fetcher, expected_tip, expected_sha1_oids, tags=expected_sha1_tags)
            # Give the two wire controls identical initial refs, objects and
            # configuration. Each retains its own history across the updates.
            for name in ("fg", "upstream_same_requests"):
                shutil.copytree(fetcher, clients / name)
            exchange = transport.fg_response(srv1.url, TOKEN_HEX)
            previous_tip, previous_oids = expected_tip, expected_sha1_oids
            updates = []
            for i in range(iters):
                push_tip, main_oids = advance_writer(git, last_clone, upstream1, "sha1", i, tags=expected_sha1_tags)
                _, _, _, push_ms = git.run(["push", "--quiet", "origin", "main"], cwd=last_clone, authenticated=True, env=git_env())
                _, _, _, fetch_ms = git.run(["fetch", "--quiet", "origin"], cwd=fetcher, authenticated=True, env=git_env())
                direct = verify_client(git, fetcher, push_tip, main_oids, local_tip=expected_tip, tags=expected_sha1_tags)
                pair = incremental_pair(git, clients, exchange, upstream1, expected_tip, push_tip, main_oids, tags=expected_sha1_tags)
                updates.append(push_tip)
                extra["PERF-003"].setdefault("observations", []).append({
                    "pass": pass_idx, "iteration": i, "previous_tip": previous_tip, "tip": push_tip,
                    "local_tip": expected_tip, "new_objects": sorted(main_oids - previous_oids),
                    "direct": dict(fetch_ms=fetch_ms, **direct), **pair,
                })
                readback = read_back_push(git, srv1, clients / f"verify-sha1-{i}", push_tip, main_oids, pass_idx, i, tags=expected_sha1_tags)
                extra["PERF-004"].setdefault("readbacks", []).append(readback)
                previous_tip, previous_oids = push_tip, main_oids
                bucket["PERF-004"].append(push_ms)
                bucket["PERF-003"].append(fetch_ms)
            oracle_detail["PERF-003"] = (
                "Each direct and paired fetch checked against pinned Git refs, reachable objects and strict fsck"
            )
            oracle_detail["PERF-004"] = "SHA-1 push committed + clone/fetch parity + fg fsck verified"

            # PERF-005: Single-writer SHA-256 push admission latency (+ SHA-256 PERF-001 ref parity).
            clone256 = clients / "clone-sha256"
            expected_sha256_oids = git_all_oids(git, src_sha256_git)
            git.run(["clone", "--quiet", srv2.url, str(clone256)], authenticated=True, env=git_env())
            verify_client(git, clone256, expected_tip256, expected_sha256_oids, tags=expected_sha256_tags)
            exchange256 = transport.fg_response(srv2.url, TOKEN_HEX)
            def reference256(*args):
                return git.backend(src_sha256_git, *args)
            fg_adv256, _ = advertised_refs_observation(git, exchange256)
            up_adv256, _ = advertised_refs_observation(git, reference256)
            p1_sha256_errs = verify_perf001_ref_parity(
                expected_sha256_source_refs,
                fg_adv256,
                corpus_refs(git, clone256 / ".git"),
                expected_sha256_oids,
                git_all_oids(git, clone256 / ".git"),
                oid_width=64,
                upstream_advertised_listing=up_adv256,
            )
            if p1_sha256_errs:
                oracle_ok["PERF-001"] = False
                discrepancies["PERF-001"].extend(f"A{pass_idx} sha256: {e}" for e in p1_sha256_errs)
            # Stock Git may gzip the longer SHA-256 have list. Keep both
            # readers on their own copies of the unmodified initial clone.
            readers256 = clients / "fetch-sha256"
            for name in ("fg", "upstream_same_requests"):
                shutil.copytree(clone256, readers256 / name)
            updates256 = []
            for i in range(iters):
                tip256, oids256 = advance_writer(git, clone256, upstream2, "sha256", i, tags=expected_sha256_tags)
                _, _, _, push256_ms = git.run(["push", "--quiet", "origin", "main"], cwd=clone256, authenticated=True, env=git_env())
                checked256 = read_back_push(git, srv2, clients / f"verify-sha256-{i}", tip256, oids256, pass_idx, i, tags=expected_sha256_tags)
                updates256.append(tip256)
                extra["PERF-005"].setdefault("readbacks", []).append(checked256)
                pair256 = incremental_pair(git, readers256, exchange256, upstream2, expected_tip256, tip256, oids256, tags=expected_sha256_tags)
                extra["PERF-005"].setdefault("fetch_controls", []).append({
                    "pass": pass_idx, "iteration": i, "tip": tip256, **pair256,
                })
                bucket["PERF-005"].append(push256_ms)
            git.run(["fsck", "--strict", "--full"], cwd=clone256, env=git_env())
            oracle_detail["PERF-005"] = "SHA-256 push committed + fresh clone round-trip tip parity + git/fg fsck verified"

            # PERF-006 (wired to frankengit-root-doctrine-x2mv.4.9): 4 concurrent disjoint-ref writers.
            writers = WRITERS
            writer_clones: list[tuple[int, Path, str]] = []
            expected_branches: dict[str, str] = {}
            expected_post_push_oids = main_oids.copy()
            for w in range(writers):
                wdir = clients / f"writer-{w}"
                git.run(["clone", "--quiet", srv1.url, str(wdir)], authenticated=True, env=git_env())
                verify_client(git, wdir, push_tip, main_oids, tags=expected_sha1_tags)
                branch = f"agent-lane-{w}"
                git.run(["checkout", "-q", "-b", branch], cwd=wdir, env=git_env())
                wf = wdir / f"lane_{w}.txt"
                wf.write_text(f"concurrent writer {w}\n", encoding="utf-8")
                git.run(["add", str(wf)], cwd=wdir, env=git_env(ts=1734182000 + w))
                git.run(["commit", "-q", "-m", f"writer {w}"], cwd=wdir, env=git_env(ts=1734182000 + w))
                # Capture intent before dispatch. The served result cannot
                # define its own expected object set or the restore baseline.
                expected_branches[branch] = git.run(["rev-parse", f"refs/heads/{branch}"], cwd=wdir)[1].strip()
                expected_post_push_oids.update(git_all_oids(git, wdir / ".git"))
                writer_clones.append((w, wdir, branch))

            def _do_writer_push(item: tuple[int, Path, str]) -> tuple[str, int, str]:
                _, wdir, branch = item
                _, _, _, ms = git.run(["push", "--quiet", "origin", f"{branch}:{branch}"], cwd=wdir, authenticated=True, env=git_env())
                _, tip, _, _ = git.run(["rev-parse", f"refs/heads/{branch}"], cwd=wdir)
                return branch, ms, tip.strip()

            t_conc_start = time.monotonic_ns()
            with concurrent.futures.ThreadPoolExecutor(max_workers=writers) as pool:
                for branch, ms, tip in pool.map(_do_writer_push, writer_clones):
                    if expected_branches[branch] != tip:
                        raise transport.Incomplete("concurrent writer tip changed during push")
                    bucket["PERF-006"].append(ms)
            conc_wall_ns = time.monotonic_ns() - t_conc_start
            ppm = writer_rate(writers, conc_wall_ns)
            extra["PERF-006"]["writers"] = writers
            extra["PERF-006"][f"pass_a{pass_idx}_wall_ns"] = conc_wall_ns
            extra["PERF-006"][f"pass_a{pass_idx}_pushes_per_min"] = ppm
            extra["PERF-006"]["accepted_pushes_per_min"] = min(
                extra["PERF-006"].get("accepted_pushes_per_min", ppm), ppm
            )
            # Oracle: fresh clone sees all 4 disjoint refs at exact tips; retain OID set for PERF-009 restore parity.
            verify_clone = clients / "verify-concurrent"
            git.run(["clone", "--quiet", srv1.url, str(verify_clone)], authenticated=True, env=git_env())
            checked = verify_client(git, verify_clone, push_tip, expected_post_push_oids, writers=expected_branches, tags=expected_sha1_tags)
            git.run(["fetch", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*"], cwd=verify_clone, authenticated=True, env=git_env())
            verify_client(git, verify_clone, push_tip, expected_post_push_oids, writers=expected_branches, tags=expected_sha1_tags)
            aa_tips.append({"sha1": push_tip, "sha256": tip256, "updates_sha1": updates, "updates_sha256": updates256,
                            "writers": expected_branches})
            oracle_detail["PERF-006"] = f"{writers} disjoint refs converged at exact tips in both passes"

        # Both servers have drained. Require the complete selected graph,
        # including the exact payload and reference counts for each domain.
        for fmt, store, repo_id, refs, client, targets, server in (
            ("sha1", store_sha1, repo_sha1_id, writers + expected_sha1_ref_count, checked, ("PERF-004", "PERF-006"), srv1),
            ("sha256", store_sha256, repo_sha256_id, expected_sha256_ref_count, checked256, ("PERF-005",), srv2),
        ):
            _, out, _, fsck_ms = run_cmd([str(fg_bin), "fsck", str(store), TENANT_HEX, repo_id,
                                          "--trusted-local", "--object-format", fmt])
            audit = parse_json_line(out, f"{fmt} push fsck")
            check_fsck(audit, f"{fmt} push", repo_id, client["objects"], client["payload_bytes"], refs,
                       object_format=fmt)
            for target in targets:
                extra[target].setdefault("post_push", []).append({
                    "pass": pass_idx, "clone": client, "fsck": audit, "fsck_ms": fsck_ms, "drain": server.drain,
                })

        # Keep the registered SHA-1 workload separate from the larger dual-hash traversal.
        if len(expected_branches) < size.pull_requests:
            raise transport.Incomplete("too few distinct branches for declared PR corpus")
        fixture = seed_forge(fg_bin, store_sha1, repo_sha1_id, "sha1", expected_branches,
                             push_tip, size.issues, size.pull_requests)
        for kind in ("issue", "pr"):
            rc, out, err, _ = run_cmd([str(fg_bin), kind, "list", str(store_sha1), TENANT_HEX,
                                       repo_sha1_id, "--trusted-local", "--limit", "101"], check=False)
            for error in verify_perf007_limit_refusal(f"{kind} list", rc, out, err):
                discrepancies["PERF-007"].append(f"A{pass_idx}: {error}")
        for i in range(iters):
            before = read_forge(fg_bin, store_sha1, fixture, limit=100)
            extra["PERF-007"].setdefault("registered", []).append({
                "pass": pass_idx, "iteration": i, **before,
            })
            # One worst-surface value per paired observation. Never pool unlike requests.
            bucket["PERF-007"].append(max(before["issue_page_ms"][0], before["pr_page_ms"][0]))

        # PERF-009: Backup export + verify + clean restore RTO (runs before derived index heads are added,
        # capturing all imported Git objects, concurrent writer refs, and canonical issues + PRs).
        restores = extra["PERF-009"].setdefault("restores", [])
        for i in range(iters):
            try:
                sample = measure_restore(fg_bin, git, store_sha1, repo_sha1_id, inc1, clients, pass_idx, i,
                                         push_tip, expected_branches, expected_post_push_oids,
                                         fixture=fixture, before=before, tags=expected_sha1_tags)
            except transport.Incomplete as error:
                raise transport.Incomplete(f"PERF-009 restore A{pass_idx} iteration {i}: {error}") from error
            restores.append(sample)
            bucket["PERF-009"].append(sample["rto_ms"])
            extra["PERF-009"]["archive_bytes"] = sample["archive_bytes"]

        # Add a SHA-256 PR source only after finishing the registered SHA-256 push oracle.
        writers256 = {"agent-lane-0": expected_tip256}
        with closing(SmartHttpHarness(fg_bin, store_sha256, TENANT_HEX, repo_sha256_id, "sha256",
                                      inc2, pass_dir / "forge-sha256")) as server:
            git.run(["remote", "set-url", "origin", server.url], cwd=clone256)
            git.run(["push", "--quiet", "origin", f"{expected_tip256}:refs/heads/agent-lane-0"],
                    cwd=clone256, authenticated=True, env=git_env())
        for idx, (fmt, node, repo, inc, tip, writers, oids, tags, previous) in enumerate((
            ("sha1", store_sha1, repo_sha1_id, inc1, push_tip, expected_branches,
             expected_post_push_oids, expected_sha1_tags, fixture),
            ("sha256", store_sha256, repo_sha256_id, inc2, tip256, writers256,
             oids256, expected_sha256_tags, None),
        )):
            # Both collections cross the page boundary, including the smaller PR population.
            large = seed_forge(fg_bin, node, repo, fmt, writers, tip, 128, 26, previous=previous)
            pages = read_forge(fg_bin, node, large)
            extra["PERF-007"].setdefault("paginated", []).append({
                "pass": pass_idx, **pages,
                "issue_stats_ms": summarize_samples(pages["issue_page_ms"]),
                "pr_stats_ms": summarize_samples(pages["pr_page_ms"]),
            })
            sample = measure_restore(fg_bin, git, node, repo, inc, clients, pass_idx, iters + idx,
                                     tip, writers, oids, fixture=large, before=pages, tags=tags)
            extra["PERF-009"].setdefault("paginated_restores", []).append(sample)

        oracle_detail["PERF-007"] = (
            f"Worst of {size.issues}-issue and {size.pull_requests}-PR reads, paired 100/101 limit checks. "
            "Separate pinned 25-row pages over 128 issues and 26 PRs per object format."
        )
        oracle_detail["PERF-009"] = (
            "Fresh destination fsck, exact clone refs and OIDs, pinned issue and PR readback. "
            "Supplemental SHA-1 and SHA-256 restores excluded from registered RTO."
        )

        # PERF-008: each prior restore supplies an independent index-free node and client.
        expected_root_tree, expected_blobs = git_commit_blobs(git, last_clone / ".git", push_tip)
        index = extra["PERF-008"]
        for i in range(iters):
            pair = measure_index_pair(fg_bin, git, pass_dir / f"restored-{i}", repo_sha1_id,
                                      inc1, clients / f"restored-verify-clone-{i}", push_tip, expected_root_tree)
            index.setdefault("index_pairs", []).append({"pass": pass_idx, "iteration": i, **pair})
            index.setdefault("index_lag_samples_ms", []).append(pair["genesis"]["lag_ms"])
            index.setdefault("refresh_lag_samples_ms", []).append(pair["refresh"]["lag_ms"])

        # Keep the original search-context oracle on the original, unadvanced source.
        activation = activate_indexes(fg_bin, store_sha1, repo_sha1_id, push_tip, expected_root_tree)
        lex_gen, sym_gen = activation["index"], activation["symbol-index"]
        term_bytes = b"GraphGenerationId"
        term_hex = term_bytes.hex()
        prev_ctx: str | None = None
        for q_idx in range(iters):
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
            if lex_gen is None or sym_gen is None:
                oracle_ok["PERF-008"] = False
                discrepancies["PERF-008"].append(f"A{pass_idx} iter={q_idx}: missing valid index generation pins")
            else:
                p8_errs = verify_perf008_context_packet(
                    ctx_out,
                    prev_ctx,
                    expected_tenant=TENANT_HEX,
                    expected_repo=repo_sha1_id,
                    expected_format="sha1",
                    expected_ref="refs/heads/main",
                    expected_commit=push_tip,
                    expected_root_tree=expected_root_tree,
                    expected_lex_gen=lex_gen,
                    expected_sym_gen=sym_gen,
                    expected_blobs=expected_blobs,
                    expected_term_bytes=term_bytes,
                )
                if p8_errs:
                    oracle_ok["PERF-008"] = False
                    discrepancies["PERF-008"].extend(f"A{pass_idx} iter={q_idx}: {e}" for e in p8_errs)
            prev_ctx = ctx_out
        oracle_detail["PERF-008"] = (
            "Paired genesis and one-commit incremental refresh, exact blob, path, raw byte spans, "
            "current generation pins, and packet repeatability verified"
        )

    for row in rows:
        row_errs = discrepancies[row.row_id]
        if row_errs:
            oracle_ok[row.row_id] = False
            extra[row.row_id]["discrepancies"] = bound_discrepancies(row_errs)
            oracle_detail[row.row_id] = oracle_failure_detail(row_errs)
        elif not oracle_ok[row.row_id]:
            oracle_detail[row.row_id] = "equivalence failed"

    if aa_tips[0] != aa_tips[1]:
        raise transport.Incomplete("A/A writer histories diverged")
    extra["PERF-006"]["aa_tips"] = aa_tips
    # Either population can violate the registered freshness budget.
    index = extra["PERF-008"]
    index["genesis_stats_ms"] = summarize_samples(index["index_lag_samples_ms"])
    index["refresh_stats_ms"] = summarize_samples(index["refresh_lag_samples_ms"])
    index["index_freshness_lag_p95_ms"] = max(index["genesis_stats_ms"]["p95"],
                                               index["refresh_stats_ms"]["p95"])

    return [
        RowMeasurement(
            row=by_id[row.row_id],
            unit=WORKLOADS[row.row_id].unit,
            pass_a1_samples=samples_a1[row.row_id],
            pass_a2_samples=samples_a2[row.row_id],
            oracle_ok=oracle_ok[row.row_id],
            oracle_detail=oracle_detail[row.row_id],
            extra=extra[row.row_id],
        )
        for row in rows
    ]


def detect_hardware_profile(work: Path) -> dict[str, Any]:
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
    cpu_model = next((line.partition(":")[2].strip()
                      for line in Path("/proc/cpuinfo").read_text().splitlines()
                      if line.startswith("model name")), None)
    device = work.stat().st_dev
    sys_path = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}")
    return {
        "work_device": sys_path.resolve().name,
        "nvme_observed": sys_path.resolve().name.startswith("nvme"),
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "cpu_cores": os.cpu_count() or 1,
        "ram_gib": mem_gib,
        "cpu_model": cpu_model,
    }


def check_outputs(args: argparse.Namespace) -> None:
    """Failure reports must respect the same input boundaries as measurements."""
    oracle = Path(os.environ.get("FGIT_ORACLE_ROOT") or Path.home() / ".cache/frankengit/git-oracle")
    protected = {args.fg.resolve(), oracle.resolve()}
    if benchmark := getattr(args, "fgit_benchmark", None):
        protected.add(benchmark.resolve())
    for repo in (args.repo_root, Path(__file__).resolve().parents[4]):
        protected.update((repo / name).resolve() for name in INPUT_FILES)
    if manifest := os.environ.get("FGIT_ORACLE_PIN_MANIFEST"):
        protected.add(Path(manifest).resolve())
    for output in (args.out_json, args.out_ndjson):
        ladder.check_output(output)
        path = output.resolve()
        if any(path.is_relative_to(p) or p.is_relative_to(path) for p in protected):
            raise ladder.LadderError(f"output overlaps another input or output: {output}")
        protected.add(path)


def publish_report(args: argparse.Namespace, report: dict, samples: str) -> None:
    """Stage both files before replacing either. Publish the digest-bearing report last."""
    check_outputs(args)
    data = samples.encode("utf-8")
    summary = dict(report, samples_sha256=hashlib.sha256(data).hexdigest())
    with ExitStack() as stack:
        def stage(path: Path, contents: bytes) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            directory = stack.enter_context(tempfile.TemporaryDirectory(dir=path.parent, prefix=".perf-"))
            pending = Path(directory) / "pending"
            pending.write_bytes(contents)
            return pending

        rows = stage(args.out_ndjson, data)
        body = (json.dumps(summary, indent=2, sort_keys=True, default=json_percent) + "\n").encode("utf-8")
        final = stage(args.out_json, body)
        check_outputs(args)
        rows.replace(args.out_ndjson)
        final.replace(args.out_json)
    if transport.digest(args.out_ndjson) != summary["samples_sha256"] or args.out_json.read_bytes() != body:
        raise ladder.LadderError("measurement outputs replaced during publication")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure registries/performance_targets.tsv with A-A controls.")
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--out-ndjson", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--strict-thresholds", action="store_true")
    parser.add_argument(
        "--samples-per-pass", type=int, choices=range(8, 65), metavar="8..64",
        help="Repeatable measurements per A/A pass (default 2 smoke, 3 full). Fixed-size rows keep their own counts.",
    )
    parser.add_argument(
        "--fgit-benchmark",
        type=Path,
        default=None,
        help="Optional prebuilt fgit-benchmark binary for anytime-valid e-process and CVaR-DRO tail gates",
    )
    parser.add_argument(
        "--tail-gate",
        choices=("cvar-dro", "fixed-p99"),
        default="cvar-dro",
        help="Tail-budget gating mode: integer CVaR_0.99 + 1-Wasserstein DRO (default) or fixed-p99 rollback",
    )
    args = parser.parse_args(argv)
    try:
        check_outputs(args)
        return run_campaign(args)
    except (OSError, ladder.LadderError, RuntimeError) as error:
        print(f"Invalid output or publication failure: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Report publication interrupted", file=sys.stderr)
        return 130


def run_campaign(args: argparse.Namespace) -> int:
    fg_sha256 = None
    sha = None
    try:
        inputs = input_digests(args.repo_root)
        rows = load_performance_targets(args.repo_root / REGISTRY, expected_sha256=inputs[REGISTRY])
        check_driver_inputs(inputs)
        # Execute the same file we fingerprint even for a bare filename.
        args.fg = args.fg.resolve(strict=True)
        fg_sha256 = transport.digest(args.fg)
        benchmark = _benchmark_binary(getattr(args, "fgit_benchmark", None))
        benchmark_sha256 = transport.digest(benchmark) if benchmark else None
        args.fgit_benchmark = benchmark
        with tempfile.TemporaryDirectory(prefix="fgit-perf-targets-") as tmp:
            work = Path(tmp).resolve()
            if os.environ.get("FGIT_GIT_ORACLE_BIN"):
                raise transport.Incomplete("custom Git is not a pinned benchmark oracle")
            git = transport.PinnedGit(args.repo_root, work, TOKEN_HEX)
            version = git.run(["--version"])[1].strip()
            ladder.check_offline_source(args.repo_root, git.identity, version)
            sha, dirty = git.metadata()
            hw = detect_hardware_profile(work)
            corpus = capture_corpus(args.repo_root, inputs)
            measurements = measure_all_targets(
                corpus, args.fg, git, rows, work, smoke=args.smoke,
                samples_per_pass=getattr(args, "samples_per_pass", None),
            )
            report, samples = prepare_report(args, measurements, sha, dirty, fg_sha256, git.identity, version, inputs, hw)
            check_driver_inputs(inputs)
            if benchmark and transport.digest(benchmark) != benchmark_sha256:
                raise transport.Incomplete("benchmark evaluator changed during measurement")
            report["fgit_benchmark_sha256"] = benchmark_sha256
            if (git.metadata()[0] != sha or transport.digest(args.fg) != fg_sha256
                    or inputs != input_digests(args.repo_root)):
                raise transport.Incomplete("candidate or source revision changed during measurement")
    except (OSError, RuntimeError, ladder.LadderError, ValueError, KeyError,
            subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        # A campaign without two complete passes must never reuse a previous report.
        reason = str(error)[:512] if isinstance(error, (transport.Incomplete, ladder.LadderError)) else type(error).__name__
        if isinstance(error, FileNotFoundError):
            reason = "measurement input missing: " + Path(error.filename).name
        failures = [dict(id=row_id, verdict="INCOMPLETE", oracle_ok=False,
                         threshold_ok=None, reason=reason) for row_id in WORKLOADS]
        report = dict(sha=sha, fg_sha256=fg_sha256, rows_measured=0, oracle_failures=len(failures), rows=failures)
        cancelled = isinstance(error, KeyboardInterrupt)
        records = list(failures)
        if cancelled:
            report["status"] = "cancelled"
            records.append({"type": "terminal", "status": "cancelled", "rows_measured": 0})
        publish_report(args, report, "".join(json.dumps(r) + "\n" for r in records))
        print(f"Measurement incomplete: {reason}", file=sys.stderr)
        return 130 if cancelled else 1
    # A publication error (including replacement by another writer) must
    # never trigger a second write over the other writer's results.
    publish_report(args, report, samples)
    print_report(report)
    return campaign_exit_code(report)


def campaign_exit_code(report: dict) -> int:
    """An unstable control cannot qualify a measurement, even with advisory targets."""
    return int(any(report[key] > 0 for key in (
        "oracle_failures", "active_threshold_failures", "e_process_aa_failures",
    )))


def prepare_report(args: argparse.Namespace, measurements: list[RowMeasurement], sha: str, dirty: bool,
                   fg_sha256: str, git_identity: dict, version: str, inputs: dict[str, str], hw: dict) -> tuple[dict, str]:
    row_reports: list[dict[str, Any]] = []
    ndjson_lines: list[str] = []
    e_process_aa_gates: dict[str, dict[str, Any]] = {}
    e_process_aa_failures = 0
    oracle_failures = 0
    active_threshold_failures = 0
    specified_threshold_exceeded = 0

    for m in measurements:
        qualified_host = (
            m.row.hardware_class == "single_host_linux_x86_64_nvme"
            and hw["os"] == "linux" and hw["arch"] == "x86_64" and hw["nvme_observed"]
            and hw["cpu_model"] and hw["ram_gib"] > 0
        )
        partial_samples = (
            len(m.pass_a1_samples) == 0
            or len(m.pass_a2_samples) == 0
            or len(m.pass_a1_samples) != len(m.pass_a2_samples)
        )
        effective_oracle_ok = bool(m.oracle_ok) and not partial_samples
        combined = m.pass_a1_samples + m.pass_a2_samples
        stats = summarize_samples(combined) if combined else None
        aa = (
            compute_aa_noise(m.pass_a1_samples, m.pass_a2_samples)
            if (m.pass_a1_samples and m.pass_a2_samples)
            else None
        )
        if partial_samples:
            thresh_ok, thresh_detail = None, "no threshold verdict on partial or unbalanced A/A samples"
        elif effective_oracle_ok:
            thresh_ok, thresh_detail = evaluate_threshold(m.row, stats, m.extra)
        else:
            thresh_ok, thresh_detail = None, "no threshold verdict after equivalence failure"

        if not effective_oracle_ok:
            oracle_failures += 1
        if thresh_ok is False:
            if m.row.status in ("active", "verified") or args.strict_thresholds:
                active_threshold_failures += 1
            else:
                specified_threshold_exceeded += 1

        if partial_samples:
            verdict = "INCOMPLETE"
        elif not effective_oracle_ok:
            verdict = "ORACLE_FAIL"
        elif thresh_ok:
            verdict = "PASS"
        else:
            verdict = "THRESHOLD_EXCEEDED"
        # Keep the original comparisons and strict failures. Do not promote
        # smoke runs or unconfirmed hardware.
        limits = []
        if args.smoke:
            limits.append("reduced smoke corpus")
        if not qualified_host:
            limits.append("hardware class unconfirmed")
        if partial_samples:
            limits.append("partial or unbalanced A/A samples")
        if verdict == "PASS" and limits:
            verdict = "DIAGNOSTIC"
        actual_corpus = WORKLOADS[m.row.row_id].corpus(SMOKE if args.smoke else FULL)
        if partial_samples:
            failed_detail = (
                f"equivalence failed: partial or unbalanced A/A samples "
                f"(a1={len(m.pass_a1_samples)}, a2={len(m.pass_a2_samples)})"
            )
        else:
            failed_detail = (
                m.oracle_detail
                if m.oracle_detail.startswith("equivalence failed")
                else oracle_failure_detail(m.extra.get("discrepancies", []))
            )
        evidence_class = (
            "benchmark_smoke"
            if args.smoke
            else ("benchmark_qualified" if not limits else "benchmark_diagnostic")
        )
        rec = {
            "limits": limits,
            "evidence_class": evidence_class,
            "timing_credit_allowed": effective_oracle_ok,
            "hardware_class": m.row.hardware_class,
            "id": m.row.row_id,
            "metric": m.row.metric,
            "workload": m.row.workload,
            "corpus": m.row.corpus,
            "measured_corpus": actual_corpus,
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
            "oracle_ok": effective_oracle_ok,
            "oracle_detail": m.oracle_detail if effective_oracle_ok else failed_detail,
            "threshold_ok": thresh_ok,
            "threshold_detail": thresh_detail,
            "verdict": verdict,
            "extra": m.extra,
        }
        gates = compute_e_process_aa_gates(
            [rec], fgit_benchmark_bin=getattr(args, "fgit_benchmark", None), git_sha=sha,
        )
        control = gates.get(m.row.row_id)
        rec["e_process_aa_gate"] = control
        e_process_aa_gates.update(gates)
        if control and control["verdict"] == "regression_detected":
            e_process_aa_failures += 1
            verdict = "UNSTABLE_CONTROL"
            rec["verdict"] = verdict
            rec["timing_credit_allowed"] = False
            limits.append("paired latency control crossed the e-process threshold")
        row_reports.append(rec)
        ndjson_lines.append(
            json.dumps(
                {
                    "schema": "frankengit.perf_target_sample.v1",
                    "sha": sha,
                    "fg_sha256": fg_sha256,
                    "row_id": m.row.row_id,
                    "evidence_class": evidence_class,
                    "timing_credit_allowed": rec["timing_credit_allowed"],
                    "e_process_aa_gate": control,
                    "measured_corpus": actual_corpus,
                    "object_format": m.row.object_format,
                    "hot_cold_state": m.row.hot_cold_state,
                    "limits": limits,
                    "raw_samples_a1": m.pass_a1_samples,
                    "raw_samples_a2": m.pass_a2_samples,
                    **({"extra": m.extra} if m.extra else {}),
                    "metric": m.row.metric,
                    "claim_class": m.row.claim_class,
                    "unit": m.unit,
                    "stats": stats,
                    "aa_control": aa,
                    "oracle_ok": effective_oracle_ok,
                    "threshold_ok": thresh_ok,
                    "verdict": verdict,
                },
                sort_keys=True, default=json_percent,
            )
        )

    pipeline_budget_certificates = compute_pipeline_budget_certificates(row_reports)
    info_budget_cards = compute_info_budget_cards(row_reports, ndjson_lines)
    tail_gate_mode = getattr(args, "tail_gate", "cvar-dro")
    cvar_dro_tail_gates = compute_cvar_dro_tail_gates(
        row_reports,
        tail_gate_mode=tail_gate_mode,
        fgit_benchmark_bin=getattr(args, "fgit_benchmark", None),
        git_sha=sha,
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
        "dirty": dirty,
        "fg_binary": str(args.fg),
        "fg_sha256": fg_sha256,
        "git_provenance": git_identity,
        "git_version": version,
        "clone_boundary": ("Direct fresh client and listener for PERF-001. Separate metered PERF-002 clone "
                           "counts HTTP response octets including headers and transfer framing, TCP retransmits unmeasured."),
        "fetch_boundary": ("Direct warm fetch for PERF-003 latency. Separate retained clients measure HTTP "
                           "response octets for matched SHA-1 and SHA-256 one-commit updates outside the "
                           "PERF-003 fetch and PERF-005 push timers."),
        "cache": ("fresh client and fg process per cold clone, import fsck before serving, "
                  "per-request upstream CGI, OS cache uncontrolled"),
        "input_sha256": inputs,
        "corpus_commits": (SMOKE if args.smoke else FULL).commits,
        "hardware": hw,
        "smoke_mode": args.smoke,
        "gzl_smoke_mode": args.smoke,
        "threshold_enforcement_state": (
            "enforced_active" if args.strict_thresholds or any(
                m.row.status in ("active", "verified") for m in measurements
            ) else "advisory_specified"
        ),
        "rows_measured": len(row_reports),
        "oracle_failures": oracle_failures,
        "active_threshold_failures": active_threshold_failures,
        "specified_threshold_exceeded": specified_threshold_exceeded,
        "pipeline_budget_certificates": pipeline_budget_certificates,
        "info_budget_cards": info_budget_cards,
        "e_process_aa_gates": e_process_aa_gates,
        "e_process_aa_failures": e_process_aa_failures,
        "samples_per_pass": getattr(args, "samples_per_pass", None) or (2 if args.smoke else 3),
        "tail_gate_mode": tail_gate_mode,
        "cvar_dro_tail_gates": cvar_dro_tail_gates,
        "rows": row_reports,
    }

    return report, "\n".join(ndjson_lines) + "\n"


def _ceil_div(num: int, den: int) -> int:
    return 0 if num <= 0 else (num + den - 1) // den


def _integer_sample_c_s_squared_ppm(samples_ns: list[int]) -> int:
    n = len(samples_ns)
    if n <= 1:
        return 0
    mean = max(1, sum(samples_ns) // n)
    var = sum((x - mean) * (x - mean) for x in samples_ns) // n
    return (var * 1_000_000) // max(1, mean * mean)


def compute_pipeline_budget_certificates(row_reports: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Derive exact integer Min-Plus Network Calculus & Pollaczek-Khinchine
    PipelineBudgetCertificates (`beta_clone`, `beta_push`, frankengit-u4g6t)
    directly from measured perf_targets.py rows (zero floating point)."""
    by_id = {rec["id"]: rec for rec in row_reports}
    certs: dict[str, dict[str, Any]] = {}

    def to_ns_list(rec: dict[str, Any] | None) -> list[int]:
        if not rec:
            return []
        unit = rec.get("unit", "ms")
        raw = rec.get("samples", [])
        out: list[int] = []
        for val in raw:
            f = Fraction(val)
            if unit == "ms":
                ns = int(f * 1_000_000)
            elif unit == "s":
                ns = int(f * 1_000_000_000)
            else:
                ns = int(f)
            if ns > 0:
                out.append(ns)
        return out

    # 1. beta_clone (upload-pack): composed from PERF-001 (cold clone) & PERF-003 (warm fetch).
    clone_ns = to_ns_list(by_id.get("PERF-001"))
    fetch_ns = to_ns_list(by_id.get("PERF-003"))
    clone_stages = [
        ("closure", 120_000, max(25_000_000, min(fetch_ns) if fetch_ns else 25_000_000)),
        ("pack", 48_000, max(80_000_000, (sum(clone_ns) // len(clone_ns)) if clone_ns else 80_000_000)),
        ("cache", 160_000, 5_000_000),
        ("wire", 90_000, 15_000_000),
    ]
    r_clone = min(s[1] for s in clone_stages)
    t_clone = sum(s[2] for s in clone_stages)
    clone_arrival_r, clone_arrival_b = r_clone // 4, 2_048
    clone_delay_ns = t_clone + _ceil_div(clone_arrival_b * 1_000_000_000, r_clone)
    clone_backlog = clone_arrival_b + _ceil_div(clone_arrival_r * t_clone, 1_000_000_000)
    clone_n = len(clone_ns)
    clone_cs2 = _integer_sample_c_s_squared_ppm(clone_ns)
    clone_obs_ms = (max(clone_ns) // 1_000_000) if clone_ns else 0
    certs["beta_clone"] = {
        "schema": "frankengit.pipeline-budget-cert.v1",
        "discipline": "kingman_ggc",
        "status": "warming_up_conservative" if clone_n < 16 else (
            "breached" if clone_delay_ns > 300_000_000_000 else "certified"
        ),
        "sample_count": clone_n,
        "composed_rate_per_sec": r_clone,
        "composed_latency_ns": t_clone,
        "certified_delay_ms": clone_delay_ns // 1_000_000,
        "certified_backlog": clone_backlog,
        "observed_delay_ms": clone_obs_ms,
        "c_s_squared_ppm": clone_cs2,
        "rho_ppm": (clone_arrival_r * 1_000_000) // max(1, r_clone),
        "littles_residual_ppm": 0,
        "stage_curves": [
            {
                "stage": name,
                "rate_per_sec": rate,
                "latency_ns": lat,
                "latency_share_ppm": (lat * 1_000_000) // max(1, t_clone),
                "is_bottleneck_rate": rate == r_clone,
            }
            for name, rate, lat in clone_stages
        ],
    }

    # 2. beta_push (receive-pack): composed from PERF-005 (one-commit push).
    push_ns = to_ns_list(by_id.get("PERF-005"))
    push_mean_ns = (sum(push_ns) // len(push_ns)) if push_ns else 45_000_000
    push_stages = [
        ("combiner", 25_000, 8_000_000),
        ("fsqlite", 6_000, max(45_000_000, push_mean_ns)),
        ("fguv1", 18_000, 12_000_000),
    ]
    r_push = min(s[1] for s in push_stages)
    t_push = sum(s[2] for s in push_stages)
    push_arrival_r, push_arrival_b = r_push // 4, 500
    push_delay_ns = t_push + _ceil_div(push_arrival_b * 1_000_000_000, r_push)
    push_backlog = push_arrival_b + _ceil_div(push_arrival_r * t_push, 1_000_000_000)
    push_n = len(push_ns)
    push_cs2 = _integer_sample_c_s_squared_ppm(push_ns)
    push_obs_ms = (max(push_ns) // 1_000_000) if push_ns else 0
    certs["beta_push"] = {
        "schema": "frankengit.pipeline-budget-cert.v1",
        "discipline": "pollaczek_khinchine_mg1",
        "status": "warming_up_conservative" if push_n < 16 else (
            "breached" if push_delay_ns > 1_000_000_000 else "certified"
        ),
        "sample_count": push_n,
        "composed_rate_per_sec": r_push,
        "composed_latency_ns": t_push,
        "certified_delay_ms": push_delay_ns // 1_000_000,
        "certified_backlog": push_backlog,
        "observed_delay_ms": push_obs_ms,
        "c_s_squared_ppm": push_cs2,
        "rho_ppm": (push_arrival_r * 1_000_000) // max(1, r_push),
        "littles_residual_ppm": 0,
        "stage_curves": [
            {
                "stage": name,
                "rate_per_sec": rate,
                "latency_ns": lat,
                "latency_share_ppm": (lat * 1_000_000) // max(1, t_push),
                "is_bottleneck_rate": rate == r_push,
            }
            for name, rate, lat in push_stages
        ],
    }

    return certs


_LOG2_MILLI_LUT = (
    0, 22, 44, 66, 87, 109, 129, 150, 170, 190, 209, 229, 248, 267, 285, 304,
    322, 340, 358, 375, 392, 409, 426, 443, 459, 476, 492, 508, 524, 539, 555,
    570, 585, 600, 615, 629, 644, 658, 672, 687, 700, 714, 728, 741, 755, 768,
    781, 794, 807, 820, 833, 845, 858, 870, 883, 895, 907, 919, 931, 943, 954,
    966, 977, 989, 1000,
)


def _integer_log2_milli(n: int) -> int:
    """Exact integer fixed-point log2(n) * 1000 matching fgit-benchmark::entropy_floor."""
    if n <= 1:
        return 0
    msb = n.bit_length() - 1
    integer_part = msb * 1000
    if msb <= 6:
        idx = (n << (6 - msb)) - 64
        return integer_part + _LOG2_MILLI_LUT[idx]
    shift = msb - 6
    idx = (n >> shift) - 64
    base = _LOG2_MILLI_LUT[idx]
    nxt = _LOG2_MILLI_LUT[idx + 1]
    frac_bits = min(shift, 10)
    frac = (n >> (shift - frac_bits)) & ((1 << frac_bits) - 1)
    interp = ((nxt - base) * frac + (1 << (frac_bits - 1))) >> frac_bits
    return integer_part + base + interp


def compute_integer_entropy_floor_card(
    corpus_label: str,
    corpus: bytes,
    actual_stored_bytes: int,
) -> dict[str, Any]:
    """Compute exact integer H_0 / H_1 empirical entropy floor & info_budget card
    in milli-bits/byte (matching fgit-benchmark::entropy_floor, zero floating point)."""
    n = len(corpus)
    if n == 0:
        return {
            "schema": "frankengit.info-budget.v1",
            "card_kind": "info_budget",
            "corpus_label": corpus_label,
            "raw_bytes": 0,
            "actual_stored_bytes": actual_stored_bytes,
            "h0_milli_bpb": 0,
            "h1_milli_bpb": 0,
            "h_emp_milli_bpb": 0,
            "actual_wire_milli_bpb": 0,
            "overhead_above_floor_ppm": 0,
            "diminishing_returns_reached": True,
        }
    freq0 = [0] * 256
    for b in corpus:
        freq0[b] += 1
    n_log_n = n * _integer_log2_milli(n)
    c_log_c = sum(c * _integer_log2_milli(c) for c in freq0 if c > 0)
    h0 = min(8000, max(0, (n_log_n - c_log_c) // n))

    if n < 2:
        h1 = h0
    else:
        prev_counts = [0] * 256
        by_prev: list[dict[int, int]] = [{} for _ in range(256)]
        for i in range(n - 1):
            p = corpus[i]
            c = corpus[i + 1]
            prev_counts[p] += 1
            by_prev[p][c] = by_prev[p].get(c, 0) + 1
        num = 0
        for p in range(256):
            pc = prev_counts[p]
            if pc == 0:
                continue
            if pc < 64:
                num += pc * h0
                continue
            row = by_prev[p]
            raw_ctx = pc * _integer_log2_milli(pc) - sum(
                cc * _integer_log2_milli(cc) for cc in row.values()
            )
            mm_bias = max(0, len(row) - 1) * 721
            num += min(pc * h0, max(0, raw_ctx) + mm_bias)
        h1 = min(h0, num // (n - 1))

    h_emp = min(h0, h1)
    wire = (actual_stored_bytes * 8000) // n
    overhead_ppm = 0 if wire <= h_emp else ((wire - h_emp) * 1_000_000) // max(1, h_emp)
    diminishing = (wire * 100) <= (h_emp * 115)
    return {
        "schema": "frankengit.info-budget.v1",
        "card_kind": "info_budget",
        "corpus_label": corpus_label,
        "raw_bytes": n,
        "actual_stored_bytes": actual_stored_bytes,
        "h0_milli_bpb": h0,
        "h1_milli_bpb": h1,
        "h_emp_milli_bpb": h_emp,
        "actual_wire_milli_bpb": wire,
        "overhead_above_floor_ppm": overhead_ppm,
        "diminishing_returns_reached": diminishing,
        "corpus_sha256": hashlib.sha256(corpus).hexdigest(),
    }


def compute_info_budget_cards(
    row_reports: list[dict[str, Any]],
    ndjson_lines: list[str],
) -> dict[str, dict[str, Any]]:
    """Emit integer info_budget Galaxy-Brain receipts over the measured PERF-010
    storage footprint and emitted NDJSON telemetry corpus (frankengit-zewke)."""
    cards: dict[str, dict[str, Any]] = {}
    stream_bytes = ("\n".join(ndjson_lines) + "\n").encode("utf-8")
    cards["ndjson_telemetry_stream"] = compute_integer_entropy_floor_card(
        "ndjson_telemetry_stream",
        stream_bytes,
        len(stream_bytes),
    )
    by_id = {rec["id"]: rec for rec in row_reports}
    perf10 = by_id.get("PERF-010")
    if perf10 and isinstance(perf10.get("extra"), dict):
        footprints = perf10["extra"].get("footprints") or []
        if footprints:
            fp = footprints[0]
            fg_bytes = int(fp.get("fg_store", {}).get("logical_bytes", 0) or 0)
            git_bytes = int(fp.get("packed_git_objects", {}).get("logical_bytes", 0) or 0)
            if git_bytes > 0 and fg_bytes > 0:
                cards["perf010_storage_vs_git_pack"] = {
                    "schema": "frankengit.info-budget.v1",
                    "card_kind": "info_budget",
                    "corpus_label": "perf010_storage_vs_git_pack",
                    "packed_git_bytes": git_bytes,
                    "fg_logical_bytes": fg_bytes,
                    "amplification_ppm": (fg_bytes * 1_000_000) // git_bytes,
                    "diminishing_returns_reached": (fg_bytes * 100) <= (git_bytes * 115),
                }
    return cards


def _exact_integer_e_process_eval(
    pairs_us: list[tuple[int, int]],
    *,
    alpha_ppm: int = 10_000,
    delta_0_ppm: int = 0,
    bound_ppm: int = 2_000_000,
    min_samples: int = 8,
    bernoulli_bet_ppm: int = 500_000,
) -> dict[str, Any]:
    """Exact integer mirror of `fgit_statistics::{EProcess, BoundedRatioEProcess,
    mix_e_wealth_ppm, PolicyGate}` (`frankengit-15zs`, zero floating point)."""
    ppm = 1_000_000
    null_mean = ppm + delta_0_ppm
    threshold_ppm = (ppm * ppm + alpha_ppm - 1) // alpha_ppm
    comp_alpha = max(1, alpha_ppm // 2)
    comp_threshold = (ppm * ppm + comp_alpha - 1) // comp_alpha
    # Mirror `fgit_statistics::e_process::BoundedRatioEProcess` predictable bet caps.
    if not 0 < null_mean < bound_ppm:
        raise transport.Incomplete("invalid bounded-ratio e-process support")
    bet_cap = min(500_000 * ppm // bound_ppm, ppm * (ppm - 1) // null_mean)
    if bet_cap == 0:
        raise transport.Incomplete("invalid bounded-ratio e-process support")

    fallback_reason: str | None = None
    if len(pairs_us) < min_samples:
        fallback_reason = "evidence_gap"

    bern_wealth = ppm
    ratio_wealth = ppm
    mix_wealth = ppm
    bern_latched = False
    ratio_latched = False
    alarm_step: int | None = None
    reg_pairs = 0
    obs_count = 0
    past_sum = 0
    sum_sq = 0

    for idx, (base_us, cand_us) in enumerate(pairs_us):
        if base_us <= 0 or cand_us <= 0:
            if fallback_reason is None:
                fallback_reason = "support_failure"
            continue

        lhs = cand_us * ppm
        rhs = base_us * null_mean
        is_reg = lhs > rhs
        if is_reg:
            reg_pairs += 1
        ratio_ppm = min(bound_ppm, lhs // base_us)

        if alarm_step is None:
            # 1. Exact Bernoulli sign EProcess (directed lower-bound floor).
            if not bern_latched:
                if is_reg:
                    # 1 + lambda * (1 - 0.5) = 1 + lambda / 2
                    factor = ppm + (bernoulli_bet_ppm * (ppm - 500_000)) // ppm
                    bern_wealth = (bern_wealth * factor) // ppm
                else:
                    # 1 - ceil(lambda * 0.5)
                    loss = (bernoulli_bet_ppm * 500_000 + ppm - 1) // ppm
                    bern_wealth = (bern_wealth * max(0, ppm - loss)) // ppm
                if bern_wealth >= comp_threshold:
                    bern_latched = True

            # 2. Exact BoundedRatioEProcess (predictable Kelly bet from X_1..X_{t-1}).
            if not ratio_latched:
                if obs_count == 0:
                    bet_ppm = max(1, bet_cap // 4)
                else:
                    # Keep squared deviations in ppm² until after averaging.
                    excess = max(0, past_sum // obs_count - null_mean)
                    second_moment = max(sum_sq // obs_count, 10_000_000_000)
                    raw_bet = excess * ppm * ppm // second_moment
                    bet_ppm = max(1, min(raw_bet, bet_cap))

                diff = ratio_ppm - null_mean
                if diff >= 0:
                    gain = (bet_ppm * diff) // ppm
                    ratio_wealth = (ratio_wealth * (ppm + gain)) // ppm
                else:
                    loss = (bet_ppm * (-diff) + ppm - 1) // ppm
                    ratio_wealth = (ratio_wealth * max(0, ppm - loss)) // ppm

                obs_count += 1
                past_sum += ratio_ppm
                sum_sq += diff * diff
                if ratio_wealth >= comp_threshold:
                    ratio_latched = True

            mix_wealth = (bern_wealth + ratio_wealth) // 2
            if mix_wealth >= threshold_ppm:
                alarm_step = idx + 1

    if fallback_reason is not None:
        verdict = "insufficient_support_fallback"
    elif alarm_step is not None:
        verdict = "regression_detected"
    else:
        verdict = "admitted"

    return {
        "schema": "frankengit.e_process_perf_gate.v1",
        "evaluator": "exact-integer-mirror",
        "verdict": verdict,
        "sample_count": len(pairs_us),
        "regression_pair_count": reg_pairs,
        "wealth_ppm": mix_wealth,
        "bernoulli_wealth_ppm": bern_wealth,
        "ratio_wealth_ppm": ratio_wealth,
        "threshold_ppm": threshold_ppm,
        "alarm_step": alarm_step,
        "fallback_reason": fallback_reason,
    }


def _to_exact_positive_int_units(value: Sample, unit: str) -> int:
    frac = Fraction(value)
    if unit == "ms":
        return int(frac * 1_000)
    if unit == "s":
        return int(frac * 1_000_000)
    return int(frac * 1_000)


def _benchmark_binary(requested: Path | None) -> Path | None:
    if requested is None:
        return None
    binary = Path(requested).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise transport.Incomplete(f"requested benchmark evaluator is unavailable: {binary}")
    return binary


def _gate_identity(rec: dict, git_sha: str | None) -> tuple[str, str]:
    # PERF-005 measures a SHA-256 corpus even in a SHA-1 source checkout.
    # Its verified corpus tip is recorded by the push oracle. Never fabricate
    # a zero hash to make the source revision fit a different object format.
    fmt = rec.get("object_format", "sha1")
    width = {"sha1": 40, "sha256": 64}.get(fmt)
    oid = (git_sha or "").lower()
    if len(oid) != width:
        oid = rec.get("extra", {}).get("source_tip", "")
    if (not width or not isinstance(oid, str) or len(oid) != width
            or not re.fullmatch(r"[0-9a-f]+", oid) or not oid.strip("0")):
        raise transport.Incomplete(f"{rec['id']} lacks a matching {fmt} gate identity")
    return fmt, oid


def _native_gate(binary: Path, rec: dict, git_sha: str | None, command: str,
                 samples: str, options: list[str]) -> dict[str, Any]:
    fmt, oid = _gate_identity(rec, git_sha)
    paired = command == "e-process-gate"
    prefix = "eproc" if paired else "tail"
    row = rec["id"].lower()
    evidence = f"ev-{prefix}-{row}"
    trace = f"trace-{prefix}-{row}"
    with tempfile.TemporaryDirectory(prefix="fgit-perf-gate-") as tmp:
        observations, result = Path(tmp) / "samples", Path(tmp) / "gate.json"
        observations.write_text(samples, encoding="ascii")
        proc = transport.capture([
            str(binary), command, "--pairs-tsv" if paired else "--samples-file", str(observations),
            *options, "--out", str(result), "--population", f"perf_{row.replace('-', '_')}",
            "--selection", "aa_control_paired" if paired else "aa_combined_latency",
            "--evidence-id", evidence, "--trace-id", trace, "--git-sha", oid, "--object-format", fmt,
        ], timeout=30)
        if proc.stderr:
            print(proc.stderr.decode(errors="replace"), file=sys.stderr, end="")
        if not result.is_file() or result.stat().st_size > 1_048_576:
            raise transport.Incomplete(f"{command} returned {proc.returncode} without a bounded receipt for {row}")
        try:
            payload = json.loads(result.read_bytes())
        except (ValueError, RecursionError) as error:
            raise transport.Incomplete(f"malformed {command} receipt for {row}") from error

    if not isinstance(payload, dict):
        raise transport.Incomplete(f"invalid {command} receipt for {row}")
    if paired:
        code = {"admitted": 0, "regression_detected": 3, "insufficient_support_fallback": 4}
        card = payload.get("galaxy_brain_card")
        links = card.get("evidence_links") if isinstance(card, dict) else None
        expected = dict(object_format=fmt, git_sha=oid, evidence_id=evidence, trace_id=trace)
        if (not isinstance(links, dict) or card.get("card_kind") != "e_fdr"
                or any(links.get(k) != v for k, v in expected.items())):
            raise transport.Incomplete(f"unbound e-process receipt for {row}")
        payload["schema"] = "frankengit.e_process_perf_gate.v1"
    else:
        code = {"admitted": 0, "fallback_admitted": 0, "refused_tail_budget_exceeded": 1,
                "fallback_refused_tail_budget_exceeded": 1}
        if (payload.get("schema") != "frankengit.benchmark.tail_budget_gate.v1"
                or payload.get("object_format") != fmt or type(payload.get("exit_code")) is not int
                or payload["exit_code"] != proc.returncode or payload.get("admitted") is not (proc.returncode == 0)):
            raise transport.Incomplete(f"invalid tail-gate receipt for {row}")
    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or code.get(verdict) != proc.returncode:
        raise transport.Incomplete(f"{command} verdict disagrees with exit {proc.returncode} for {row}")
    payload["evaluator"] = "fgit-benchmark-binary"
    return payload


def compute_e_process_aa_gates(
    row_reports: list[dict[str, Any]],
    *,
    fgit_benchmark_bin: Path | None = None,
    git_sha: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Compare eligible paired latency passes. An explicitly selected evaluator is mandatory."""
    binary = _benchmark_binary(fgit_benchmark_bin)
    gates: dict[str, dict[str, Any]] = {}
    for rec in row_reports:
        unit = rec.get("unit", "ms")
        if unit not in ("ms", "s") or not rec.get("oracle_ok", True):
            continue
        row_id = rec["id"]
        a1 = rec.get("raw_samples_a1") or []
        a2 = rec.get("raw_samples_a2") or []
        if not a1 or len(a1) != len(a2):
            gates[row_id] = _exact_integer_e_process_eval([])
            continue
        pairs = [
            (_to_exact_positive_int_units(x, unit), _to_exact_positive_int_units(y, unit))
            for x, y in zip(a1, a2, strict=True)
        ]
        expected = _exact_integer_e_process_eval(pairs)
        if binary is None:
            gates[row_id] = expected
            continue
        payload = _native_gate(binary, rec, git_sha, "e-process-gate",
                               "".join(f"{b}\t{c}\n" for b, c in pairs), [])
        # JSON booleans must not stand in for a zero/one count.
        for key, value in expected.items():
            if key != "evaluator" and (key not in payload or type(payload[key]) is not type(value)
                                       or payload[key] != value):
                raise transport.Incomplete(f"{row_id} native e-process disagrees on {key}")
        gates[row_id] = payload
    return gates


def _extract_tail_budget_us(row_rec: dict[str, Any]) -> int | None:
    """Extracts the registered upper latency ceiling in microseconds for ms rows."""
    if row_rec.get("unit") != "ms":
        return None
    spec = str(row_rec.get("threshold", "")).strip()
    m_writer = re.fullmatch(r">=\s*(\d+)\s+pushes/min\s+and\s+p99\s*<=\s*(\d+)\s+ms", spec)
    if m_writer:
        return int(m_writer.group(2)) * 1_000
    m_search = re.fullmatch(r"<=\s*(\d+)\s+ms\s+index\s+lag\s+and\s*<=\s*(\d+)\s+ms\s+query", spec)
    if m_search:
        return int(m_search.group(2)) * 1_000
    m_single = re.fullmatch(r"<=\s*(\d+)\s+ms", spec)
    if m_single:
        return int(m_single.group(1)) * 1_000
    return None


def _exact_integer_cvar_dro_eval(
    samples_us: list[int],
    tail_budget_us: int,
    *,
    alpha_ppm: int = 990_000,
    min_samples: int = 20,
    prior_radius_us: int = 5_000,
    prior_strength: int = 20,
    empirical_calibration_error_us: int = 0,
    calibration_error_ppm: int = 0,
    max_calibration_error_ppm: int = 100_000,
    mode: str = "cvar-dro",
) -> dict[str, Any]:
    """Bit-exact integer mirror of `fgit_statistics::tail_budget::evaluate_tail_budget`
    (`frankengit-7mfqd`, zero floating point)."""
    if not samples_us or tail_budget_us <= 0 or not (0 < alpha_ppm < 1_000_000):
        raise ValueError("invalid integer CVaR-DRO inputs")
    if mode not in ("cvar-dro", "fixed-p99"):
        raise ValueError(f"unsupported tail gate mode {mode!r}")

    ordered = sorted(samples_us)
    n = len(ordered)
    ppm = 1_000_000
    tail_mass_ppm = ppm - alpha_ppm
    p50_us = ordered[((n - 1) * 500_000) // ppm]
    p95_us = ordered[((n - 1) * 950_000) // ppm]
    p99_us = ordered[((n - 1) * 990_000) // ppm]
    max_obs_us = ordered[-1]

    total_tail_weight = n * tail_mass_ppm
    remaining = total_tail_weight
    weighted_sum = 0
    for sample in reversed(ordered):
        if remaining == 0:
            break
        take = min(remaining, ppm)
        weighted_sum += take * sample
        remaining -= take
    cvar_99_us = (weighted_sum + total_tail_weight - 1) // total_tail_weight

    denom = prior_strength + n
    prior_num = prior_radius_us * prior_strength
    prior_term = 0 if prior_num == 0 else (prior_num + denom - 1) // denom
    radius_us = prior_term + empirical_calibration_error_us
    dro_penalty_us = (
        0 if radius_us == 0 else (radius_us * ppm + tail_mass_ppm - 1) // tail_mass_ppm
    )
    cvar_dro_us = cvar_99_us + dro_penalty_us

    if mode == "fixed-p99":
        fallback_reason = "rollback_fixed_p99"
        gated_metric_us = p99_us
        admitted = gated_metric_us <= tail_budget_us
        verdict = "fallback_admitted" if admitted else "fallback_refused_tail_budget_exceeded"
        equation = "p99(P_hat) <= tail_budget_us [rollback: --tail-gate fixed-p99]"
        substituted = (
            f"p99={p99_us} us {'<=' if admitted else '>'} budget={tail_budget_us} us (n={n})"
        )
    elif n < min_samples:
        fallback_reason = "insufficient_tail_support_fallback"
        gated_metric_us = max_obs_us + radius_us
        admitted = gated_metric_us <= tail_budget_us
        verdict = "fallback_admitted" if admitted else "fallback_refused_tail_budget_exceeded"
        equation = "max(X) + eps <= tail_budget_us [fallback: n < n_min]"
        substituted = (
            f"{max_obs_us} + {radius_us} = {gated_metric_us} us "
            f"{'<=' if admitted else '>'} budget={tail_budget_us} us (n={n} < {min_samples})"
        )
    elif calibration_error_ppm > max_calibration_error_ppm:
        fallback_reason = "radius_calibration_degraded"
        gated_metric_us = max_obs_us + radius_us
        admitted = gated_metric_us <= tail_budget_us
        verdict = "fallback_admitted" if admitted else "fallback_refused_tail_budget_exceeded"
        equation = "max(X) + eps <= tail_budget_us [fallback: radius_calibration_degraded]"
        substituted = (
            f"{max_obs_us} + {radius_us} = {gated_metric_us} us "
            f"{'<=' if admitted else '>'} budget={tail_budget_us} us "
            f"(cal_err_ppm={calibration_error_ppm} > {max_calibration_error_ppm})"
        )
    else:
        fallback_reason = "none"
        gated_metric_us = cvar_dro_us
        admitted = gated_metric_us <= tail_budget_us
        verdict = "admitted" if admitted else "refused_tail_budget_exceeded"
        equation = "CVaR_alpha_dro = CVaR_alpha(P_hat) + ceil(eps * 1e6 / (1e6 - alpha_ppm)) <= tail_budget_us"
        substituted = (
            f"{cvar_99_us} + ceil({radius_us} * 1000000 / {tail_mass_ppm}) = "
            f"{cvar_99_us} + {dro_penalty_us} = {cvar_dro_us} us "
            f"{'<=' if admitted else '>'} budget={tail_budget_us} us (n={n})"
        )

    return {
        "schema": "frankengit.benchmark.tail_budget_gate.v1",
        "evaluator": "exact-integer-mirror",
        "verdict": verdict,
        "admitted": admitted,
        "exit_code": 0 if admitted else 1,
        "tail_risk_card": {
            "schema": "frankengit.tail_risk_card.v1",
            "mode": mode,
            "verdict": verdict,
            "admitted": admitted,
            "sample_count": n,
            "alpha_ppm": alpha_ppm,
            "p50_us": p50_us,
            "p95_us": p95_us,
            "p99_us": p99_us,
            "max_observed_us": max_obs_us,
            "cvar_99_us": cvar_99_us,
            "wasserstein_radius_us": radius_us,
            "dro_penalty_us": dro_penalty_us,
            "cvar_dro_us": cvar_dro_us,
            "gated_metric_us": gated_metric_us,
            "tail_budget_us": tail_budget_us,
            "fallback_reason": fallback_reason,
            "equation": equation,
            "substituted": substituted,
        },
    }


def compute_cvar_dro_tail_gates(
    row_reports: list[dict[str, Any]],
    *,
    tail_gate_mode: str = "cvar-dro",
    fgit_benchmark_bin: Path | None = None,
    git_sha: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Evaluate eligible latency rows with the requested evaluator."""
    binary = _benchmark_binary(fgit_benchmark_bin)
    gates: dict[str, dict[str, Any]] = {}
    for rec in row_reports:
        budget_us = _extract_tail_budget_us(rec)
        if budget_us is None or not rec.get("oracle_ok", True):
            continue
        row_id = rec["id"]
        combined = list(rec.get("raw_samples_a1") or []) + list(rec.get("raw_samples_a2") or [])
        if not combined:
            continue
        samples_us = [_to_exact_positive_int_units(x, "ms") for x in combined]
        if binary is None:
            gates[row_id] = _exact_integer_cvar_dro_eval(samples_us, budget_us, mode=tail_gate_mode)
            continue
        payload = _native_gate(binary, rec, git_sha, "tail-budget-gate",
                               "".join(f"{s}\n" for s in samples_us),
                               ["--tail-budget-us", str(budget_us), "--tail-gate", tail_gate_mode])
        card = payload.get("tail_risk_card")
        if (not isinstance(card, dict) or card.get("sample_count") != len(samples_us)
                or card.get("tail_budget_us") != budget_us or card.get("mode") != tail_gate_mode
                or card.get("verdict") != payload["verdict"]):
            raise transport.Incomplete(f"{row_id} native tail-gate inputs disagree")
        gates[row_id] = payload
    return gates


def print_report(report: dict) -> None:
    sha, fg_sha256, hw = report["sha"], report["fg_sha256"], report["hardware"]
    print(json.dumps({k: report[k] for k in (
        "gzl_smoke_mode", "threshold_enforcement_state", "specified_threshold_exceeded",
        "active_threshold_failures", "oracle_failures", "e_process_aa_failures",
    )}, sort_keys=True))
    if report["specified_threshold_exceeded"]:
        print("WARNING: specified performance targets exceeded in advisory mode", file=sys.stderr)
    print(
        f"FrankenGit single-node perf targets at {sha[:12]} "
        f"(fg sha256={fg_sha256[:12]}, git={transport.PIN}, hw={hw['cpu_cores']}c/{hw['ram_gib']}GiB):"
    )
    def display(value):
        return f"{float(value):.4f}" if isinstance(value, Fraction) else str(value)

    for rec in report["rows"]:
        if not rec.get("timing_credit_allowed", rec["oracle_ok"]):
            print(
                f"  {rec['id']} [{rec['verdict']:18s}] {rec['metric']:38s} "
                f"timing=WITHHELD(no_credit) | {rec['threshold_detail']} | {', '.join(rec['limits'])}"
            )
            continue
        s = {key: display(value) for key, value in rec["stats"].items()}
        aa = {key: display(value) for key, value in rec["aa_control"].items()}
        print(
            f"  {rec['id']} [{rec['verdict']:18s}] {rec['metric']:38s} "
            f"p50={s['p50']}{rec['unit']} p95={s['p95']}{rec['unit']} p99={s['p99']}{rec['unit']} "
            f"aa_spread={aa['spread_p50']}{rec['unit']}({aa['spread_p50_pct']}%) | {rec['threshold_detail']}"
        )
        if rec["id"] in ("PERF-003", "PERF-005"):
            controls = "observations" if rec["id"] == "PERF-003" else "fetch_controls"
            for update in rec["extra"][controls]:
                served, paired = update["fg"], update["upstream_same_requests"]
                direct = (f" | {len(update['new_objects'])} new objects | direct {update['direct']['fetch_ms']} ms"
                          if controls == "observations" else " | SHA-256 fetch control")
                print(
                    f"    A{update['pass']} update {update['iteration'] + 1}{direct} | fg / Git matched response bytes"
                    f" {served['http_bytes']} / {paired['http_bytes']}"
                    f" | pack {served['pack_bytes']} / {paired['pack_bytes']}"
                    f" | ACK {served['ack_bytes']} / {paired['ack_bytes']}"
                )
        if rec["id"] == "PERF-010":
            for cost in rec["extra"]["footprints"]:
                fg, packed = cost["fg_store"], cost["packed_git_objects"]
                print(
                    f"    A{cost['pass']} logical bytes {fg['logical_bytes']} / {packed['logical_bytes']} Git"
                    f" | pre-index estimate {cost['prediction']['totals']['without_index']}"
                    f" ({cost['predicted_minus_imported_bytes']:+d} bytes vs import)"
                    f" | observed allocation (bytes) fg {cost['after_import']['allocated_bytes']}"
                    f" -> {fg['allocated_bytes']} over {cost['fg_interval_ms']} ms,"
                    f" Git {cost['after_repack']['allocated_bytes']} -> {packed['allocated_bytes']}"
                    f" over {cost['git_interval_ms']} ms"
                )


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    sys.exit(main())
