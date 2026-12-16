#!/usr/bin/env python3
"""Repeatable storage amplification ladder for FrankenGit (frankengit-epic-zy8q.49).

Measures stored-to-packed amplification (A_obj, A_total with and without search
index), apparent bytes, allocated blocks, object-size distributions, and source
delta-chain depth histograms across pinned public repositories covering all four
ADR-0004 corpus classes.

Subcommands:
  run           Run the ladder (all manifest rows or a --repos subset) and emit
                frankengit.amplification.v1 NDJSON rows.
  measure-root  Read-only component measurement of a storage root with strict
                fail-closed unknown-path rejection.
  check-aa      Verify two baseline NDJSON artifacts at the same fg SHA match
                exactly on object apparent bytes and report non-object deltas.
  summarize     Render a Markdown summary table from an NDJSON artifact.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SCHEMA = "frankengit.amplification.v1"
TENANT_HEX = "11111111111111111111111111111111"
REPO_HEX = "22222222222222222222222222222222"
PRINCIPAL_HEX = "33333333333333333333333333333333"

IMPORT_MAX_EXPANDED_MIB_DEFAULT = 16384
# Deterministic repack settings per zy8q.49 specification.
REPACK_WINDOW = "10"
REPACK_DEPTH = "50"

CORPUS_CLASSES = (
    "agent_driven_small_write",
    "large_deep_history",
    "binary_heavy",
    "many_small_repositories",
)
HISTORY_KINDS = ("agent_written", "conventional")
MANIFEST_COLUMNS = (
    "repo",
    "corpus_class",
    "history_kind",
    "pinned_commit",
    "source_url",
    "notes",
)
STORAGE_COMPONENTS = (
    "objects",
    "authority_db",
    "derived_index",
    "received_pack_cache",
    "staging",
    "maintenance",
)

SIZE_BUCKETS: Tuple[Tuple[str, int], ...] = (
    ("0..64", 64),
    ("65..256", 256),
    ("257..1024", 1024),
    ("1025..4096", 4096),
    ("4097..16384", 16384),
    ("16385..65536", 65536),
    ("65537..262144", 262144),
    ("262145..1048576", 1048576),
    (">1048576", -1),
)
DELTA_DEPTH_BUCKETS: Tuple[Tuple[str, int], ...] = (
    ("0", 0),
    ("1", 1),
    ("2", 2),
    ("3..5", 5),
    ("6..10", 10),
    ("11..25", 25),
    ("26..50", 50),
    (">50", -1),
)

AUTHORITY_EXACT_ROOT_FILES = frozenset(
    # Closed image names in fgit-authority-fsqlite/src/companions.rs.
    {
        "authority.fsqlite",
        "authority.fsqlite-wal",
        "authority.fsqlite-shm",
        "authority.fsqlite-journal",
        "authority.fsqlite-wal-cert",
        "authority.fsqlite-wal-cert-head",
        "authority.fsqlite-wal-fec",
        "authority.fsqlite-wal-fec.lock",
        "authority.fsqlite-lock-shared",
        "authority.fsqlite-lock-reserved",
        "authority.fsqlite-lock-pending",
        "authority.fsqlite.fsqlite-shm",
        "authority.fsqlite-fsqlite-ns-gate",
        "authority.fsqlite-fsqlite-ns-use",
        "authority.fsqlite.fsqlite-migration-state",
    }
)
OBJECTS_EXACT_ROOT_FILES = frozenset({"object-publication-v1.lock"})
STAGING_EXACT_ROOT_FILES = frozenset({"staging-owner-v1.lock"})
# Native restore retains both files after publication for lost-response retries.
MAINTENANCE_EXACT_ROOT_FILES = frozenset({".restore-intent", ".restore-lock"})


class LadderError(Exception):
    """Operational or validation failure in the amplification ladder."""


class UnknownStoragePathError(LadderError):
    """Raised when a storage root contains any file/directory outside the closed component map."""


@dataclass(frozen=True)
class ManifestRow:
    repo: str
    corpus_class: str
    history_kind: str
    pinned_commit: str
    source_url: str
    notes: str


@dataclass(frozen=True)
class ComponentBytes:
    apparent_bytes: int = 0
    allocated_bytes: int = 0
    file_count: int = 0


def classify_storage_path(rel_path: str) -> str:
    """Strictly classify a storage-root-relative path into a closed component.

    Any unrecognized path raises UnknownStoragePathError so newly introduced
    on-disk state can never hide from amplification accounting.
    """
    norm = rel_path.strip("/")
    if not norm or norm == ".":
        raise UnknownStoragePathError(f"empty relative storage path: {rel_path!r}")
    parts = norm.split("/")
    top = parts[0]

    if len(parts) == 1:
        if top in AUTHORITY_EXACT_ROOT_FILES:
            return "authority_db"
        if top in OBJECTS_EXACT_ROOT_FILES:
            return "objects"
        if top in STAGING_EXACT_ROOT_FILES:
            return "staging"
        if top in MAINTENANCE_EXACT_ROOT_FILES:
            return "maintenance"
        raise UnknownStoragePathError(
            f"unclassified root file in FrankenGit storage root: {rel_path}"
        )

    if top in ("objects", "segments", "compacted", "manifests", "retention"):
        return "objects"
    if top == "authority":
        return "authority_db"
    if top in ("derived-index-store", "derived-index-generations"):
        return "derived_index"
    if top == "received-pack-cache":
        return "received_pack_cache"
    if top in ("staging", "quarantine"):
        return "staging"
    if top in ("maintenance", "repair", "raptorq"):
        return "maintenance"

    raise UnknownStoragePathError(
        f"unclassified path in FrankenGit storage root: {rel_path}"
    )


def measure_storage_root(root: Path) -> Dict[str, ComponentBytes]:
    """Walk `root` read-only and account for every regular file and directory.

    Raises UnknownStoragePathError if any file, symlink, or unknown top-level
    directory appears outside the closed component classifier.
    """
    if root.is_symlink():
        raise UnknownStoragePathError(f"unexpected symlink at storage root: {root}")
    if not root.is_dir():
        raise LadderError(f"storage root is not a directory: {root}")

    apparent: Dict[str, int] = {c: 0 for c in STORAGE_COMPONENTS}
    allocated: Dict[str, int] = {c: 0 for c in STORAGE_COMPONENTS}
    counts: Dict[str, int] = {c: 0 for c in STORAGE_COMPONENTS}

    known_top_dirs = frozenset(
        {
            "objects",
            "segments",
            "compacted",
            "manifests",
            "retention",
            "authority",
            "derived-index-store",
            "derived-index-generations",
            "received-pack-cache",
            "staging",
            "quarantine",
            "maintenance",
            "repair",
            "raptorq",
        }
    )

    def scan_error(error: OSError) -> None:
        raise LadderError(f"cannot scan storage directory: {error}") from error

    for dirpath, dirnames, filenames in os.walk(root, onerror=scan_error, followlinks=False):
        dp = Path(dirpath)
        # os.walk lists directory symlinks here but never descends into them.
        for dname in sorted(dirnames):
            directory = dp / dname
            if directory.is_symlink():
                raise UnknownStoragePathError(
                    f"unexpected symlink in FrankenGit storage root: {directory.relative_to(root)}"
                )
            if dp == root and dname not in known_top_dirs:
                raise UnknownStoragePathError(
                    f"unclassified top-level directory in FrankenGit storage root: {dname}"
                )
        for fname in sorted(filenames):
            fpath = dp / fname
            rel = fpath.relative_to(root).as_posix()
            st = os.lstat(fpath)
            if not stat.S_ISREG(st.st_mode):
                raise UnknownStoragePathError(
                    f"expected regular file in FrankenGit storage root: {rel}"
                )
            component = classify_storage_path(rel)
            apparent[component] += int(st.st_size)
            allocated[component] += int(getattr(st, "st_blocks", 0)) * 512
            counts[component] += 1

    return {
        c: ComponentBytes(
            apparent_bytes=apparent[c],
            allocated_bytes=allocated[c],
            file_count=counts[c],
        )
        for c in STORAGE_COMPONENTS
    }


def compute_amplification(
    components: Dict[str, ComponentBytes], packed_bytes: int
) -> Dict[str, float]:
    """Compute exact A_obj, A_total_without_index, and A_total_with_index ratios."""
    if packed_bytes <= 0:
        raise LadderError(f"packed_bytes must be positive, got {packed_bytes}")
    objects_apparent = components["objects"].apparent_bytes
    index_apparent = components["derived_index"].apparent_bytes
    total_with_apparent = sum(c.apparent_bytes for c in components.values())
    total_without_apparent = total_with_apparent - index_apparent

    objects_alloc = components["objects"].allocated_bytes
    index_alloc = components["derived_index"].allocated_bytes
    total_with_alloc = sum(c.allocated_bytes for c in components.values())
    total_without_alloc = total_with_alloc - index_alloc

    return {
        "a_obj": round(objects_apparent / packed_bytes, 6),
        "a_total_without_index": round(total_without_apparent / packed_bytes, 6),
        "a_total_with_index": round(total_with_apparent / packed_bytes, 6),
        "a_obj_allocated": round(objects_alloc / packed_bytes, 6),
        "a_total_without_index_allocated": round(total_without_alloc / packed_bytes, 6),
        "a_total_with_index_allocated": round(total_with_alloc / packed_bytes, 6),
        "total_apparent_with_index": total_with_apparent,
        "total_apparent_without_index": total_without_apparent,
        "total_allocated_with_index": total_with_alloc,
        "total_allocated_without_index": total_without_alloc,
    }


def load_manifest(path: Path) -> List[ManifestRow]:
    if not path.is_file():
        raise LadderError(f"manifest not found: {path}")
    rows: List[ManifestRow] = []
    header_seen = False
    seen_repos = set()
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = raw.split("\t")
        if not header_seen:
            if tuple(fields) != MANIFEST_COLUMNS:
                raise LadderError(
                    f"{path}:{line_no}: expected columns {MANIFEST_COLUMNS}, got {tuple(fields)}"
                )
            header_seen = True
            continue
        if len(fields) != len(MANIFEST_COLUMNS):
            raise LadderError(
                f"{path}:{line_no}: expected {len(MANIFEST_COLUMNS)} columns, got {len(fields)}"
            )
        repo, corpus_class, history_kind, commit, source_url, notes = fields
        if not re.fullmatch(r"[A-Za-z0-9._-]+", repo):
            raise LadderError(f"{path}:{line_no}: invalid repo name {repo!r}")
        if repo in seen_repos:
            raise LadderError(f"{path}:{line_no}: duplicate repo {repo!r}")
        seen_repos.add(repo)
        if corpus_class not in CORPUS_CLASSES:
            raise LadderError(f"{path}:{line_no}: unknown corpus_class {corpus_class!r}")
        if history_kind not in HISTORY_KINDS:
            raise LadderError(f"{path}:{line_no}: unknown history_kind {history_kind!r}")
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise LadderError(f"{path}:{line_no}: invalid 40-hex commit {commit!r}")
        if not source_url.startswith("https://"):
            raise LadderError(f"{path}:{line_no}: source_url must be https:// ({source_url!r})")
        rows.append(
            ManifestRow(
                repo=repo,
                corpus_class=corpus_class,
                history_kind=history_kind,
                pinned_commit=commit,
                source_url=source_url,
                notes=notes,
            )
        )
    if not rows:
        raise LadderError(f"{path}: manifest contains no rows")
    return rows


def load_oracle_pins(repo_root: Path) -> List[Tuple[str, str]]:
    """Return list of (pin_id, version) pairs from scripts/e2e/oracle/pins.tsv."""
    pins_path = repo_root / "scripts" / "e2e" / "oracle" / "pins.tsv"
    pins: List[Tuple[str, str]] = []
    if pins_path.is_file():
        for raw in pins_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                pins.append((parts[0], parts[1]))
    return pins


def git_env_for_bin(git_bin: str) -> Dict[str, str]:
    """Return a clean non-interactive environment bound to `git_bin`'s exec-path when present."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "/bin/false"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    exec_path = Path(git_bin).resolve().parent.parent / "libexec" / "git-core"
    if exec_path.is_dir():
        env["GIT_EXEC_PATH"] = str(exec_path)
    return env


def resolve_git_bin(repo_root: Path, explicit: Optional[str]) -> Tuple[str, str, bool]:
    """Return (git_bin_path, git_version_string, matched_oracle_pin)."""
    pins = load_oracle_pins(repo_root)
    candidates: List[str] = []
    if explicit:
        candidates.append(explicit)
    env_oracle = os.environ.get("FGIT_GIT_ORACLE_BIN")
    if env_oracle:
        candidates.append(env_oracle)
    oracle_roots: List[Path] = []
    if os.environ.get("FGIT_ORACLE_ROOT"):
        oracle_roots.append(Path(os.environ["FGIT_ORACLE_ROOT"]))
    oracle_roots.append(Path.home() / ".cache" / "frankengit" / "git-oracle")
    for pin_id, _ver in reversed(pins):
        for root in oracle_roots:
            p = root / "installs" / pin_id / "bin" / "git"
            if p.is_file() and os.access(p, os.X_OK):
                candidates.append(str(p))
    system_git = shutil.which("git")
    if system_git:
        candidates.append(system_git)
    if not candidates:
        raise LadderError("no git executable found")
    git_bin = candidates[0]
    ver_out = subprocess.check_output(
        [git_bin, "--version"], text=True, env=git_env_for_bin(git_bin)
    ).strip()
    matched = any(ver in ver_out for _pin_id, ver in pins)
    return git_bin, ver_out, matched


def bucket_size(size: int) -> str:
    for label, upper in SIZE_BUCKETS:
        if upper < 0 or size <= upper:
            return label
    return ">1048576"


def bucket_delta_depth(depth: int) -> str:
    for label, upper in DELTA_DEPTH_BUCKETS:
        if upper < 0 or depth <= upper:
            return label
    return ">50"


def parse_cat_file_batch_check(output: str) -> Dict[str, object]:
    """Parse `git cat-file --batch-check='%(objectname) %(objecttype) %(objectsize)' --batch-all-objects`.

    Unlike `git verify-pack -v` (whose third column is the raw delta instruction
    stream length for delta objects), `cat-file --batch-check` reports the true
    reconstructed uncompressed Git object payload size for every object.
    """
    size_hist: Dict[str, int] = {label: 0 for label, _ in SIZE_BUCKETS}
    by_kind: Dict[str, int] = {"commit": 0, "tree": 0, "blob": 0, "tag": 0}
    sizes: List[int] = []
    total_expanded = 0
    total_objects = 0

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        oid, kind = parts[0], parts[1]
        if kind not in by_kind:
            continue
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
            continue
        try:
            obj_size = int(parts[2])
        except ValueError:
            continue
        by_kind[kind] += 1
        sizes.append(obj_size)
        total_expanded += obj_size
        total_objects += 1
        size_hist[bucket_size(obj_size)] += 1

    sizes.sort()

    def pct(p: int) -> int:
        if not sizes:
            return 0
        idx = min(len(sizes) - 1, (len(sizes) * p) // 100)
        return sizes[idx]

    return {
        "objects": total_objects,
        "by_kind": by_kind,
        "expanded_bytes": total_expanded,
        "object_size_histogram": size_hist,
        "object_size_quantiles": {
            "min": sizes[0] if sizes else 0,
            "p50": pct(50),
            "p95": pct(95),
            "p99": pct(99),
            "max": sizes[-1] if sizes else 0,
        },
    }


def parse_verify_pack_delta_depths(output: str) -> Dict[str, object]:
    """Parse `git verify-pack -v <idx>` into delta-chain depth statistics.

    Standard verify-pack -v lines:
      Non-delta: <oid> <type> <size> <size-in-pack> <offset>
      Delta:     <oid> <type> <size> <size-in-pack> <offset> <depth> <base-oid>
    Summary lines (`non delta:`, `chain length =`, `...: ok`) are skipped.
    """
    depth_hist: Dict[str, int] = {label: 0 for label, _ in DELTA_DEPTH_BUCKETS}
    valid_kinds = ("commit", "tree", "blob", "tag")
    total_entries = 0
    max_depth = 0
    delta_count = 0

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        oid, kind = parts[0], parts[1]
        if kind not in valid_kinds:
            continue
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
            continue
        depth = 0
        if len(parts) >= 7:
            try:
                depth = int(parts[5])
            except ValueError:
                depth = 0
        total_entries += 1
        depth_hist[bucket_delta_depth(depth)] += 1
        if depth > 0:
            delta_count += 1
            if depth > max_depth:
                max_depth = depth

    return {
        "objects": total_entries,
        "delta_depth_histogram": depth_hist,
        "delta_objects": delta_count,
        "max_delta_depth": max_depth,
    }


def prepare_exact_closure_bare_repo(
    git_bin: str | Sequence[str],
    row: ManifestRow,
    bare_dest: Path,
    local_mirror_dir: Optional[Path],
    mirror_cache_dir: Path,
) -> Tuple[int, Dict[str, object]]:
    """Build a deterministic single-ref bare repository containing ONLY `row.pinned_commit`.

    Runs deterministic `git -c pack.threads=1 repack -a -d -f --window=10 --depth=50`
    and returns `(packed_bytes, pack_stats)`.
    """
    # File-only callers can supply the verified sandbox command, including
    # its in-sandbox Git path. Keep every subprocess inside the same boundary.
    command = [git_bin] if isinstance(git_bin, str) else list(git_bin)
    env = git_env_for_bin(git_bin) if isinstance(git_bin, str) else {}

    # Prefer a local mirror with the exact commit if provided, else cache a bare mirror
    # from the pinned public URL.
    source_repo: Optional[Path] = None
    if local_mirror_dir is not None:
        for candidate_name in (row.repo, f"{row.repo}.git"):
            cand = local_mirror_dir / candidate_name
            if cand.exists():
                chk = subprocess.run(
                    [*command, "-C", str(cand), "cat-file", "-e", f"{row.pinned_commit}^{{commit}}"],
                    stdout=subprocess.DEVNULL,
                    env=env,
                )
                if chk.returncode == 0:
                    source_repo = cand
                    break

    if source_repo is None:
        cached = mirror_cache_dir / f"{row.repo}.git"
        if not cached.exists():
            subprocess.run(
                [*command, "clone", "--bare", "--quiet", row.source_url, str(cached)],
                check=True,
                env=env,
            )
        chk = subprocess.run(
            [*command, "-C", str(cached), "cat-file", "-e", f"{row.pinned_commit}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            env=env,
        )
        if chk.returncode != 0:
            subprocess.run(
                [*command, "-C", str(cached), "fetch", "--quiet", "origin", row.pinned_commit],
                check=True,
                env=env,
            )
        source_repo = cached

    # Materialize exact closure of `row.pinned_commit` into a clean bare repo with refs/heads/main.
    bare_dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [*command, "init", "--bare", "--quiet", "-b", "main", str(bare_dest)],
        check=True,
        env=env,
    )
    subprocess.run(
        [
            *command,
            "-C",
            str(bare_dest),
            "fetch",
            "--quiet",
            "--no-tags",
            str(source_repo),
            f"{row.pinned_commit}:refs/heads/main",
        ],
        check=True,
        env=env,
    )
    # Deterministic full repack with fixed window, depth, pack.threads=1, and unbounded single pack.
    subprocess.run(
        [
            *command,
            "-C",
            str(bare_dest),
            "-c",
            "pack.threads=1",
            "-c",
            "pack.packSizeLimit=0",
            "repack",
            "-a",
            "-d",
            "-f",
            f"--window={REPACK_WINDOW}",
            f"--depth={REPACK_DEPTH}",
            "--quiet",
        ],
        check=True,
        env=env,
    )
    pack_dir = bare_dest / "objects" / "pack"
    pack_files = sorted(pack_dir.glob("pack-*.pack"))
    idx_files = sorted(pack_dir.glob("pack-*.idx"))
    if len(pack_files) != 1 or len(idx_files) != 1:
        raise LadderError(
            f"expected exactly 1 pack+idx after deterministic repack in {pack_dir}, "
            f"got {len(pack_files)} pack(s) and {len(idx_files)} idx(es)"
        )
    packed_bytes = pack_files[0].stat().st_size
    cat_out = subprocess.check_output(
        [
            *command,
            "-C",
            str(bare_dest),
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            "--batch-all-objects",
        ],
        text=True,
        env=env,
    )
    vpack = subprocess.check_output(
        [*command, "-C", str(bare_dest), "verify-pack", "-v", str(idx_files[0])],
        text=True,
        env=env,
    )
    size_stats = parse_cat_file_batch_check(cat_out)
    depth_stats = parse_verify_pack_delta_depths(vpack)
    if size_stats["objects"] != depth_stats["objects"]:
        raise LadderError(
            f"object count mismatch between cat-file ({size_stats['objects']}) "
            f"and verify-pack ({depth_stats['objects']}) for {row.repo}"
        )
    stats = {
        **size_stats,
        "delta_depth_histogram": depth_stats["delta_depth_histogram"],
        "delta_objects": depth_stats["delta_objects"],
        "max_delta_depth": depth_stats["max_delta_depth"],
    }
    return packed_bytes, stats


def parse_import_refusal_cause(stdout: str, stderr: str) -> str:
    for text in (stdout, stderr):
        for line in reversed(text.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    obj = json.loads(s)
                    for key in ("refusal_code", "code", "error", "cause"):
                        val = obj.get(key)
                        if isinstance(val, str) and val:
                            return val
                except json.JSONDecodeError:
                    pass
    combined = (stderr.strip() or stdout.strip()).splitlines()
    return combined[-1][:240] if combined else "import_refused_unknown"


def storage_prediction(estimate: dict, objects: int, packed: int, commits: int, payload: int) -> dict:
    """Bind native framing and totals to the independently measured SHA-1 pack."""
    if not isinstance(estimate, dict):
        raise LadderError("expected a storage estimate object")
    counts = estimate.get("objects")
    model = estimate.get("model_version")
    if (estimate.get("schema") != "frankengit.estimate.v1" or estimate.get("object_format") != "sha1"
            or not isinstance(counts, dict) or not isinstance(model, str) or not model.strip()):
        raise LadderError("unexpected storage estimate")
    actual = (estimate.get("schema_version"), counts.get("count"), counts.get("expanded_bytes"),
              estimate.get("packed_bytes"), estimate.get("commits"))
    if any(type(n) is not int for n in actual) or actual != (1, objects, payload, packed, commits):
        raise LadderError("estimate differs from measured Git corpus")

    def byte_count(fields: dict, key: str) -> int:
        value = fields.get(key) if isinstance(fields, dict) else None
        if type(value) is not int or not 0 <= value < 1 << 64:
            raise LadderError(f"missing or out-of-range estimated bytes for {key}")
        return value

    components = {key: byte_count(estimate.get("components"), key)
                  for key in ("objects", "authority_db", "derived_index", "other")}
    totals = {key: byte_count(estimate.get("totals"), key) for key in ("without_index", "with_index")}
    if (components["objects"] != payload + byte_count(counts, "envelope_bytes")
            or totals["with_index"] != sum(components.values())
            or totals["without_index"] != totals["with_index"] - components["derived_index"]):
        raise LadderError("estimated object framing or totals disagree with components")
    return dict(objects=objects, expanded_bytes=payload, packed_bytes=packed, commits=commits,
                model_version=model, components=components, totals=totals)


def import_refusal(result: subprocess.CompletedProcess) -> Optional[str]:
    """Accept only a closed commit or a definite pre-seal storage bound."""
    if result.returncode == 0:
        try:
            receipt = json.loads(result.stdout)
        except ValueError as error:
            raise LadderError("missing import decision") from error
        expected = dict(type="source_import_outcome", schema_version=1, tenant_id=TENANT_HEX,
                        repository_id=REPO_HEX, principal_id=PRINCIPAL_HEX, atomic=True,
                        state="committed", terminal=True, node_closed=True, cleanup_error=None)
        if not isinstance(receipt, dict) or any(
            key not in receipt or type(receipt[key]) is not type(value) or receipt[key] != value
            for key, value in expected.items()
        ):
            raise LadderError("expected a closed committed source import")
        return None

    # fg import reports profile limits before sealing on stderr (exit 2).
    # Usage errors, cleanup failures and uncertain publication share this exit.
    message = result.stderr.strip()
    closed = ("; signal observer error: None; shutdown error: None. "
              "Refused before the import was sealed: nothing was published.")
    if result.returncode == 2 and not result.stdout.strip() and message.endswith(closed):
        reason = message.removesuffix(closed)
        limit = re.match(r"fg: (?:reachable|packed) object bytes ([0-9]{1,20}) exceed import limit ([0-9]{1,20})\b",
                         reason)
        if limit is None:
            limit = re.fullmatch(r"fg: local Git packed object source .+ refused: "
                                 r"ObjectSizeLimit \{ actual: ([0-9]{1,20}), limit: ([0-9]{1,20}) \}", reason)
        if limit and 0 < int(limit[2]) < int(limit[1]) < 1 << 64:
            return reason
    cause = parse_import_refusal_cause(result.stdout, result.stderr)
    raise LadderError(f"import did not establish a storage limit (exit {result.returncode}): {cause}")


def measure_manifest_row(
    row: ManifestRow,
    *,
    fg_bin: Path,
    fg_sha: str,
    git_bin: str | Sequence[str],
    git_version: str,
    oracle_pin_matched: bool,
    host_desc: str,
    work_dir: Path,
    local_mirror_dir: Optional[Path],
    mirror_cache_dir: Path,
    bare_cache_dir: Optional[Path] = None,
    existing_root: Optional[Path] = None,
    max_expanded_mib: int = IMPORT_MAX_EXPANDED_MIB_DEFAULT,
    import_timeout_secs: int = 1800,
    skip_index: bool = False,
) -> Dict[str, object]:
    t0 = time.monotonic()
    t_repack = time.monotonic()
    if bare_cache_dir is not None:
        bare_cache_dir.mkdir(parents=True, exist_ok=True)
        cache_key = f"{row.repo}-{row.pinned_commit[:12]}"
        bare_dir = bare_cache_dir / f"{cache_key}.bare"
        stats_file = bare_cache_dir / f"{cache_key}.stats.json"
        if bare_dir.is_dir() and stats_file.is_file():
            cached = json.loads(stats_file.read_text(encoding="utf-8"))
            if cached.get("git_version") == git_version and cached.get("commit") == row.pinned_commit:
                packed_bytes = int(cached["packed_bytes"])
                pack_stats = cached["pack_stats"]
            else:
                raise LadderError(f"bare cache entry mismatch for {cache_key} in {bare_cache_dir}")
        else:
            if bare_dir.exists():
                raise LadderError(f"partial bare cache dir exists: {bare_dir}")
            packed_bytes, pack_stats = prepare_exact_closure_bare_repo(
                git_bin, row, bare_dir, local_mirror_dir, mirror_cache_dir
            )
            stats_file.write_text(
                json.dumps(
                    {
                        "repo": row.repo,
                        "commit": row.pinned_commit,
                        "git_version": git_version,
                        "packed_bytes": packed_bytes,
                        "pack_stats": pack_stats,
                    },
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
    else:
        bare_dir = work_dir / f"bare-{row.repo}"
        if bare_dir.exists():
            raise LadderError(f"work subdir already exists (use a fresh --work-dir): {bare_dir}")
        packed_bytes, pack_stats = prepare_exact_closure_bare_repo(
            git_bin, row, bare_dir, local_mirror_dir, mirror_cache_dir
        )
    repack_ms = int((time.monotonic() - t_repack) * 1000)
    objects_count = int(pack_stats["objects"])
    expanded_bytes = int(pack_stats["expanded_bytes"])
    print(
        f"[ladder]   {row.repo} repack+stats ok ({repack_ms}ms): objects={objects_count} "
        f"packed={packed_bytes} expanded={expanded_bytes}",
        file=sys.stderr,
        flush=True,
    )

    # Read-only measurement of a supplied pre-populated storage root.
    if existing_root is not None:
        components = measure_storage_root(existing_root)
        ratios = compute_amplification(components, packed_bytes)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return _build_record(
            row=row,
            fg_sha=fg_sha,
            git_version=git_version,
            oracle_pin_matched=oracle_pin_matched,
            host_desc=host_desc,
            mode="measured_existing_root",
            objects_count=objects_count,
            expanded_bytes=expanded_bytes,
            packed_bytes=packed_bytes,
            pack_stats=pack_stats,
            components=components,
            ratios=ratios,
            elapsed_ms=elapsed_ms,
            outcome="pass",
            refusal_cause=None,
        )

    storage_root = work_dir / f"storage-{row.repo}"
    if storage_root.exists():
        raise LadderError(f"storage work subdir already exists (use a fresh --work-dir): {storage_root}")
    storage_root.mkdir(parents=True, mode=0o700)

    subprocess.run(
        [str(fg_bin), "init", str(storage_root), TENANT_HEX, REPO_HEX, "sha1"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    t_imp = time.monotonic()
    imp = subprocess.run(
        [
            str(fg_bin),
            "import",
            str(storage_root),
            TENANT_HEX,
            REPO_HEX,
            PRINCIPAL_HEX,
            f"amp-{row.repo}-{row.pinned_commit[:12]}",
            str(bare_dir),
            "--timeout-secs",
            str(import_timeout_secs),
            "--max-expanded-mib",
            str(max_expanded_mib),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    imp_ms = int((time.monotonic() - t_imp) * 1000)

    cause = import_refusal(imp)
    if cause is not None:
        print(
            f"[ladder]   {row.repo} fg import refused ({imp_ms}ms, exit {imp.returncode}): {cause}",
            file=sys.stderr,
            flush=True,
        )
        # Native estimation accounts for batch segments and oversized loose
        # objects. Never infer a physical layout or allocation from object count.
        try:
            estimate = subprocess.run(
                [str(fg_bin), "estimate", str(bare_dir), "--json", "--timeout-secs", str(import_timeout_secs)],
                capture_output=True, text=True, timeout=import_timeout_secs + 5,
            )
            if estimate.returncode:
                detail = parse_import_refusal_cause(estimate.stdout, estimate.stderr)
                raise LadderError(f"fg estimate failed for {row.repo}: {detail}")
            prediction = storage_prediction(json.loads(estimate.stdout), objects_count, packed_bytes,
                                            pack_stats["by_kind"]["commit"], expanded_bytes)
        except (ValueError, subprocess.TimeoutExpired) as error:
            raise LadderError(f"invalid or timed-out estimate for {row.repo}") from error
        predicted_obj_bytes = prediction["components"]["objects"]
        ratios = {
            "a_obj": round(predicted_obj_bytes / packed_bytes, 6),
            "a_total_without_index": None,
            "a_total_with_index": None,
            "a_obj_allocated": None,
            "a_total_without_index_allocated": None,
            "a_total_with_index_allocated": None,
            "total_apparent_with_index": None,
            "total_apparent_without_index": None,
            "total_allocated_with_index": None,
            "total_allocated_without_index": None,
        }
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return _build_record(
            row=row,
            fg_sha=fg_sha,
            git_version=git_version,
            oracle_pin_matched=oracle_pin_matched,
            host_desc=host_desc,
            mode="predicted",
            objects_count=objects_count,
            expanded_bytes=expanded_bytes,
            packed_bytes=packed_bytes,
            pack_stats=pack_stats,
            components=None,
            prediction=prediction,
            ratios=ratios,
            elapsed_ms=elapsed_ms,
            outcome="refused",
            refusal_cause=cause,
            index_outcome="skipped",
            index_refusal_cause=None,
        )

    print(f"[ladder]   {row.repo} fg import ok ({imp_ms}ms)", file=sys.stderr, flush=True)
    # Measure before building the search index (still captures any graph index created on import).
    pre_index_components = measure_storage_root(storage_root)

    if not skip_index:
        t_idx = time.monotonic()
        idx_proc = subprocess.run(
            [
                str(fg_bin),
                "index",
                str(storage_root),
                TENANT_HEX,
                REPO_HEX,
                "sha1",
                "refs/heads/main",
                "build",
                "genesis",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        idx_ms = int((time.monotonic() - t_idx) * 1000)
        if idx_proc.returncode != 0:
            cause = parse_import_refusal_cause(idx_proc.stdout, idx_proc.stderr)
            if "refused" in cause.lower() or "limit(" in cause.lower():
                index_outcome = "refused"
                index_refusal_cause = cause
                print(
                    f"[ladder]   {row.repo} fg index typed refusal ({idx_ms}ms): {cause}",
                    file=sys.stderr,
                    flush=True,
                )
            else:
                raise LadderError(
                    f"fg index failed for {row.repo} (exit {idx_proc.returncode}): {cause}"
                )
        else:
            index_outcome = "pass"
            index_refusal_cause = None
            print(f"[ladder]   {row.repo} fg index ok ({idx_ms}ms)", file=sys.stderr, flush=True)
    else:
        index_outcome = "skipped"
        index_refusal_cause = None

    post_index_components = measure_storage_root(storage_root)
    ratios = compute_amplification(post_index_components, packed_bytes)
    if index_outcome != "pass":
        ratios["a_total_with_index"] = None
        ratios["a_total_with_index_allocated"] = None
    # Record exact pre-index total alongside post-index total for transparency.
    pre_total_apparent = sum(c.apparent_bytes for c in pre_index_components.values())
    ratios["pre_index_apparent_bytes"] = pre_total_apparent
    ratios["a_total_pre_index"] = round(pre_total_apparent / packed_bytes, 6)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return _build_record(
        row=row,
        fg_sha=fg_sha,
        git_version=git_version,
        oracle_pin_matched=oracle_pin_matched,
        host_desc=host_desc,
        mode="measured",
        objects_count=objects_count,
        expanded_bytes=expanded_bytes,
        packed_bytes=packed_bytes,
        pack_stats=pack_stats,
        components=post_index_components,
        ratios=ratios,
        elapsed_ms=elapsed_ms,
        outcome="pass",
        refusal_cause=None,
        index_outcome=index_outcome,
        index_refusal_cause=index_refusal_cause,
    )


def _build_record(
    *,
    row: ManifestRow,
    fg_sha: str,
    git_version: str,
    oracle_pin_matched: bool,
    host_desc: str,
    mode: str,
    objects_count: int,
    expanded_bytes: int,
    packed_bytes: int,
    pack_stats: Dict[str, object],
    components: Optional[Dict[str, ComponentBytes]],
    ratios: Dict[str, object],
    elapsed_ms: int,
    outcome: str,
    refusal_cause: Optional[str],
    index_outcome: str = "pass",
    index_refusal_cause: Optional[str] = None,
    prediction: Optional[dict] = None,
) -> Dict[str, object]:
    if prediction is not None:
        comp_map = {name: dict(apparent_bytes=None, allocated_bytes=None, file_count=None)
                    for name in STORAGE_COMPONENTS}
        comp_map["objects"]["apparent_bytes"] = prediction["components"]["objects"]
    elif components is not None:
        comp_map = {name: dict(apparent_bytes=cb.apparent_bytes, allocated_bytes=cb.allocated_bytes,
                               file_count=cb.file_count) for name, cb in components.items()}
    else:
        raise LadderError("missing storage measurement or estimate")
    return {
        "schema": SCHEMA,
        "sha": fg_sha,
        "fg_sha": fg_sha,
        "git_version": git_version,
        "oracle_pin_matched": oracle_pin_matched,
        "repack_profile": {
            "window": int(REPACK_WINDOW),
            "depth": int(REPACK_DEPTH),
            "threads": 1,
        },
        "host": host_desc,
        "repo": row.repo,
        "source_url": row.source_url,
        "commit": row.pinned_commit,
        "corpus_class": row.corpus_class,
        "history_kind": row.history_kind,
        "mode": mode,
        "objects": objects_count,
        "by_kind": pack_stats["by_kind"],
        "expanded_bytes": expanded_bytes,
        "packed_bytes": packed_bytes,
        "component": "all",
        "apparent_bytes": ratios["total_apparent_with_index"],
        "allocated_bytes": ratios["total_allocated_with_index"],
        "components": comp_map,
        **({"prediction": prediction} if prediction is not None else {}),
        "a_obj": ratios["a_obj"],
        "a_total_without_index": ratios["a_total_without_index"],
        "a_total_with_index": ratios["a_total_with_index"],
        "a_total_pre_index": ratios.get("a_total_pre_index"),
        "pre_index_apparent_bytes": ratios.get("pre_index_apparent_bytes"),
        "a_obj_allocated": ratios["a_obj_allocated"],
        "a_total_without_index_allocated": ratios["a_total_without_index_allocated"],
        "a_total_with_index_allocated": ratios["a_total_with_index_allocated"],
        "object_size_histogram": pack_stats["object_size_histogram"],
        "object_size_quantiles": pack_stats["object_size_quantiles"],
        "delta_depth_histogram": pack_stats["delta_depth_histogram"],
        "delta_objects": pack_stats["delta_objects"],
        "max_delta_depth": pack_stats["max_delta_depth"],
        "elapsed_ms": elapsed_ms,
        "outcome": outcome,
        "refusal_cause": refusal_cause,
        "index_outcome": index_outcome,
        "index_refusal_cause": index_refusal_cause,
    }


def aggregate_many_small_tenant(records: Sequence[Dict[str, object]]) -> Optional[Dict[str, object]]:
    """Aggregate all measured `many_small_repositories` rows into one combined tenant record."""
    small = [
        r
        for r in records
        if r.get("corpus_class") == "many_small_repositories"
        and r.get("mode") == "measured"
        and r.get("outcome") == "pass"
    ]
    if not small:
        return None
    agg_components: Dict[str, ComponentBytes] = {}
    for comp in STORAGE_COMPONENTS:
        agg_components[comp] = ComponentBytes(
            apparent_bytes=sum(int(r["components"][comp]["apparent_bytes"]) for r in small),
            allocated_bytes=sum(int(r["components"][comp]["allocated_bytes"]) for r in small),
            file_count=sum(int(r["components"][comp]["file_count"]) for r in small),
        )
    packed_bytes = sum(int(r["packed_bytes"]) for r in small)
    expanded_bytes = sum(int(r["expanded_bytes"]) for r in small)
    objects_count = sum(int(r["objects"]) for r in small)
    ratios = compute_amplification(agg_components, packed_bytes)
    first = small[0]
    size_hist = {
        label: sum(int(r["object_size_histogram"][label]) for r in small)
        for label, _ in SIZE_BUCKETS
    }
    depth_hist = {
        label: sum(int(r["delta_depth_histogram"][label]) for r in small)
        for label, _ in DELTA_DEPTH_BUCKETS
    }
    return {
        "schema": SCHEMA,
        "sha": first["sha"],
        "fg_sha": first["fg_sha"],
        "git_version": first["git_version"],
        "oracle_pin_matched": first["oracle_pin_matched"],
        "repack_profile": first["repack_profile"],
        "host": first["host"],
        "repo": "many_small_repositories_set",
        "member_repos": [r["repo"] for r in small],
        "source_url": "aggregate:many_small_repositories",
        "commit": "aggregate",
        "corpus_class": "many_small_repositories",
        "history_kind": "conventional",
        "mode": "measured_aggregate",
        "objects": objects_count,
        "expanded_bytes": expanded_bytes,
        "packed_bytes": packed_bytes,
        "component": "all",
        "apparent_bytes": ratios["total_apparent_with_index"],
        "allocated_bytes": ratios["total_allocated_with_index"],
        "components": {
            k: {
                "apparent_bytes": v.apparent_bytes,
                "allocated_bytes": v.allocated_bytes,
                "file_count": v.file_count,
            }
            for k, v in agg_components.items()
        },
        "a_obj": ratios["a_obj"],
        "a_total_without_index": ratios["a_total_without_index"],
        "a_total_with_index": ratios["a_total_with_index"],
        "a_total_pre_index": ratios.get("a_total_pre_index"),
        "pre_index_apparent_bytes": ratios.get("pre_index_apparent_bytes"),
        "a_obj_allocated": ratios["a_obj_allocated"],
        "a_total_without_index_allocated": ratios["a_total_without_index_allocated"],
        "a_total_with_index_allocated": ratios["a_total_with_index_allocated"],
        "object_size_histogram": size_hist,
        "delta_depth_histogram": depth_hist,
        "delta_objects": sum(int(r["delta_objects"]) for r in small),
        "max_delta_depth": max(int(r["max_delta_depth"]) for r in small),
        "elapsed_ms": sum(int(r["elapsed_ms"]) for r in small),
        "outcome": "pass",
        "refusal_cause": None,
    }


def compare_aa_runs(
    path_a: Path, path_b: Path, max_non_object_pct_drift: float = 5.0
) -> Dict[str, object]:
    """Compare two NDJSON baseline runs at the same fg SHA (A-A reproducibility control)."""
    def load_rows(path: Path) -> dict:
        rows = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            repo = record["repo"]
            if repo in rows:
                raise LadderError(f"duplicate A-A row for {repo} in {path}")
            rows[repo] = record
        if not rows:
            raise LadderError(f"empty A-A run: {path}")
        return rows

    rows_a, rows_b = load_rows(path_a), load_rows(path_b)
    if set(rows_a.keys()) != set(rows_b.keys()):
        raise LadderError(
            f"A-A repo set mismatch: {sorted(rows_a.keys())} vs {sorted(rows_b.keys())}"
        )
    diffs = []
    max_non_obj_pct = None
    for repo in sorted(rows_a.keys()):
        ra, rb = rows_a[repo], rows_b[repo]
        if ra["fg_sha"] != rb["fg_sha"]:
            raise LadderError(f"A-A fg_sha mismatch for {repo}: {ra['fg_sha']} vs {rb['fg_sha']}")
        for key in ("commit", "git_version", "oracle_pin_matched", "repack_profile", "objects",
                    "expanded_bytes", "by_kind", "prediction"):
            if ra.get(key) != rb.get(key):
                raise LadderError(f"A-A {key} mismatch for {repo}")
        if ra.get("mode") != rb.get("mode") or ra.get("outcome") != rb.get("outcome"):
            raise LadderError(
                f"A-A mode/outcome mismatch for {repo}: "
                f"({ra.get('mode')}, {ra.get('outcome')}) vs ({rb.get('mode')}, {rb.get('outcome')})"
            )
        if ra.get("index_outcome") != rb.get("index_outcome"):
            raise LadderError(
                f"A-A index_outcome mismatch for {repo}: "
                f"{ra.get('index_outcome')} vs {rb.get('index_outcome')}"
            )
        obj_a = int(ra["components"]["objects"]["apparent_bytes"])
        obj_b = int(rb["components"]["objects"]["apparent_bytes"])
        if obj_a != obj_b:
            raise LadderError(
                f"A-A object apparent_bytes mismatch for {repo}: {obj_a} vs {obj_b}"
            )
        if int(ra["packed_bytes"]) != int(rb["packed_bytes"]):
            raise LadderError(
                f"A-A packed_bytes mismatch for {repo}: {ra['packed_bytes']} vs {rb['packed_bytes']}"
            )
        if ra["mode"] == "predicted":
            # No physical non-object cost was observed in either refused run.
            diffs.append(dict(repo=repo, objects_diff_bytes=0, packed_diff_bytes=0,
                              non_object_a_bytes=None, non_object_b_bytes=None,
                              non_object_diff_bytes=None, non_object_diff_pct=None))
            continue
        non_obj_a = sum(
            int(ra["components"][c]["apparent_bytes"])
            for c in STORAGE_COMPONENTS
            if c != "objects"
        )
        non_obj_b = sum(
            int(rb["components"][c]["apparent_bytes"])
            for c in STORAGE_COMPONENTS
            if c != "objects"
        )
        delta = abs(non_obj_a - non_obj_b)
        pct = (delta / max(1, non_obj_a)) * 100.0 if non_obj_a > 0 else (0.0 if delta == 0 else 100.0)
        max_non_obj_pct = max(max_non_obj_pct or 0.0, pct)
        diffs.append(
            {
                "repo": repo,
                "objects_diff_bytes": 0,
                "packed_diff_bytes": 0,
                "non_object_a_bytes": non_obj_a,
                "non_object_b_bytes": non_obj_b,
                "non_object_diff_bytes": delta,
                "non_object_diff_pct": round(pct, 4),
            }
        )
    if max_non_obj_pct is not None and max_non_obj_pct > max_non_object_pct_drift:
        raise LadderError(
            f"A-A non-object drift {max_non_obj_pct:.4f}% exceeded limit {max_non_object_pct_drift:.4f}%"
        )
    return {
        "repos_compared": len(diffs),
        "objects_exact_match": True,
        "packed_exact_match": True,
        "max_non_object_diff_pct": None if max_non_obj_pct is None else round(max_non_obj_pct, 4),
        "per_repo": diffs,
    }


def detect_repo_sha(repo_root: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def host_description() -> str:
    return f"{platform.system()} {platform.release()} {platform.machine()} (cpus={os.cpu_count()})"


def main(argv: Optional[Sequence[str]] = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run amplification measurements on manifest entries")
    p_run.add_argument(
        "--manifest",
        type=Path,
        default=repo_root / "scripts" / "bench" / "amplification_ladder.tsv",
    )
    p_run.add_argument("--fg-bin", type=Path, required=True)
    p_run.add_argument("--fg-sha", default=None)
    p_run.add_argument("--git-bin", default=None)
    p_run.add_argument("--repos", nargs="*", default=None, help="Subset of manifest repo names")
    p_run.add_argument("--local-mirror-dir", type=Path, default=None)
    p_run.add_argument("--mirror-cache-dir", type=Path, default=None)
    p_run.add_argument("--bare-cache-dir", type=Path, default=None)
    p_run.add_argument("--work-dir", type=Path, default=None)
    p_run.add_argument(
        "--existing-root",
        action="append",
        default=[],
        help="Read-only pre-populated root override in the form repo=/abs/path",
    )
    p_run.add_argument("--max-expanded-mib", type=int, default=IMPORT_MAX_EXPANDED_MIB_DEFAULT)
    p_run.add_argument("--import-timeout-secs", type=int, default=1800)
    p_run.add_argument("--skip-index", action="store_true")
    p_run.add_argument("--no-aggregate", action="store_true")
    p_run.add_argument("--output", type=Path, required=True)

    p_meas = sub.add_parser("measure-root", help="Strictly classify and measure an existing storage root")
    p_meas.add_argument("root", type=Path)
    p_meas.add_argument("--packed-bytes", type=int, default=None)

    p_aa = sub.add_parser("check-aa", help="Verify A-A reproducibility across two NDJSON runs")
    p_aa.add_argument("run_a", type=Path)
    p_aa.add_argument("run_b", type=Path)
    p_aa.add_argument("--max-non-object-pct-drift", type=float, default=5.0)

    p_sum = sub.add_parser("summarize", help="Print a Markdown summary table from an NDJSON artifact")
    p_sum.add_argument("artifact", type=Path)

    args = parser.parse_args(argv)

    try:
        if args.cmd == "measure-root":
            comps = measure_storage_root(args.root)
            out: Dict[str, object] = {
                "root": str(args.root),
                "components": {
                    k: {
                        "apparent_bytes": v.apparent_bytes,
                        "allocated_bytes": v.allocated_bytes,
                        "file_count": v.file_count,
                    }
                    for k, v in comps.items()
                },
            }
            if args.packed_bytes is not None:
                out["ratios"] = compute_amplification(comps, args.packed_bytes)
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0

        if args.cmd == "check-aa":
            report = compare_aa_runs(args.run_a, args.run_b, args.max_non_object_pct_drift)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0

        if args.cmd == "summarize":
            rows = [
                json.loads(line)
                for line in args.artifact.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            print("| Repo | Class | Mode | Objects | Packed (MiB) | Expanded (MiB) | A_obj | A_total (no idx) | A_total (with idx) |")
            print("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
            for r in rows:
                p_mib = r["packed_bytes"] / (1024 * 1024)
                e_mib = r["expanded_bytes"] / (1024 * 1024)
                a_obj = f"{r['a_obj']:.2f}x" if r["a_obj"] is not None else "n/a"
                a_no = f"{r['a_total_without_index']:.2f}x" if r["a_total_without_index"] is not None else "n/a"
                a_wi = f"{r['a_total_with_index']:.2f}x" if r["a_total_with_index"] is not None else "n/a"
                print(
                    f"| `{r['repo']}` | `{r['corpus_class']}` | `{r['mode']}` | {r['objects']:,} "
                    f"| {p_mib:.2f} | {e_mib:.2f} | {a_obj} | {a_no} | {a_wi} |"
                )
            return 0

        if args.cmd == "run":
            manifest_rows = load_manifest(args.manifest)
            if args.repos:
                wanted = set(args.repos)
                by_name = {r.repo for r in manifest_rows}
                missing = sorted(wanted - by_name)
                if missing:
                    raise LadderError(f"unknown --repos requested: {missing}")
                manifest_rows = [r for r in manifest_rows if r.repo in wanted]
            existing_map: Dict[str, Path] = {}
            for spec in args.existing_root:
                if "=" not in spec:
                    raise LadderError(f"invalid --existing-root {spec!r}; expected repo=/path")
                name, path_s = spec.split("=", 1)
                existing_map[name] = Path(path_s)

            fg_sha = args.fg_sha or detect_repo_sha(repo_root)
            git_bin, git_version, oracle_matched = resolve_git_bin(repo_root, args.git_bin)
            host_desc = host_description()

            mirror_temp_ctx = None
            if args.mirror_cache_dir is not None:
                mirror_cache_dir = args.mirror_cache_dir
                mirror_cache_dir.mkdir(parents=True, exist_ok=True)
            elif args.work_dir is not None:
                mirror_cache_dir = args.work_dir / "mirrors"
                mirror_cache_dir.mkdir(parents=True, exist_ok=True)
            else:
                mirror_temp_ctx = tempfile.TemporaryDirectory(prefix="fg-amp-mirrors-")
                mirror_cache_dir = Path(mirror_temp_ctx.name)

            if args.work_dir is not None:
                args.work_dir.mkdir(parents=True, exist_ok=True)

            try:
                records: List[Dict[str, object]] = []
                total_rows = len(manifest_rows)
                for idx, row in enumerate(manifest_rows, 1):
                    print(
                        f"[ladder] ({idx}/{total_rows}) {row.repo} ({row.corpus_class}) ...",
                        file=sys.stderr,
                        flush=True,
                    )
                    if args.work_dir is not None:
                        rec = measure_manifest_row(
                            row,
                            fg_bin=args.fg_bin,
                            fg_sha=fg_sha,
                            git_bin=git_bin,
                            git_version=git_version,
                            oracle_pin_matched=oracle_matched,
                            host_desc=host_desc,
                            work_dir=args.work_dir,
                            local_mirror_dir=args.local_mirror_dir,
                            mirror_cache_dir=mirror_cache_dir,
                            bare_cache_dir=args.bare_cache_dir,
                            existing_root=existing_map.get(row.repo),
                            max_expanded_mib=args.max_expanded_mib,
                            import_timeout_secs=args.import_timeout_secs,
                            skip_index=args.skip_index,
                        )
                    else:
                        with tempfile.TemporaryDirectory(prefix=f"fg-amp-{row.repo}-") as td:
                            rec = measure_manifest_row(
                                row,
                                fg_bin=args.fg_bin,
                                fg_sha=fg_sha,
                                git_bin=git_bin,
                                git_version=git_version,
                                oracle_pin_matched=oracle_matched,
                                host_desc=host_desc,
                                work_dir=Path(td),
                                local_mirror_dir=args.local_mirror_dir,
                                mirror_cache_dir=mirror_cache_dir,
                                bare_cache_dir=args.bare_cache_dir,
                                existing_root=existing_map.get(row.repo),
                                max_expanded_mib=args.max_expanded_mib,
                                import_timeout_secs=args.import_timeout_secs,
                                skip_index=args.skip_index,
                            )
                    records.append(rec)
                    # Flush progress after each repo so long runs expose completed rows immediately.
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    args.output.write_text(
                        "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
                        encoding="utf-8",
                    )
                    print(
                        f"[ladder] ({idx}/{total_rows}) {row.repo}: mode={rec['mode']} outcome={rec['outcome']} "
                        f"index={rec.get('index_outcome')} objects={rec['objects']} a_obj={rec['a_obj']} "
                        f"a_total_no={rec['a_total_without_index']} a_total_wi={rec['a_total_with_index']} "
                        f"elapsed_ms={rec['elapsed_ms']}",
                        file=sys.stderr,
                        flush=True,
                    )
                if not args.no_aggregate:
                    agg = aggregate_many_small_tenant(records)
                    if agg is not None:
                        records.append(agg)
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(
                    "\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
                    encoding="utf-8",
                )
            finally:
                if mirror_temp_ctx is not None:
                    mirror_temp_ctx.cleanup()
            return 0
    except UnknownStoragePathError as exc:
        print(f"amplification_ladder: unknown storage path: {exc}", file=sys.stderr)
        return 2
    except LadderError as exc:
        print(f"amplification_ladder: error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
