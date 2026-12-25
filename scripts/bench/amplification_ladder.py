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
import errno
import hashlib
import heapq
import json
import math
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote_from_bytes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e/suites/benchmark"))
try:
    from perf_transport import PIN, USER_AGENT, Incomplete, PinnedGit, capture, digest
finally:
    sys.path.pop(0)

GitCommand = str | Sequence[str] | PinnedGit

SCHEMA = "frankengit.amplification.v1"
TENANT_HEX = "11111111111111111111111111111111"
REPO_HEX = "22222222222222222222222222222222"
PRINCIPAL_HEX = "33333333333333333333333333333333"

IMPORT_MAX_EXPANDED_MIB_DEFAULT = 16384
# Deterministic repack settings per zy8q.49 specification.
REPACK_WINDOW = "10"
REPACK_DEPTH = "50"
CACHE_METADATA = "fg-amplification.stats.json"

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
        "authority.fsqlite-shm-guard.lock",
        "authority.fsqlite-write-gate.lock",
        "authority.fsqlite-write-queue.lock",
        "authority.fsqlite.fsqlite-shm",
        "authority.fsqlite-fsqlite-ns-gate",
        "authority.fsqlite-fsqlite-ns-use",
        "authority.fsqlite.fsqlite-migration-state",
    }
)
OBJECTS_EXACT_ROOT_FILES = frozenset({"object-publication-v1.lock"})
STAGING_EXACT_ROOT_FILES = frozenset({"staging-owner-v1.lock"})
MAINTENANCE_EXACT_ROOT_FILES = frozenset(
    {
        # Native restore retains both files after publication for lost-response retries.
        ".restore-intent",
        ".restore-lock",
        # Rollback guard, written before the first file in a newer storage format:
        # fgit-object-fabric/src/local_features.rs.
        "storage-features.v1",
        ".storage-features.lock",
    }
)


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
    if top in ("derived-index-store", "derived-index-generations", "projections"):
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
    return _scan_storage_root(root, audit=False)[0]


def measure_stable_storage_root(root: Path) -> Dict[str, ComponentBytes]:
    """Count a closed store once per inode and check it stayed quiescent.

    Both scans reject duplicate inodes. Report the first observation, including
    its allocation, since deferred writeback may change st_blocks independently
    of the file identities and logical contents checked by the second scan.
    """
    components, before = _scan_storage_root(root, audit=True)
    if _scan_storage_root(root, audit=True)[1] != before:
        raise LadderError("closed storage changed during measurement")
    return components


def _scan_storage_root(root: Path, *, audit: bool) -> tuple[Dict[str, ComponentBytes], bytes]:
    """Fingerprint a quiescent store while counting its original inodes."""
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
            "projections",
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

    # Detect replacement and same-size edits during the native audit. Ignore
    # atime and deferred block allocation, both of which can change on reads.
    fingerprint = hashlib.sha256()
    linked = set()

    def observe(path: str, st: os.stat_result) -> None:
        identity = (path, st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        fingerprint.update(ascii(identity).encode("ascii"))

    for dirpath, dirnames, filenames in os.walk(root, onerror=scan_error, followlinks=False):
        dp = Path(dirpath)
        if audit:
            observe(dp.relative_to(root).as_posix(), dp.lstat())
        dirnames.sort()
        # os.walk lists directory symlinks here but never descends into them.
        for dname in dirnames:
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
            if audit:
                if st.st_nlink > 1:
                    identity = (st.st_dev, st.st_ino)
                    if identity in linked:
                        raise LadderError(f"storage measurement would double-count linked file: {rel}")
                    linked.add(identity)
                observe(rel, st)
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
    }, fingerprint.digest()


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
        if repo in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]+", repo):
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


def oracle_sources(repo_root: Path):
    """Read pin id, version, commit and archive digest from the oracle registry."""
    pins_path = repo_root / "scripts" / "e2e" / "oracle" / "pins.tsv"
    if pins_path.is_file():
        for raw in pins_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) == 7:
                yield parts[0], parts[1], parts[3], parts[5]


def load_oracle_pins(repo_root: Path) -> List[Tuple[str, str]]:
    return [(pin, version) for pin, version, _, _ in oracle_sources(repo_root)]


def check_offline_source(repo_root: Path, identity: dict, version: str) -> None:
    """Check recorded source identity. Only PinnedGit verifies installed executables."""
    if not isinstance(identity, dict) or not any(
        identity.get("pin") == pin == PIN and version == f"git version {number}"
        and identity.get("commit") == commit and identity.get("source_sha256") == source
        for pin, number, commit, source in oracle_sources(repo_root)
    ):
        raise LadderError("unexpected offline Git source or version")
    for key in ("receipt_sha256", "git_sha256", "git-remote-http_sha256", "git-http-backend_sha256"):
        if not isinstance(identity.get(key), str) or not re.fullmatch("[0-9a-f]{64}", identity[key]):
            raise LadderError(f"invalid offline Git {key}")
    if not isinstance(identity.get("build_flags"), str) or not identity["build_flags"].strip():
        raise LadderError("missing offline Git build flags")


def git_env_for_bin(git_bin: str) -> Dict[str, str]:
    """Return a clean non-interactive environment bound to `git_bin`'s exec-path when present."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "/bin/false"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_HTTP_USER_AGENT"] = USER_AGENT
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
        [git_bin, "--version"], text=True, env=git_env_for_bin(git_bin), timeout=30
    ).strip()
    # A version string alone cannot identify a verified executable or its helpers.
    return git_bin, ver_out, False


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


def git_command(git_bin: GitCommand, directory: Path, *, writable=False, source=None):
    if isinstance(git_bin, PinnedGit):
        return git_bin.file_command(directory, readonly=not writable, source=source), {}
    if isinstance(git_bin, str):
        return [git_bin], git_env_for_bin(git_bin)
    return list(git_bin), {}


def prepare_exact_closure_bare_repo(
    git_bin: GitCommand,
    row: ManifestRow,
    bare_dest: Path,
    local_mirror_dir: Optional[Path],
    mirror_cache_dir: Path,
) -> Tuple[int, Dict[str, object]]:
    """Build a deterministic single-ref bare repository containing ONLY `row.pinned_commit`.

    Runs deterministic `git -c pack.threads=1 repack -a -d -f --window=10 --depth=50`
    and returns `(packed_bytes, pack_stats)`.
    """
    bare_dest = bare_dest.resolve()
    cached = mirror_cache_dir.resolve() / f"{row.repo}.git"
    candidates = []
    if local_mirror_dir is not None:
        candidates.extend((local_mirror_dir / row.repo, local_mirror_dir / f"{row.repo}.git"))
    candidates.append(cached)
    for candidate in candidates:
        if not candidate.is_dir():
            continue
        # Do not expose a working tree or its siblings to the oracle.
        source_repo = (candidate / ".git" if (candidate / ".git").is_dir() else candidate).resolve()
        command, env = git_command(git_bin, source_repo)
        chk = subprocess.run(
            [*command, "-C", str(source_repo), "cat-file", "-e", f"{row.pinned_commit}^{{commit}}"],
            stdout=subprocess.DEVNULL, env=env, timeout=60,
        )
        if chk.returncode == 0:
            break
    else:
        if not isinstance(git_bin, str):
            raise LadderError(f"offline source missing for {row.repo} at {row.pinned_commit}")
        command, env = git_command(git_bin, mirror_cache_dir)
        if not cached.exists():
            subprocess.run(
                [*command, "clone", "--bare", "--quiet", row.source_url, str(cached)],
                check=True,
                env=env,
                timeout=1800,
            )
        chk = subprocess.run(
            [*command, "-C", str(cached), "cat-file", "-e", f"{row.pinned_commit}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            env=env,
            timeout=60,
        )
        if chk.returncode != 0:
            subprocess.run(
                [*command, "-C", str(cached), "fetch", "--quiet", "origin", row.pinned_commit],
                check=True,
                env=env,
                timeout=1800,
            )
        source_repo = cached

    # Materialize exact closure of `row.pinned_commit` into a clean bare repo with refs/heads/main.
    bare_dest.mkdir(parents=True)
    command, env = git_command(git_bin, bare_dest, writable=True, source=source_repo)
    subprocess.run(
        [*command, "init", "--bare", "--quiet", "-b", "main", str(bare_dest)],
        check=True,
        env=env,
        timeout=60,
    )
    subprocess.run(
        [
            *command,
            "-C",
            str(bare_dest),
            "fetch",
            "--quiet",
            "--no-tags",
            "/source" if isinstance(git_bin, PinnedGit) else str(source_repo),
            f"{row.pinned_commit}:refs/heads/main",
        ],
        check=True,
        env=env,
        timeout=1800,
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
        timeout=1800,
    )
    return inspect_bare_repo(git_bin, row, bare_dest)


def inspect_bare_repo(git_bin: GitCommand, row: ManifestRow, bare_dest: Path) -> Tuple[int, Dict[str, object]]:
    """Recompute the denominator and corpus from the same single-ref pack fg will read."""
    bare_dest = bare_dest.resolve()
    command, env = git_command(git_bin, bare_dest)

    def read(*args):
        return subprocess.check_output(
            [*command, "-C", str(bare_dest), *args], text=True, env=env, timeout=1800,
        )

    if (not stat.S_ISREG((bare_dest / "HEAD").lstat().st_mode)
            or (bare_dest / "HEAD").read_bytes() != b"ref: refs/heads/main\n"
            or read("for-each-ref", "--format=%(refname) %(objectname) %(symref)")
            != f"refs/heads/main {row.pinned_commit} \n"):
        raise LadderError(f"expected only pinned ref refs/heads/main for {row.repo}")
    for path in ("shallow", "objects/info/alternates", "info/grafts"):
        if (bare_dest / path).exists():
            raise LadderError(f"non-standalone source for {row.repo}: {path}")
    pack_dir = bare_dest / "objects" / "pack"
    pack_files = sorted(pack_dir.glob("pack-*.pack"))
    idx_files = sorted(pack_dir.glob("pack-*.idx"))
    if len(pack_files) != 1 or len(idx_files) != 1:
        raise LadderError(
            f"expected exactly 1 pack+idx after deterministic repack in {pack_dir}, "
            f"got {len(pack_files)} pack(s) and {len(idx_files)} idx(es)"
        )
    if (idx_files[0] != pack_files[0].with_suffix(".idx")
            or not all(stat.S_ISREG(p.lstat().st_mode) for p in (*pack_files, *idx_files))):
        raise LadderError(f"expected matching regular pack and index for {row.repo}")
    packed_bytes = pack_files[0].stat().st_size
    cat_out = read("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)", "--batch-all-objects")
    reachable = read("rev-list", "--objects", "--no-object-names", row.pinned_commit)
    if set(reachable.splitlines()) != {line.partition(" ")[0] for line in cat_out.splitlines()}:
        raise LadderError(f"object set differs from pinned closure for {row.repo}")
    vpack = read("-c", "pack.threads=1", "verify-pack", "-v", str(idx_files[0]))
    size_stats = parse_cat_file_batch_check(cat_out)
    depth_stats = parse_verify_pack_delta_depths(vpack)
    if size_stats["objects"] != depth_stats["objects"]:
        raise LadderError(
            f"object count mismatch between cat-file ({size_stats['objects']}) "
            f"and verify-pack ({depth_stats['objects']}) for {row.repo}"
        )
    stats = {
        **size_stats,
        "pack_sha256": digest(pack_files[0]),
        "delta_depth_histogram": depth_stats["delta_depth_histogram"],
        "delta_objects": depth_stats["delta_objects"],
        "max_delta_depth": depth_stats["max_delta_depth"],
    }
    return packed_bytes, stats


def rank_blob_paths(traversal: bytes, sizes: bytes, packed_bytes: int, stats: dict, limit: int) -> list[dict]:
    """Charge each distinct blob once, to the first name reported by rev-list -z."""
    names: dict[bytes, bytes | None] = {}
    current = None
    if not traversal.endswith(b"\0"):
        raise LadderError("truncated source traversal")
    for record in traversal[:-1].split(b"\0"):
        if re.fullmatch(rb"[0-9a-f]{40}", record) and record not in names:
            names[record] = None
            current = record
        elif current is not None and record.startswith(b"path=") and len(record) > 5:
            names[current] = record[5:]
            current = None
        else:
            raise LadderError("invalid or duplicate source traversal entry")

    by_kind = dict(commit=0, tree=0, blob=0, tag=0)
    expanded = 0
    # This manifest admits SHA-1 only. Pack entries exclude the header and trailer.
    packed = 12 + 20
    paths: dict[bytes, list[int]] = {}
    for line in sizes.splitlines():
        fields = line.split()
        if (len(fields) != 4 or fields[0] not in names or not fields[2].isdigit()
                or not fields[3].isdigit() or len(fields[2]) > 20 or len(fields[3]) > 20):
            raise LadderError("invalid or duplicate source pack entry")
        name = names.pop(fields[0])
        kind = fields[1].decode("ascii", errors="replace")
        raw, disk = int(fields[2]), int(fields[3])
        if kind not in by_kind or disk == 0:
            raise LadderError("invalid packed object type or length")
        by_kind[kind] += 1
        expanded += raw
        packed += disk
        if kind == "blob":
            if name is None:
                raise LadderError("missing source path for blob")
            totals = paths.setdefault(name, [0, 0, 0])
            totals[0] += 1
            totals[1] += raw
            totals[2] += disk
    if (names or by_kind != stats["by_kind"] or sum(by_kind.values()) != stats["objects"]
            or expanded != stats["expanded_bytes"] or packed != packed_bytes):
        raise LadderError("source path costs do not reconcile with the verified pack")
    ranked = heapq.nsmallest(limit, paths.items(), key=lambda item: (-item[1][1], item[0]))
    return [dict(path=quote_from_bytes(name), blobs=count, expanded_bytes=raw, packed_bytes=disk)
            for name, (count, raw, disk) in ranked]


def source_path_costs(git: PinnedGit, row: ManifestRow, bare: Path, size: int, stats: dict, limit: int) -> list[dict]:
    """Keep optional source paths out of the reusable cache metadata."""
    command = git.file_command(bare)

    def read(*args):
        result = capture([*command, *args], timeout=1800)
        if result.returncode:
            raise LadderError(f"cannot read {row.repo} path costs: {result.stderr.decode(errors='replace')[:512]}")
        return result.stdout

    traversal = read("rev-list", "--objects", "-z", row.pinned_commit)
    sizes = read("cat-file", "--batch-all-objects",
                 "--batch-check=%(objectname) %(objecttype) %(objectsize) %(objectsize:disk)")
    costs = rank_blob_paths(traversal, sizes, size, stats, limit)
    packs = list((bare / "objects" / "pack").glob("pack-*.pack"))
    if len(packs) != 1 or digest(packs[0]) != stats["pack_sha256"]:
        raise LadderError(f"source pack changed during path accounting for {row.repo}")
    return costs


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
    closed_legacy = ("; signal observer error: None; shutdown error: None. "
                     "Refused before the import was sealed: nothing was published.")
    closed_clean = ". Refused before the import was sealed: nothing was published."
    reason = None
    if result.returncode == 2 and not result.stdout.strip():
        if message.endswith(closed_legacy):
            reason = message.removesuffix(closed_legacy)
        elif (
            message.endswith(closed_clean)
            and "; signal observer error:" not in message
            and "; shutdown error:" not in message
        ):
            reason = message.removesuffix(closed_clean)
    if reason is not None:
        limit = re.match(r"fg: (?:reachable|packed) object bytes ([0-9]{1,20}) exceed import limit ([0-9]{1,20})\b",
                         reason)
        if limit is None:
            limit = re.fullmatch(r"fg: local Git packed object source .+ refused: "
                                 r"ObjectSizeLimit \{ actual: ([0-9]{1,20}), limit: ([0-9]{1,20}) \}", reason)
        if limit and 0 < int(limit[2]) < int(limit[1]) < 1 << 64:
            return reason
    cause = parse_import_refusal_cause(result.stdout, result.stderr)
    raise LadderError(f"import did not establish a storage limit (exit {result.returncode}): {cause}")


def is_token(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"alg:[1-9][0-9]*:[0-9a-f]{64}", value) is not None


def index_result(result: subprocess.CompletedProcess, commit: str):
    """Read a whole-tree ASCII genesis build receipt, including v2 omissions."""
    if result.returncode:
        reason = result.stderr.strip()
        if result.returncode == 1 and not result.stdout and re.fullmatch(
            r'Operation failed: node workspace refused: SourceIndex\(Lexical\(Limit\("[a-zA-Z ]+"\)\)\)',
            reason,
        ):
            return "refused", reason, None
        # The last line alone advises recovery but omits the exact candidate.
        if reason.startswith("Index publication was not confirmed:"):
            candidate = re.search(r"^Candidate: alg:[1-9][0-9]*:[0-9a-f]{64}$", reason, re.MULTILINE)
            if candidate:
                raise LadderError(f"Index publication was not confirmed. {candidate[0]}. "
                                  "Use index recover on the retained store. Do not infer rollback.")
        detail = parse_import_refusal_cause(result.stdout, result.stderr)
        raise LadderError(f"fg index failed (exit {result.returncode}): {detail}")
    try:
        receipt = json.loads(result.stdout)
    except ValueError as error:
        raise LadderError("missing index activation") from error
    if (not isinstance(receipt, dict) or receipt.get("type") != "index_activation"
            or receipt.get("source_commit") != commit or receipt.get("repository_transaction_created") is not False
            or type(receipt.get("index_number")) is not int or receipt["index_number"] != 1
            or not isinstance(receipt.get("root_tree"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", receipt["root_tree"])
            or not all(is_token(receipt.get(key)) for key in ("index_token", "snapshot_token"))):
        raise LadderError("expected a genesis index activation for the pinned commit")
    if not any(key in receipt for key in ("schema_version", "coverage_complete", "omitted_files", "omitted_source_bytes")):
        return "pass", None, dict(complete=True, omitted_files=0, omitted_source_bytes=0)
    files, size = receipt.get("omitted_files"), receipt.get("omitted_source_bytes")
    if (type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 2
            or receipt.get("coverage_complete") is not False or type(files) is not int or not 0 < files < 1 << 64
            or type(size) is not int or not 0 <= size < 1 << 64):
        raise LadderError("invalid lexical coverage in index activation")
    return "partial", None, dict(complete=False, omitted_files=files, omitted_source_bytes=size)


def run_native(argv: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    """Own the child until it exits, including when this driver receives a signal."""
    result = capture(argv, timeout=timeout, terminate_grace=5)
    return subprocess.CompletedProcess(argv, result.returncode, result.stdout.decode(), result.stderr.decode())


def import_for_measurement(row: ManifestRow, fg_bin: Path, bare_dir: Path, storage_root: Path,
                           import_timeout_secs: int, max_expanded_mib: int) -> Optional[str]:
    if storage_root.exists():
        raise LadderError(f"storage work subdir already exists (use a fresh --work-dir): {storage_root}")
    storage_root.mkdir(parents=True, mode=0o700)

    init = run_native([str(fg_bin), "init", str(storage_root), TENANT_HEX, REPO_HEX, "sha1"], timeout=60)
    if init.returncode:
        raise LadderError(f"fg init failed for {row.repo} (exit {init.returncode}): {init.stderr.strip()[:512]}")
    t_imp = time.monotonic()
    imp = run_native(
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
        timeout=import_timeout_secs + 5,
    )
    imp_ms = int((time.monotonic() - t_imp) * 1000)

    cause = import_refusal(imp)
    if cause is not None:
        print(
            f"[ladder]   {row.repo} fg import refused ({imp_ms}ms, exit {imp.returncode}): {cause}",
            file=sys.stderr,
            flush=True,
        )
    else:
        print(f"[ladder]   {row.repo} fg import ok ({imp_ms}ms)", file=sys.stderr, flush=True)
    return cause


def audited_storage(row: ManifestRow, fg_bin: Path, root: Path, objects: int, payload: int,
                    timeout: int, expected_head: Optional[str] = None) -> tuple[Dict[str, ComponentBytes], dict]:
    """Bind a physical measurement to the pinned tip and complete selected graph."""
    components, before = _scan_storage_root(root, audit=True)
    # Opening the authority database may create locks or recover a WAL. Give
    # each reader private copy-on-write state. Never open the original writable.
    sandbox = [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(fg_bin.resolve(strict=True)), "/fg",
        "--overlay-src", str(root.resolve(strict=True)), "--tmp-overlay", "/store", "--", "/fg",
    ]

    def read(command, *flags, **expected):
        result = capture([*sandbox, command, "/store", TENANT_HEX, REPO_HEX,
                          "--trusted-local", "--object-format", "sha1", *flags], timeout=timeout + 5)
        if result.returncode:
            detail = result.stderr.decode(errors="replace").strip()[:512]
            raise LadderError(f"fg {command} failed for {row.repo} (exit {result.returncode}): {detail}")
        try:
            receipt = json.loads(result.stdout)
        except ValueError as error:
            raise LadderError(f"invalid fg {command} output for {row.repo}") from error
        expected.update(schema_version=1, tenant_id=TENANT_HEX, repository_id=REPO_HEX,
                        object_format="sha1", node_closed=True)
        for key, value in expected.items():
            if (not isinstance(receipt, dict) or key not in receipt
                    or type(receipt[key]) is not type(value) or receipt[key] != value):
                raise LadderError(f"fg {command} mismatch for {row.repo}: {key}")
        return receipt

    refs = read("refs", "--limit", "1", type="reference_page", has_more=False, next_after_hex=None)
    if refs.get("references") != [{"reference_hex": b"refs/heads/main".hex(), "tip": row.pinned_commit}]:
        raise LadderError(f"expected only pinned ref refs/heads/main in storage for {row.repo}")
    token = refs.get("snapshot_token")
    if not is_token(token) or (expected_head is not None and token != expected_head):
        raise LadderError(f"invalid or changed authority head for {row.repo}")
    # A matching tip alone does not exclude additional admitted history.
    # Check every selected object and local edge under the same authority.
    audit = read(
        "fsck", "--expected-head", token, "--max-objects", str(objects), "--max-bytes", str(payload),
        "--max-object-bytes", str(min(payload, 256 << 20)), "--max-blob-bytes", str(payload),
        "--max-edges", "8000000", "--timeout-secs", str(min(timeout, 3600)),
        type="repository_fsck", snapshot_token=token, scope="authority_selected_objects",
        graph_profile="native-closure-v1", references_checked=1, objects_verified=objects,
        payload_bytes_verified=payload, object_graph_verified=True, graph_acyclic=True,
        complete=True, head_revalidated=True, repository_changed=False,
    )
    if not is_token(audit.get("selected_closure_root")):
        raise LadderError(f"invalid selected closure for {row.repo}")
    if _scan_storage_root(root, audit=True)[1] != before:
        raise LadderError(f"storage changed during audit for {row.repo}")
    fields = ("snapshot_token", "selected_closure_root", "objects_verified", "payload_bytes_verified",
              "object_graph_verified")
    return components, {"tip": refs["references"][0]["tip"], **{k: audit[k] for k in fields}}


def prepared_source(
    git_bin: GitCommand, git_version: str, row: ManifestRow, cache: Path,
    local_mirror_dir: Optional[Path], mirror_cache_dir: Path,
) -> tuple[Path, int, dict]:
    """Publish the inspected source and its metadata as one directory."""
    cache.mkdir(parents=True, exist_ok=True)
    key = f"{row.repo}-{row.pinned_commit[:12]}"
    bare = cache / f"{key}.bare"
    legacy = cache / f"{key}.stats.json"

    if not os.path.lexists(bare) and not os.path.lexists(legacy):
        with tempfile.TemporaryDirectory(dir=cache, prefix=".fg-prepare-") as staging:
            candidate = Path(staging) / "source"
            size, stats = prepare_exact_closure_bare_repo(
                git_bin, row, candidate, local_mirror_dir, mirror_cache_dir
            )
            metadata = dict(repo=row.repo, commit=row.pinned_commit, git_version=git_version,
                            packed_bytes=size, pack_stats=stats)
            (candidate / CACHE_METADATA).write_text(json.dumps(metadata, sort_keys=True), encoding="utf-8")
            if not os.path.lexists(bare) and not os.path.lexists(legacy):
                try:
                    candidate.rename(bare)
                except OSError as exc:
                    # A second writer can publish between the check and rename.
                    # A published Git directory is nonempty and cannot be replaced.
                    if exc.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                        raise
                else:
                    return bare, size, stats

    # A losing writer must read the winner's pack, never its own discarded stats.
    embedded = bare / CACHE_METADATA
    if bare.is_symlink() or legacy.is_symlink() or embedded.is_symlink():
        raise LadderError(f"unexpected bare cache symlink for {key}")
    if embedded.exists() and legacy.exists():
        raise LadderError(f"ambiguous bare cache metadata for {key}")
    metadata_path = embedded if embedded.exists() else legacy
    if not bare.is_dir() or not metadata_path.is_file():
        raise LadderError(f"partial bare cache entry for {key}")
    try:
        cached = json.loads(metadata_path.read_bytes())
    except ValueError as exc:
        raise LadderError(f"invalid bare cache metadata for {key}") from exc
    if (not isinstance(cached, dict) or cached.get("git_version") != git_version
            or cached.get("commit") != row.pinned_commit or cached.get("repo") != row.repo):
        raise LadderError(f"bare cache entry mismatch for {key} in {cache}")
    size, stats = inspect_bare_repo(git_bin, row, bare)
    stored = cached.get("pack_stats")
    # Only historical sidecars can predate pack digests.
    if metadata_path == legacy and isinstance(stored, dict):
        stored.setdefault("pack_sha256", stats["pack_sha256"])
    if cached.get("packed_bytes") != size or stored != stats:
        raise LadderError(f"bare cache entry mismatch for {key} against measured pack")
    return bare, size, stats


def measure_manifest_row(
    row: ManifestRow,
    *,
    fg_bin: Path,
    fg_sha: str,
    git_bin: GitCommand,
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
    estimate_only: bool = False,
    top_paths: int = 0,
) -> Dict[str, object]:
    if import_timeout_secs <= 0:
        raise LadderError("expected a positive timeout")
    if estimate_only and (existing_root is not None or max_expanded_mib != IMPORT_MAX_EXPANDED_MIB_DEFAULT):
        raise LadderError("estimation cannot measure a storage root or apply a custom import limit")
    oracle_pin_matched = oracle_pin_matched and isinstance(git_bin, PinnedGit)
    if existing_root is not None and not oracle_pin_matched:
        raise LadderError("existing storage requires the verified offline oracle")
    if top_paths and (not oracle_pin_matched or not 1 <= top_paths <= 100):
        raise LadderError("path accounting requires the pinned offline oracle and a limit of 1 to 100")
    t0 = time.monotonic()
    t_repack = time.monotonic()
    if bare_cache_dir is not None:
        bare_dir, packed_bytes, pack_stats = prepared_source(
            git_bin, git_version, row, bare_cache_dir, local_mirror_dir, mirror_cache_dir
        )
    else:
        bare_dir = work_dir / f"bare-{row.repo}"
        if bare_dir.exists():
            raise LadderError(f"work subdir already exists (use a fresh --work-dir): {bare_dir}")
        packed_bytes, pack_stats = prepare_exact_closure_bare_repo(
            git_bin, row, bare_dir, local_mirror_dir, mirror_cache_dir
        )
    if top_paths:
        pack_stats["top_blob_paths"] = source_path_costs(git_bin, row, bare_dir, packed_bytes, pack_stats, top_paths)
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
        components, audit = audited_storage(row, fg_bin, existing_root, objects_count,
                                           expanded_bytes, import_timeout_secs)
        ratios = compute_amplification(components, packed_bytes)
        # Existing files do not establish a complete activation at this commit.
        ratios["a_total_with_index"] = None
        ratios["a_total_with_index_allocated"] = None
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return _build_record(
            row=row,
            fg_sha=fg_sha,
            git_version=git_version,
            oracle_pin_matched=oracle_pin_matched,
            host_desc=host_desc,
            mode="measured_existing_root",
            source_audit=audit,
            index_outcome="unobserved",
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
    cause = None
    if not estimate_only:
        cause = import_for_measurement(row, fg_bin, bare_dir, storage_root, import_timeout_secs, max_expanded_mib)
    if estimate_only or cause is not None:
        # Native estimation accounts for batch segments and oversized loose
        # objects. Never infer a physical layout or allocation from object count.
        try:
            estimate = run_native(
                [str(fg_bin), "estimate", str(bare_dir), "--json", "--timeout-secs", str(import_timeout_secs)],
                timeout=import_timeout_secs + 5,
            )
            if estimate.returncode:
                detail = parse_import_refusal_cause(estimate.stdout, estimate.stderr)
                raise LadderError(f"fg estimate failed for {row.repo}: {detail}")
            native = json.loads(estimate.stdout)
            prediction = storage_prediction(native, objects_count, packed_bytes,
                                            pack_stats["by_kind"]["commit"], expanded_bytes)
            admission = native.get("import_admission")
            if (native["objects"].get("by_kind") != pack_stats["by_kind"]
                    or not isinstance(admission, dict) or not isinstance(admission.get("refusals"), list)
                    or admission.get("admitted") is not (admission["refusals"] == [])
                    or any(not isinstance(item, dict) or not isinstance(item.get("cause"), str)
                           or not item["cause"] for item in admission["refusals"])):
                raise LadderError(f"inconsistent native object kinds or admission for {row.repo}")
            prediction["import_admission"] = admission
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
            outcome="estimated" if estimate_only else "refused",
            refusal_cause=cause,
            index_outcome="skipped",
            index_refusal_cause=None,
        )

    # Measure before building the search index (still captures any graph index created on import).
    pre_index_components = measure_storage_root(storage_root)

    index_coverage = None
    index_head = None
    if not skip_index:
        t_idx = time.monotonic()
        idx_proc = run_native(
            [
                str(fg_bin),
                "--timeout-secs",
                str(import_timeout_secs),
                "index",
                str(storage_root),
                TENANT_HEX,
                REPO_HEX,
                "sha1",
                "refs/heads/main",
                "build",
                "genesis",
            ],
            timeout=import_timeout_secs + 5,
        )
        idx_ms = int((time.monotonic() - t_idx) * 1000)
        index_outcome, index_refusal_cause, index_coverage = index_result(idx_proc, row.pinned_commit)
        if index_coverage is not None:
            index_head = json.loads(idx_proc.stdout)["snapshot_token"]
        detail = index_refusal_cause or index_coverage
        print(f"[ladder]   {row.repo} fg index {index_outcome} ({idx_ms}ms): {detail}", file=sys.stderr, flush=True)
    else:
        index_outcome = "skipped"
        index_refusal_cause = None

    post_index_components, audit = audited_storage(row, fg_bin, storage_root, objects_count,
                                                  expanded_bytes, import_timeout_secs, index_head)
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
        source_audit=audit,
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
        index_coverage=index_coverage,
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
    index_coverage: Optional[dict] = None,
    prediction: Optional[dict] = None,
    source_audit: Optional[dict] = None,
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
        "pack_sha256": pack_stats["pack_sha256"],
        **({"top_blob_paths": pack_stats["top_blob_paths"]} if "top_blob_paths" in pack_stats else {}),
        "objects": objects_count,
        "by_kind": pack_stats["by_kind"],
        "expanded_bytes": expanded_bytes,
        "packed_bytes": packed_bytes,
        "component": "all",
        "apparent_bytes": ratios["total_apparent_with_index"],
        "allocated_bytes": ratios["total_allocated_with_index"],
        "components": comp_map,
        **({"prediction": prediction} if prediction is not None else {}),
        **({"source_audit": source_audit} if source_audit is not None else {}),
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
        "index_coverage": index_coverage,
    }


def aggregate_many_small_tenant(records: Sequence[Dict[str, object]]) -> Optional[Dict[str, object]]:
    """Aggregate all measured `many_small_repositories` rows into one combined tenant record."""
    small = [
        r
        for r in records
        if r.get("corpus_class") == "many_small_repositories"
        and r.get("mode") in ("measured", "measured_existing_root")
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
    outcomes = {r["index_outcome"] for r in small}
    index_outcome = next(iter(outcomes)) if len(outcomes) == 1 else "mixed"
    if index_outcome != "pass":
        ratios["a_total_with_index"] = None
        ratios["a_total_with_index_allocated"] = None
    pre_index_bytes = None
    if all(r["pre_index_apparent_bytes"] is not None for r in small):
        pre_index_bytes = sum(r["pre_index_apparent_bytes"] for r in small)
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
        "index_outcome": index_outcome,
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
        "a_total_pre_index": None if pre_index_bytes is None else round(pre_index_bytes / packed_bytes, 6),
        "pre_index_apparent_bytes": pre_index_bytes,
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


def existing_roots(specs: Sequence[str], rows: Sequence[ManifestRow], destinations: Sequence[Path | None]) -> dict[str, Path]:
    """Keep every output and scratch directory outside the selected read-only stores."""
    roots = {}
    scratch = [Path(os.environ[k]) for k in ("TMPDIR", "TEMP", "TMP") if os.getenv(k)]
    for spec in specs:
        name, _, value = spec.partition("=")
        root = Path(value)
        if name in roots or name not in {row.repo for row in rows}:
            raise LadderError(f"duplicate or unselected --existing-root repository: {name!r}")
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise LadderError(f"expected --existing-root {name}=/absolute/directory")
        root = root.resolve(strict=True)
        if root in roots.values():
            raise LadderError(f"duplicate --existing-root directory for {name}")
        if any(p is not None and p.resolve().is_relative_to(root) for p in (*destinations, *scratch)):
            raise LadderError(f"output and scratch paths must be outside --existing-root for {name}")
        roots[name] = root
    return roots


def offline_oracle(repo_root: Path, sandbox: Path) -> tuple[PinnedGit, str]:
    if os.environ.get("FGIT_GIT_ORACLE_BIN"):
        raise LadderError("custom Git is not permitted for offline replay")
    git = PinnedGit(repo_root, sandbox, "")
    version = subprocess.check_output(
        [*git.file_command(git.work), "--version"], text=True, timeout=30,
    ).strip()
    check_offline_source(repo_root, git.identity, version)
    return git, version


def check_output(path: Path, cache: Path | None = None) -> None:
    if cache is not None:
        report, base = path.resolve(), cache.resolve()
        if report.is_relative_to(base):
            parts = report.relative_to(base).parts
            if not parts or parts[0].endswith((".bare", ".stats.json", ".git")) or parts[0].startswith(".fg-prepare-"):
                raise LadderError("output would overwrite a prepared source or its metadata")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise LadderError(f"expected an unshared regular output file: {path}")


def write_snapshot(path: Path, records: Sequence[dict], run_id: str, selected: int, *, complete: bool) -> None:
    """Replace the previous view in one rename. Progress is never an A/A input."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".ladder-") as staging:
        pending = Path(staging) / "samples"
        with pending.open("x", encoding="utf-8") as out:
            for record in records:
                sample = dict(record, run_id=run_id, selected_repositories=selected,
                              run_rows=len(records) if complete else None)
                print(json.dumps(sample, sort_keys=True), file=out)
        check_output(path)
        pending.replace(path)


def read_samples(path: Path) -> list[dict]:
    try:
        samples = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except ValueError as exc:
        raise LadderError(f"invalid ladder data in {path}") from exc
    if not samples or any(not isinstance(s, dict) or not isinstance(s.get("repo"), str) for s in samples):
        raise LadderError(f"empty or invalid ladder run: {path}")
    return samples


def completed_run(samples: Sequence[dict], path: Path) -> str:
    """A failed pair can have identical prefixes, including all non-aggregate rows."""
    run_id = samples[0].get("run_id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise LadderError(f"missing run identity or completion data in {path}")
    selected = sum(s.get("mode") != "measured_aggregate" for s in samples)
    if not selected or len(samples) > selected + 1:
        raise LadderError(f"invalid repository selection in {path}")
    for sample in samples:
        if sample.get("run_id") != run_id:
            raise LadderError(f"mixed ladder runs in {path}")
        if (type(sample.get("run_rows")) is not int or sample["run_rows"] != len(samples)
                or type(sample.get("selected_repositories")) is not int
                or sample["selected_repositories"] != selected):
            raise LadderError(f"incomplete ladder run in {path} ({selected} repositories present, "
                              f"{sample.get('selected_repositories')} selected)")
    return run_id


def compare_aa_runs(
    path_a: Path, path_b: Path, max_non_object_pct_drift: float = 5.0
) -> Dict[str, object]:
    """Compare two NDJSON baseline runs at the same fg SHA (A-A reproducibility control)."""
    if not math.isfinite(max_non_object_pct_drift) or max_non_object_pct_drift < 0:
        raise LadderError("A-A drift limit must be finite and nonnegative")

    def load_rows(path: Path):
        samples = read_samples(path)
        rows = {record["repo"]: record for record in samples}
        if len(rows) != len(samples):
            raise LadderError(f"duplicate A-A row in {path}")
        return completed_run(samples, path), rows

    id_a, rows_a = load_rows(path_a)
    id_b, rows_b = load_rows(path_b)
    if id_a == id_b:
        raise LadderError("A-A comparison requires two distinct runs")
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
        for key in ("commit", "source_url", "corpus_class", "history_kind", "fg_sha256",
                    "git_provenance", "git_version", "oracle_pin_matched", "host",
                    "repack_profile", "pack_sha256", "objects", "expanded_bytes", "by_kind", "prediction",
                    "index_coverage", "index_refusal_cause", "member_repos", "top_blob_paths"):
            if ra.get(key) != rb.get(key):
                raise LadderError(f"A-A {key} mismatch for {repo}")
        # Independent imports create different authority heads. The selected
        # object closure must still agree, including for reused stores.
        if "source_audit" in ra or "source_audit" in rb:
            for record in (ra, rb):
                audit = record.get("source_audit")
                if (not isinstance(audit, dict) or not audit.get("tip") or audit["tip"] != record.get("commit")
                        or type(audit.get("objects_verified")) is not int or audit["objects_verified"] != record.get("objects")
                        or type(audit.get("payload_bytes_verified")) is not int
                        or audit["payload_bytes_verified"] != record.get("expanded_bytes")
                        or audit.get("object_graph_verified") is not True
                        or not is_token(audit.get("snapshot_token")) or not is_token(audit.get("selected_closure_root"))):
                    raise LadderError(f"A-A missing or invalid source audit for {repo}")
            if ra["source_audit"]["selected_closure_root"] != rb["source_audit"]["selected_closure_root"]:
                raise LadderError(f"A-A selected closure mismatch for {repo}")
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
            # No physical non-object cost was observed in either forecast.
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
        "run_ids": [id_a, id_b],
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
            timeout=30,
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
    p_run.add_argument("--offline", action="store_true",
                       help="Require the verified Git oracle and use only local mirrors or prepared packs")
    p_run.add_argument("--estimate-only", action="store_true",
                       help="Forecast the verified local corpus without initializing or importing a store (implies --offline)")
    p_run.add_argument("--top-paths", type=int, metavar="N",
                       help="Include the top 1–100 source paths by expanded Git blob bytes (implies --offline)")
    p_run.add_argument("--repos", nargs="*", default=None, help="Subset of manifest repo names")
    p_run.add_argument("--local-mirror-dir", type=Path, default=None)
    p_run.add_argument("--mirror-cache-dir", type=Path, default=None)
    p_run.add_argument("--bare-cache-dir", type=Path, default=None)
    p_run.add_argument("--work-dir", type=Path, default=None)
    p_run.add_argument(
        "--existing-root",
        action="append",
        default=[],
        help="Verify a quiescent benchmark store via fg refs and fsck, repo=/abs/path (implies --offline)",
    )
    p_run.add_argument("--max-expanded-mib", type=int, default=IMPORT_MAX_EXPANDED_MIB_DEFAULT)
    p_run.add_argument("--import-timeout-secs", type=int, default=1800,
                       help="Seconds per import, estimate, index build and audit command (default 1800, fsck cap 3600)")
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
            rows = read_samples(args.artifact)
            try:
                completed_run(rows, args.artifact)
            except LadderError as exc:
                print(f"**Diagnostic only.** {exc}. These rows cannot establish A/A agreement.\n")
            print("| Repo | Class | Mode | Index | Objects | Packed (MiB) | Expanded (MiB) | A_obj | A_total (no idx) | A_total (with idx) |")
            print("| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
            for r in rows:
                p_mib = r["packed_bytes"] / (1024 * 1024)
                e_mib = r["expanded_bytes"] / (1024 * 1024)
                a_obj = f"{r['a_obj']:.2f}x" if r["a_obj"] is not None else "n/a"
                a_no = f"{r['a_total_without_index']:.2f}x" if r["a_total_without_index"] is not None else "n/a"
                a_wi = f"{r['a_total_with_index']:.2f}x" if r["a_total_with_index"] is not None else "n/a"
                index = r.get("index_outcome", "unknown")
                coverage = r.get("index_coverage")
                if coverage and not coverage["complete"]:
                    index = f"{index} ({coverage['omitted_files']:,} omitted)"
                print(
                    f"| `{r['repo']}` | `{r['corpus_class']}` | `{r['mode']}` | {index} | {r['objects']:,} "
                    f"| {p_mib:.2f} | {e_mib:.2f} | {a_obj} | {a_no} | {a_wi} |"
                )
            if any(r.get("top_blob_paths") for r in rows):
                print("\n### Source history by expanded Git blob bytes\n")
                print("| Repo | First Git path | Distinct blobs | Expanded bytes | Packed bytes |")
                print("| --- | --- | ---: | ---: | ---: |")
                for row in rows:
                    for item in row.get("top_blob_paths", []):
                        print(f"| `{row['repo']}` | `{item['path']}` | {item['blobs']:,} | "
                              f"{item['expanded_bytes']:,} | {item['packed_bytes']:,} |")
            forecasts = [r for r in rows if r.get("prediction")]
            if forecasts:
                print("\n### Forecasts in bytes\n")
                print("| Repo | Without index | With index | Default admission |")
                print("| --- | ---: | ---: | --- |")
                for row in forecasts:
                    pred = row["prediction"]
                    admission = pred.get("import_admission")
                    status = "unknown"
                    if admission:
                        status = "admitted" if admission["admitted"] else ", ".join(
                            item["cause"] for item in admission["refusals"]
                        )
                    totals = pred["totals"]
                    print(f"| `{row['repo']}` | {totals['without_index']:,} | {totals['with_index']:,} | {status} |")
            return 0

        if args.cmd == "run":
            # Hash, execute and mount the same file even when --fg-bin has
            # no directory component and another fg is available on PATH.
            args.fg_bin = args.fg_bin.resolve(strict=True)
            if args.top_paths is not None:
                if not 1 <= args.top_paths <= 100:
                    raise LadderError("--top-paths must be between 1 and 100")
                args.offline = True
            if args.estimate_only:
                if args.existing_root or args.max_expanded_mib != IMPORT_MAX_EXPANDED_MIB_DEFAULT:
                    raise LadderError("--estimate-only conflicts with --existing-root and custom --max-expanded-mib")
                args.offline = True
            manifest_rows = load_manifest(args.manifest)
            if args.repos:
                wanted = set(args.repos)
                by_name = {r.repo for r in manifest_rows}
                missing = sorted(wanted - by_name)
                if missing:
                    raise LadderError(f"unknown --repos requested: {missing}")
                manifest_rows = [r for r in manifest_rows if r.repo in wanted]
            existing_map = existing_roots(args.existing_root, manifest_rows,
                                          [args.output, args.work_dir, args.bare_cache_dir])
            if existing_map:
                args.offline = True

            check_output(args.output, args.bare_cache_dir)
            host_desc = host_description()
            with ExitStack() as run:
                if args.offline:
                    if args.git_bin is not None:
                        raise LadderError("custom Git is not permitted for offline replay")
                    sandbox = run.enter_context(tempfile.TemporaryDirectory(prefix="fg-amp-oracle-"))
                    git_bin, git_version = offline_oracle(repo_root, Path(sandbox))
                    fg_sha = args.fg_sha or git_bin.metadata()[0]
                    provenance = git_bin.identity
                else:
                    git_bin, git_version, _ = resolve_git_bin(repo_root, args.git_bin)
                    fg_sha = args.fg_sha or detect_repo_sha(repo_root)
                    provenance = {"git_sha256": digest(Path(shutil.which(git_bin) or git_bin))}
                identity = {"fg_sha256": digest(args.fg_bin), "git_provenance": provenance}
                if args.work_dir is not None:
                    args.work_dir.mkdir(parents=True, exist_ok=True)
                if args.mirror_cache_dir is not None:
                    mirror_cache_dir = args.mirror_cache_dir
                elif args.work_dir is not None:
                    mirror_cache_dir = args.work_dir / "mirrors"
                else:
                    mirror_cache_dir = Path(run.enter_context(tempfile.TemporaryDirectory(prefix="fg-amp-mirrors-")))
                if not args.offline:
                    mirror_cache_dir.mkdir(parents=True, exist_ok=True)
                records: List[Dict[str, object]] = []
                total_rows = len(manifest_rows)
                run_id = os.urandom(16).hex()
                print(f"[ladder] run {run_id}, {total_rows} selected repositories", file=sys.stderr, flush=True)
                for idx, row in enumerate(manifest_rows, 1):
                    print(
                        f"[ladder] ({idx}/{total_rows}) {row.repo} ({row.corpus_class}) ...",
                        file=sys.stderr,
                        flush=True,
                    )
                    with ExitStack() as sample:
                        work_dir = args.work_dir
                        if work_dir is None:
                            work_dir = Path(sample.enter_context(tempfile.TemporaryDirectory(prefix=f"fg-amp-{row.repo}-")))
                        rec = measure_manifest_row(
                            row,
                            fg_bin=args.fg_bin,
                            fg_sha=fg_sha,
                            git_bin=git_bin,
                            git_version=git_version,
                            oracle_pin_matched=isinstance(git_bin, PinnedGit),
                            host_desc=host_desc,
                            work_dir=work_dir,
                            local_mirror_dir=args.local_mirror_dir,
                            mirror_cache_dir=mirror_cache_dir,
                            bare_cache_dir=args.bare_cache_dir,
                            existing_root=existing_map.get(row.repo),
                            max_expanded_mib=args.max_expanded_mib,
                            import_timeout_secs=args.import_timeout_secs,
                            skip_index=args.skip_index,
                            estimate_only=args.estimate_only,
                            top_paths=args.top_paths or 0,
                        )
                    rec.update(identity)
                    records.append(rec)
                    if idx < total_rows:
                        write_snapshot(args.output, records, run_id, total_rows, complete=False)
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
                        agg.update(identity)
                        records.append(agg)
            # Wait for aggregation and the oracle and scratch directories to close.
            write_snapshot(args.output, records, run_id, total_rows, complete=True)
            return 0
    except UnknownStoragePathError as exc:
        print(f"amplification_ladder: unknown storage path: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("amplification_ladder: interrupted. Check the run ID and resolve any pending publication "
              "before reusing a retained store.", file=sys.stderr)
        return 130
    except (LadderError, Incomplete, OSError, subprocess.SubprocessError) as exc:
        print(f"amplification_ladder: error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    # Unwind the active command and close the sandbox before the driver exits.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    signal.signal(signal.SIGHUP, signal.default_int_handler)
    raise SystemExit(main())
