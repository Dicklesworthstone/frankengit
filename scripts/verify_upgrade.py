#!/usr/bin/env python3
"""Single-node upgrade, rollback, future-major refusal, and mixed-version
recovery campaign across two distinct `fg` builds (`frankengit-root-doctrine-x2mv.4.62`,
`frankengit-epic-zy8q.14` / EXIT TEST CG2c).

Usage:
  ./scripts/verify.sh upgrade
  python3 scripts/verify_upgrade.py --repo-root . [--old-sha SHA] [--old-bin PATH] [--new-bin PATH]

Honest non-claims:
  - Covers single-node embedded/self-hosted repositories (SHA-1 and SHA-256).
  - Does NOT cover hosted multi-node rolling upgrades (FG-036b) or multi-region
    mixed versions.
  - Never creates `git worktree` checkouts or side branches; when building an
    earlier SHA from source it exports an isolated `git archive` snapshot outside
    the repository checkout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TENANT = "11" * 16
REPOSITORY = "22" * 16
OWNER = "33" * 16
REVIEWER = "44" * 16
RUN_ID = "61" * 16
FUTURE_SCHEMA_MAJOR = 99
FGC1_MAGIC = b"FGC1"
VALID_UPGRADE_CLASSES = ("compatible", "migrate-forward", "refuse-older")


class UpgradeCampaignError(Exception):
    """Typed refusal or failure during the upgrade campaign."""

    def __init__(self, cause: str, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.cause = cause
        self.message = message
        self.exit_code = exit_code


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise UpgradeCampaignError(
            "command_failed",
            f"command failed (exit {proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}",
        )
    return proc


def last_json_line(proc: subprocess.CompletedProcess[str], label: str) -> dict[str, Any]:
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise UpgradeCampaignError(
            "missing_json_output",
            f"{label}: expected JSON stdout, got empty output; stderr={proc.stderr[-2000:]}",
        )
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise UpgradeCampaignError(
            "malformed_json_output",
            f"{label}: failed to parse JSON line {lines[-1]!r}: {exc}",
        ) from exc


# ---------------------------------------------------------------------------
# CanonicalBody wire-frame FGC1 parser & planted future-major mutator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Fgc1FrameHeader:
    codec_major: int
    codec_minor: int
    domain: str
    schema_family: str
    schema_major: int
    schema_minor: int
    schema_major_offset: int
    payload_offset: int
    payload_len: int


def parse_fgc1_frame(frame: bytes) -> Fgc1FrameHeader:
    """Parse an exact `fgit-codec` FGC1 framed canonical body header."""
    if len(frame) < 12 or frame[:4] != FGC1_MAGIC:
        raise UpgradeCampaignError("invalid_fgc1_magic", "blob does not start with FGC1 magic")
    pos = 4
    codec_major, codec_minor = struct.unpack_from(">HH", frame, pos)
    pos += 4

    if pos + 4 > len(frame):
        raise UpgradeCampaignError("truncated_fgc1", "truncated domain length")
    (domain_len,) = struct.unpack_from(">I", frame, pos)
    pos += 4
    if pos + domain_len > len(frame):
        raise UpgradeCampaignError("truncated_fgc1", "truncated domain bytes")
    domain = frame[pos : pos + domain_len].decode("utf-8")
    pos += domain_len

    if pos + 4 > len(frame):
        raise UpgradeCampaignError("truncated_fgc1", "truncated schema_family length")
    (family_len,) = struct.unpack_from(">I", frame, pos)
    pos += 4
    if pos + family_len + 8 > len(frame):
        raise UpgradeCampaignError("truncated_fgc1", "truncated schema version/payload header")
    schema_family = frame[pos : pos + family_len].decode("utf-8")
    pos += family_len

    schema_major_offset = pos
    schema_major, schema_minor, payload_len = struct.unpack_from(">HHI", frame, pos)
    pos += 8
    if pos + payload_len != len(frame):
        raise UpgradeCampaignError(
            "fgc1_length_mismatch",
            f"FGC1 payload length mismatch: header declares {payload_len}, remaining={len(frame) - pos}",
        )
    return Fgc1FrameHeader(
        codec_major=codec_major,
        codec_minor=codec_minor,
        domain=domain,
        schema_family=schema_family,
        schema_major=schema_major,
        schema_minor=schema_minor,
        schema_major_offset=schema_major_offset,
        payload_offset=pos,
        payload_len=payload_len,
    )


def mutate_fgc1_schema_major(frame: bytes, new_major: int) -> bytes:
    """Rewrite ONLY the 2-byte big-endian `schema_major` field in an FGC1 frame."""
    if not (0 <= new_major <= 65535):
        raise UpgradeCampaignError("invalid_future_major", f"schema_major out of u16 range: {new_major}")
    hdr = parse_fgc1_frame(frame)
    mutated = bytearray(frame)
    struct.pack_into(">H", mutated, hdr.schema_major_offset, new_major)
    return bytes(mutated)


def plant_future_major_in_authority_db(node_dir: Path, future_major: int = FUTURE_SCHEMA_MAJOR) -> dict[str, Any]:
    """Rewrite `authority-head` schema_major in both `fgit_head_slot` and the
    matching `fgit_version_issuance` row so authentication reaches the real
    `fgit-codec` schema-major check rather than failing earlier on token mismatch."""
    db_path = node_dir / "authority.fsqlite"
    if not db_path.is_file():
        raise UpgradeCampaignError("missing_authority_db", f"authority DB not found: {db_path}")

    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        rows = cur.execute("SELECT head_key, token, body_bytes FROM fgit_head_slot").fetchall()
        if len(rows) != 1:
            raise UpgradeCampaignError(
                "unexpected_head_slot_count",
                f"expected 1 head_slot row in {db_path}, found {len(rows)}",
            )
        head_key, token, body_bytes = rows[0]
        hdr = parse_fgc1_frame(bytes(body_bytes))
        if hdr.schema_family != "authority-head":
            raise UpgradeCampaignError(
                "unexpected_head_family",
                f"expected authority-head frame, found {hdr.schema_family!r}",
            )
        mutated = mutate_fgc1_schema_major(bytes(body_bytes), future_major)
        cur.execute(
            "UPDATE fgit_head_slot SET body_bytes = ? WHERE head_key = ?",
            (sqlite3.Binary(mutated), sqlite3.Binary(head_key)),
        )
        cur.execute(
            "UPDATE fgit_version_issuance SET body_bytes = ? WHERE token = ?",
            (sqlite3.Binary(mutated), sqlite3.Binary(token)),
        )
        if cur.rowcount < 1:
            raise UpgradeCampaignError(
                "missing_issuance_row",
                "no matching fgit_version_issuance row updated for head_slot token",
            )
        conn.commit()
        # Flush WAL if present so cold reopen sees the mutated frame immediately.
        cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.commit()
        return {
            "family": hdr.schema_family,
            "original_major": hdr.schema_major,
            "planted_major": future_major,
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Workspace CanonicalBody schema-family extractor & major-version diff checker
# ---------------------------------------------------------------------------


_COMMENT_OR_STRING_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|r#*\".*?\"#*|\".*?(?<!\\)\"",
    re.DOTALL,
)


def _strip_cfg_test_tail(src: str) -> str:
    """Drop trailing `#[cfg(test)] mod ...` blocks from a Rust source file."""
    idx = src.find("#[cfg(test)]")
    if idx == -1:
        return src
    return src[:idx]


def _is_test_rust_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    if "tests" in parts or "benches" in parts or "examples" in parts:
        return True
    name = parts[-1]
    return name == "tests.rs" or name.endswith("_tests.rs") or name.endswith("_test.rs")


def _resolve_int_const(expr: str, constants: dict[str, int]) -> int | None:
    cleaned = expr.strip().rstrip(";").strip()
    if cleaned.isdigit():
        return int(cleaned)
    if cleaned in constants:
        return constants[cleaned]
    if "::" in cleaned:
        tail = cleaned.rsplit("::", 1)[-1]
        if tail in constants:
            return constants[tail]
    return None


def _resolve_family_const(expr: str, str_constants: dict[str, str], struct_families: dict[str, str]) -> str | None:
    cleaned = expr.strip().rstrip(";").strip()
    m = re.search(r'SchemaFamily::from_static\(\s*"([^"]+)"\s*\)', cleaned)
    if m:
        return m.group(1)
    if cleaned in str_constants:
        return str_constants[cleaned]
    m_ref = re.match(r"^([A-Za-z0-9_]+)::SCHEMA_FAMILY$", cleaned)
    if m_ref and m_ref.group(1) in struct_families:
        return struct_families[m_ref.group(1)]
    return None


def extract_canonical_families_from_sources(files: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Extract all production `CanonicalBody` `(family -> {majors, minors, sources})`
    from a map of `{rel_path: rust_source_text}`."""
    int_consts: dict[str, int] = {}
    str_consts: dict[str, str] = {}
    struct_families: dict[str, str] = {}

    # Pass 1: collect file-level integer & SchemaFamily constants across production sources.
    cleaned_files: dict[str, str] = {}
    for path, raw in sorted(files.items()):
        if not path.endswith(".rs") or _is_test_rust_path(path):
            continue
        if not path.startswith("crates/") or "/src/" not in path:
            continue
        if path.startswith("crates/fgit-schema/src/workspace_bodies.rs"):
            continue
        prod = _strip_cfg_test_tail(raw)
        cleaned_files[path] = prod
        for m in re.finditer(r"\bconst\s+([A-Z0-9_]+)\s*:\s*u16\s*=\s*(\d+)\s*;", prod):
            int_consts[m.group(1)] = int(m.group(2))
        for m in re.finditer(
            r'\bconst\s+([A-Z0-9_]+)\s*:\s*SchemaFamily\s*=\s*SchemaFamily::from_static\(\s*"([^"]+)"\s*\)\s*;',
            prod,
        ):
            str_consts[m.group(1)] = m.group(2)

    # Pass 2: direct `impl CanonicalBody for TypeName { ... }` blocks.
    families: dict[str, dict[str, Any]] = {}
    pending_alias_impls: list[tuple[str, str, str, str, str]] = []

    impl_re = re.compile(
        r"impl(?:<[^>]*>)?\s+CanonicalBody\s+for\s+([A-Za-z0-9_:$]+)(?:<[^>]*>)?\s*\{",
        re.MULTILINE,
    )

    def record(family: str, major: int, minor: int, rel_path: str) -> None:
        entry = families.setdefault(family, {"majors": set(), "minors": set(), "sources": set()})
        entry["majors"].add(major)
        entry["minors"].add(minor)
        entry["sources"].add(rel_path)

    for path, src in cleaned_files.items():
        # Handle macro_rules! definitions wrapping `impl CanonicalBody for $var`
        macro_family_matches = re.findall(
            r'([a-z][a-z0-9_]*)\!\s*\(\s*[A-Za-z0-9_]+\s*,\s*"[^"]+"\s*,\s*"([a-z0-9-]+)"',
            src,
        )
        for _macro_name, fam in macro_family_matches:
            # Find major/minor inside the macro definition in this file (default 1.0)
            maj_m = re.search(r"const\s+SCHEMA_MAJOR\s*:\s*u16\s*=\s*([^;]+);", src)
            min_m = re.search(r"const\s+SCHEMA_MINOR\s*:\s*u16\s*=\s*([^;]+);", src)
            maj = _resolve_int_const(maj_m.group(1), int_consts) if maj_m else 1
            mnr = _resolve_int_const(min_m.group(1), int_consts) if min_m else 0
            if maj is not None and mnr is not None:
                record(fam, maj, mnr, path)

        for m in impl_re.finditer(src):
            type_name = m.group(1)
            if type_name.startswith("$"):
                continue
            block = src[m.end() : m.end() + 1200]
            fam_m = re.search(r"const\s+SCHEMA_FAMILY\s*:\s*SchemaFamily\s*=\s*([^;]+);", block)
            maj_m = re.search(r"const\s+SCHEMA_MAJOR\s*:\s*u16\s*=\s*([^;]+);", block)
            min_m = re.search(r"const\s+SCHEMA_MINOR\s*:\s*u16\s*=\s*([^;]+);", block)
            if not (fam_m and maj_m and min_m):
                continue
            fam_expr = fam_m.group(1)
            maj = _resolve_int_const(maj_m.group(1), int_consts)
            mnr = _resolve_int_const(min_m.group(1), int_consts)
            if maj is None or mnr is None:
                continue
            fam = _resolve_family_const(fam_expr, str_consts, struct_families)
            if fam is not None:
                struct_families[type_name] = fam
                record(fam, maj, mnr, path)
            else:
                pending_alias_impls.append((type_name, fam_expr, str(maj), str(mnr), path))

    # Pass 3: resolve cross-file `Type::SCHEMA_FAMILY` aliases (e.g. policy_evidence/*)
    for type_name, fam_expr, maj_s, mnr_s, path in pending_alias_impls:
        fam = _resolve_family_const(fam_expr, str_consts, struct_families)
        if fam is not None:
            struct_families[type_name] = fam
            record(fam, int(maj_s), int(mnr_s), path)

    # Also cross-check canonical-bodies.tsv descriptions so any macro-invoked family
    # whose literal lives in another pattern still surfaces (with major 1 if not found).
    for path, raw in sorted(files.items()):
        if not path.endswith("/canonical-bodies.tsv"):
            continue
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            fam = stripped.split("\t", 1)[0].strip()
            if fam and fam not in families:
                record(fam, 1, 0, path)

    return {
        fam: {
            "majors": sorted(info["majors"]),
            "minors": sorted(info["minors"]),
            "sources": sorted(info["sources"]),
        }
        for fam, info in sorted(families.items())
    }


def extract_canonical_families_at_sha(repo_root: Path, sha: str) -> dict[str, dict[str, Any]]:
    tree_proc = run_cmd(
        ["git", "ls-tree", "-r", "--name-only", sha, "crates/"],
        cwd=repo_root,
    )
    wanted = [
        p
        for p in tree_proc.stdout.splitlines()
        if (p.endswith(".rs") and "/src/" in p and not _is_test_rust_path(p))
        or p.endswith("/canonical-bodies.tsv")
    ]
    # Batch-read all files in a single `git cat-file --batch` invocation (super fast!).
    cat_input = "".join(f"{sha}:{p}\n" for p in wanted).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=str(repo_root),
        input=cat_input,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise UpgradeCampaignError(
            "git_cat_file_failed",
            f"git cat-file --batch failed for {sha}: {proc.stderr.decode(errors='replace')}",
        )
    data = proc.stdout
    pos = 0
    files: dict[str, str] = {}
    for rel_path in wanted:
        nl = data.index(b"\n", pos)
        header = data[pos:nl].decode("utf-8")
        pos = nl + 1
        parts = header.split()
        if len(parts) < 3 or parts[1] == "missing":
            continue
        size = int(parts[2])
        content = data[pos : pos + size]
        pos += size + 1  # trailing newline after blob
        files[rel_path] = content.decode("utf-8", errors="replace")
    return extract_canonical_families_from_sources(files)


def diff_canonical_families(
    old_families: dict[str, dict[str, Any]],
    new_families: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Compare canonical schema families between two SHAs and enforce declared
    upgrade classes for every `SCHEMA_MAJOR` change."""
    policy_map: dict[tuple[str, int, int], dict[str, Any]] = {}
    for row in policy.get("major_transitions", []):
        uclass = row.get("upgrade_class")
        if uclass not in VALID_UPGRADE_CLASSES:
            raise UpgradeCampaignError(
                "invalid_upgrade_policy",
                f"invalid upgrade_class {uclass!r} in policy for family {row.get('family')!r}",
            )
        key = (str(row["family"]), int(row["from_major"]), int(row["to_major"]))
        policy_map[key] = row

    all_names = sorted(set(old_families) | set(new_families))
    major_changes: list[dict[str, Any]] = []
    minor_changes: list[dict[str, Any]] = []
    added_families: list[dict[str, Any]] = []
    removed_families: list[dict[str, Any]] = []

    for fam in all_names:
        old_info = old_families.get(fam)
        new_info = new_families.get(fam)
        if old_info is None and new_info is not None:
            added_families.append({"family": fam, "majors": new_info["majors"], "minors": new_info["minors"]})
            continue
        if old_info is not None and new_info is None:
            removed_families.append({"family": fam, "majors": old_info["majors"], "minors": old_info["minors"]})
            continue
        assert old_info is not None and new_info is not None
        if old_info["majors"] != new_info["majors"]:
            old_max = max(old_info["majors"])
            new_max = max(new_info["majors"])
            declared = policy_map.get((fam, old_max, new_max))
            if declared is None:
                raise UpgradeCampaignError(
                    "undeclared_schema_major_change",
                    f"canonical family {fam!r} changed SCHEMA_MAJOR from {old_info['majors']} "
                    f"to {new_info['majors']} without an explicit upgrade_class entry in "
                    f"scripts/upgrade_schema_policy.json",
                )
            major_changes.append(
                {
                    "family": fam,
                    "from_majors": old_info["majors"],
                    "to_majors": new_info["majors"],
                    "upgrade_class": declared["upgrade_class"],
                    "rationale": declared.get("rationale", ""),
                }
            )
        elif old_info["minors"] != new_info["minors"]:
            minor_changes.append(
                {
                    "family": fam,
                    "majors": new_info["majors"],
                    "from_minors": old_info["minors"],
                    "to_minors": new_info["minors"],
                }
            )

    # Effective rollback class is the strictest declared class among major changes.
    strictness = {"compatible": 0, "migrate-forward": 1, "refuse-older": 2}
    effective_class = "compatible"
    for chg in major_changes:
        if strictness[chg["upgrade_class"]] > strictness[effective_class]:
            effective_class = chg["upgrade_class"]

    return {
        "old_family_count": len(old_families),
        "new_family_count": len(new_families),
        "major_changes": major_changes,
        "minor_changes": minor_changes,
        "added_families": added_families,
        "removed_families": removed_families,
        "effective_upgrade_class": effective_class,
        "rollback_rule": policy.get("rollback_rules", {}).get(effective_class, ""),
    }


# ---------------------------------------------------------------------------
# Isolated source build without git worktree (AGENTS.md Standing Policy)
# ---------------------------------------------------------------------------


def build_fg_from_archive(repo_root: Path, sha: str, build_root: Path, label: str) -> Path:
    """Export `sha` via `git archive` into an isolated directory outside the
    repository checkout (NEVER `git worktree add`) and build `fg`."""
    src_dir = build_root / f"src-{label}-{sha[:12]}"
    target_dir = build_root / f"target-{label}-{sha[:12]}"
    src_dir.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)

    archive_proc = subprocess.Popen(
        ["git", "archive", "--format=tar", sha],
        cwd=str(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    tar_proc = subprocess.Popen(
        ["tar", "-xf", "-", "-C", str(src_dir)],
        stdin=archive_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert archive_proc.stdout is not None
    archive_proc.stdout.close()
    _, tar_err = tar_proc.communicate()
    _, arch_err = archive_proc.communicate()
    if archive_proc.returncode != 0 or tar_proc.returncode != 0:
        raise UpgradeCampaignError(
            "archive_export_failed",
            f"failed to export {sha}: git archive={archive_proc.returncode} ({arch_err.decode(errors='replace')}), "
            f"tar={tar_proc.returncode} ({tar_err.decode(errors='replace')})",
        )

    jobs = os.environ.get("CARGO_BUILD_JOBS", "3")
    env = {"CARGO_TARGET_DIR": str(target_dir)}
    run_cmd(
        ["cargo", "build", "--jobs", jobs, "--locked", "-p", "fgit-cli", "--bin", "fg"],
        cwd=src_dir,
        env=env,
        timeout=1800,
    )
    fg_bin = target_dir / "debug" / "fg"
    if not fg_bin.is_file() or not os.access(fg_bin, os.X_OK):
        raise UpgradeCampaignError("built_binary_missing", f"built fg missing at {fg_bin}")
    return fg_bin


def build_fg_current(repo_root: Path, build_root: Path) -> Path:
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(build_root / "target-new-head")))
    jobs = os.environ.get("CARGO_BUILD_JOBS", "3")
    run_cmd(
        ["cargo", "build", "--jobs", jobs, "--locked", "-p", "fgit-cli", "--bin", "fg"],
        cwd=repo_root,
        env={"CARGO_TARGET_DIR": str(target_dir)},
        timeout=1800,
    )
    fg_bin = target_dir / "debug" / "fg"
    if not fg_bin.is_file() or not os.access(fg_bin, os.X_OK):
        raise UpgradeCampaignError("built_binary_missing", f"built fg missing at {fg_bin}")
    return fg_bin


# ---------------------------------------------------------------------------
# Live two-binary upgrade, rollback, future-major & restore campaign
# ---------------------------------------------------------------------------


class StepLogger:
    def __init__(self, ndjson_path: Path, sha_old: str, sha_new: str) -> None:
        self.ndjson_path = ndjson_path
        self.sha_old = sha_old
        self.sha_new = sha_new
        self.records: list[dict[str, Any]] = []

    def record(
        self,
        *,
        repo: str,
        stage: str,
        step: str,
        elapsed_ms: int,
        outcome: str,
        refusal_cause: str | None = None,
        detail: str | None = None,
    ) -> None:
        row: dict[str, Any] = {
            "schema": "frankengit.upgrade_step.v1",
            "ts": datetime.now(timezone.utc).isoformat(),
            "sha_old": self.sha_old,
            "sha_new": self.sha_new,
            "repo": repo,
            "stage": stage,
            "step": step,
            "elapsed_ms": elapsed_ms,
            "outcome": outcome,
            "refusal_cause": refusal_cause,
        }
        if detail is not None:
            row["detail"] = detail
        self.records.append(row)
        with self.ndjson_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")


def build_seed_git_repo(work_dir: Path, bare_dir: Path, algorithm: str) -> dict[str, Any]:
    run_cmd(["git", "init", f"--object-format={algorithm}", "-b", "main", str(work_dir)])
    run_cmd(["git", "config", "user.name", "Upgrade Campaign"], cwd=work_dir)
    run_cmd(["git", "config", "user.email", "upgrade-campaign@example.invalid"], cwd=work_dir)

    readme_bytes = f"FrankenGit upgrade campaign corpus ({algorithm})\n".encode("utf-8")
    workflow_bytes = (
        "name: upgrade-check\n"
        "on: push\n"
        "jobs:\n"
        "  verify_job:\n"
        "    runs-on: fgit-trusted-local\n"
        "    steps:\n"
        "      - run: printf upgrade-workflow-ok\n"
    ).encode("utf-8")
    (work_dir / "README.md").write_bytes(readme_bytes)
    (work_dir / "workflow.yml").write_bytes(workflow_bytes)

    env = {
        "GIT_AUTHOR_DATE": "1700001000 +0000",
        "GIT_COMMITTER_DATE": "1700001000 +0000",
    }
    run_cmd(["git", "add", "README.md", "workflow.yml"], cwd=work_dir, env=env)
    run_cmd(["git", "commit", "-m", "Initial upgrade campaign commit"], cwd=work_dir, env=env)
    main_oid = run_cmd(["git", "rev-parse", "HEAD"], cwd=work_dir).stdout.strip()

    # Create a second branch `feature` with a second commit for workflow check publication.
    run_cmd(["git", "checkout", "-b", "feature"], cwd=work_dir)
    feature_bytes = f"feature payload ({algorithm})\n".encode("utf-8")
    (work_dir / "feature.txt").write_bytes(feature_bytes)
    run_cmd(["git", "add", "feature.txt"], cwd=work_dir, env=env)
    run_cmd(["git", "commit", "-m", "Feature commit for workflow record"], cwd=work_dir, env=env)
    feature_oid = run_cmd(["git", "rev-parse", "HEAD"], cwd=work_dir).stdout.strip()

    run_cmd(["git", "init", "--bare", f"--object-format={algorithm}", str(bare_dir)])
    run_cmd(
        ["git", "push", str(bare_dir), "refs/heads/main:refs/heads/main", "refs/heads/feature:refs/heads/feature"],
        cwd=work_dir,
    )
    # Unpack into loose objects for `fg import`.
    pack_dir = bare_dir / "objects" / "pack"
    if pack_dir.is_dir():
        for pack in list(pack_dir.glob("*.pack")):
            idx = pack.with_suffix(".idx")
            pack_bytes = pack.read_bytes()
            pack.unlink()
            if idx.exists():
                idx.unlink()
            proc = subprocess.run(
                ["git", "unpack-objects"],
                cwd=str(bare_dir),
                input=pack_bytes,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise UpgradeCampaignError(
                    "git_unpack_failed",
                    f"git unpack-objects failed: {proc.stderr.decode(errors='replace')}",
                )
    return {
        "main_oid": main_oid,
        "feature_oid": feature_oid,
        "readme_sha256": hashlib.sha256(readme_bytes).hexdigest(),
        "workflow_sha256": hashlib.sha256(workflow_bytes).hexdigest(),
        "feature_sha256": hashlib.sha256(feature_bytes).hexdigest(),
    }


def serve_and_exercise_git(
    fg_bin: Path,
    node_dir: Path,
    work_dir: Path,
    *,
    allow_receive: bool,
    expected_refs: dict[str, str],
    push_branch: str | None = None,
) -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    token = "b" * 64
    token_file = work_dir / "http.token"
    token_file.write_text(token + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    out_path = work_dir / "serve.out"
    err_path = work_dir / "serve.err"
    args = [
        str(fg_bin),
        "serve-http",
        str(node_dir),
        TENANT,
        REPOSITORY,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        str(token_file),
        "--principal",
        OWNER,
        "--idle-timeout-secs",
        "2",
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
        "--max-sessions",
        "32",
        "--max-in-flight",
        "4",
    ]
    if allow_receive:
        args.append("--allow-receive")

    pushed_oid: str | None = None
    with out_path.open("w", encoding="utf-8") as out_f, err_path.open("w", encoding="utf-8") as err_f:
        proc = subprocess.Popen(args, stdout=out_f, stderr=err_f)
        try:
            deadline = time.monotonic() + 30.0
            ready = None
            while time.monotonic() < deadline:
                for ln in out_path.read_text(encoding="utf-8").splitlines():
                    try:
                        rec = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if rec.get("type") == "smart_http_listening":
                        ready = rec
                        break
                if ready is not None:
                    break
                if proc.poll() is not None:
                    raise UpgradeCampaignError(
                        "serve_http_early_exit",
                        f"fg serve-http exited early ({proc.returncode}): {err_path.read_text(encoding='utf-8')[-2000:]}",
                    )
                time.sleep(0.05)
            if ready is None:
                raise UpgradeCampaignError("serve_http_timeout", "fg serve-http did not become ready within 30s")
            url = ready["url"]

            clone_dir = work_dir / "cloned"
            run_cmd(
                [
                    "git",
                    "-c",
                    f"http.extraHeader=Authorization: Bearer {token}",
                    "clone",
                    url,
                    str(clone_dir),
                ]
            )
            # Fetch all refs so we can assert every expected branch tip.
            run_cmd(
                [
                    "git",
                    "-c",
                    f"http.extraHeader=Authorization: Bearer {token}",
                    "fetch",
                    "origin",
                    "+refs/heads/*:refs/remotes/origin/*",
                ],
                cwd=clone_dir,
            )
            for ref_short, exp_oid in expected_refs.items():
                got_oid = run_cmd(
                    ["git", "rev-parse", f"refs/remotes/origin/{ref_short}"],
                    cwd=clone_dir,
                ).stdout.strip()
                if got_oid != exp_oid:
                    raise UpgradeCampaignError(
                        "clone_ref_mismatch",
                        f"cloned ref {ref_short} got {got_oid} != expected {exp_oid}",
                    )

            if push_branch is not None:
                run_cmd(["git", "config", "user.name", "Upgraded Push"], cwd=clone_dir)
                run_cmd(["git", "config", "user.email", "upgraded-push@example.invalid"], cwd=clone_dir)
                run_cmd(["git", "checkout", "-b", push_branch], cwd=clone_dir)
                (clone_dir / "post_upgrade.txt").write_text("written under new fg binary\n", encoding="utf-8")
                env = {
                    "GIT_AUTHOR_DATE": "1700002000 +0000",
                    "GIT_COMMITTER_DATE": "1700002000 +0000",
                }
                run_cmd(["git", "add", "post_upgrade.txt"], cwd=clone_dir, env=env)
                run_cmd(["git", "commit", "-m", "Commit pushed after upgrade"], cwd=clone_dir, env=env)
                pushed_oid = run_cmd(["git", "rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
                run_cmd(
                    [
                        "git",
                        "-c",
                        f"http.extraHeader=Authorization: Bearer {token}",
                        "push",
                        "origin",
                        f"HEAD:refs/heads/{push_branch}",
                    ],
                    cwd=clone_dir,
                )

            proc.wait(timeout=30)
            if proc.returncode != 0:
                raise UpgradeCampaignError(
                    "serve_http_drain_failed",
                    f"fg serve-http exited {proc.returncode}: {err_path.read_text(encoding='utf-8')[-2000:]}",
                )
            records = [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            drained = [r for r in records if r.get("type") == "smart_http_drained"]
            if len(drained) != 1:
                raise UpgradeCampaignError("missing_drain_receipt", "fg serve-http did not emit smart_http_drained")
            return {"clone_ok": True, "pushed_oid": pushed_oid}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def run_format_campaign(
    *,
    algorithm: str,
    old_bin: Path,
    new_bin: Path,
    effective_upgrade_class: str,
    scratch_root: Path,
    logger: StepLogger,
) -> dict[str, Any]:
    root = scratch_root / algorithm
    root.mkdir(parents=True, exist_ok=True)
    src_work = root / "src-work"
    src_bare = root / "src.git"
    node = root / "node"
    runs_dir = root / "workflow-runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(runs_dir, 0o700)

    common = [str(node), TENANT, REPOSITORY, "--trusted-local", "--object-format", algorithm]

    def timed(stage: str, step: str, fn):
        t0 = time.monotonic()
        try:
            res = fn()
        except UpgradeCampaignError as err:
            logger.record(
                repo=algorithm,
                stage=stage,
                step=step,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                outcome="fail",
                refusal_cause=err.cause,
                detail=err.message[:500],
            )
            raise
        logger.record(
            repo=algorithm,
            stage=stage,
            step=step,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            outcome="pass",
        )
        return res

    # ---- Stage 1: Populate full repository with OLD binary ----
    corpus = timed("old_create", "seed_git_corpus", lambda: build_seed_git_repo(src_work, src_bare, algorithm))

    timed("old_create", "old_init_and_import", lambda: (
        run_cmd([str(old_bin), "init", str(node), TENANT, REPOSITORY, algorithm]),
        run_cmd([str(old_bin), "import", str(node), TENANT, REPOSITORY, OWNER, "upgrade-seed", str(src_bare)]),
    ))

    # Forge events: open issue #1 + comment #1
    timed("old_create", "old_issue_and_comment", lambda: (
        run_cmd([
            str(old_bin), "issue", "open", str(node), TENANT, REPOSITORY, "1",
            "--trusted-local", "--object-format", algorithm,
            "--principal", OWNER, "--idempotency-key", "upgrade-issue-1",
            "--expected-version", "0", "--title", "Pre-upgrade issue", "--body", "Created on old fg build",
        ]),
        run_cmd([
            str(old_bin), "issue", "comment", str(node), TENANT, REPOSITORY, "1",
            "--trusted-local", "--object-format", algorithm,
            "--principal", OWNER, "--idempotency-key", "upgrade-comment-1",
            "--expected-version", "1", "--body", "Comment recorded on old fg build",
        ]),
    ))

    # Branch protection on refs/heads/main
    timed("old_create", "old_protection_set", lambda: run_cmd([
        str(old_bin), "protection", "set", str(node), TENANT, REPOSITORY,
        "--trusted-local", "--object-format", algorithm,
        "--principal", OWNER, "--idempotency-key", "upgrade-prot-1",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", OWNER, "--require-reviewer", f"refs/heads/main:{REVIEWER}",
    ]))

    # Real trusted workflow execution + recovery + canonical workflow check publication!
    def run_old_workflow() -> dict[str, Any]:
        wf_run = last_json_line(
            run_cmd([
                str(old_bin), "workflow", "run", str(node), TENANT, REPOSITORY, "refs/heads/feature",
                "--trusted-local", "--object-format", algorithm,
                "--workflow", "workflow.yml", "--input", "workflow.yml",
                "--run-parent", str(runs_dir), "--run-id", RUN_ID,
                "--expected-commit", corpus["feature_oid"],
            ]),
            "old workflow run",
        )
        run_dir = runs_dir / f"workflow-{RUN_ID}"
        incarnation = wf_run["run"]["repository_incarnation"]
        marker = sha256_file(run_dir / "attempt.json")
        hist = last_json_line(
            run_cmd([
                str(old_bin), "workflow", "recover", str(run_dir), TENANT, REPOSITORY,
                "--journal-id", marker,
            ]),
            "old workflow recover",
        )
        completed_batch = None
        completed_idx = None
        for entry in hist["entries"]:
            for idx, fact in enumerate(entry["facts"]):
                if fact["status"] == "completed" and fact["job"] == "verify_job":
                    completed_batch = entry["batch_sha256"]
                    completed_idx = idx
                    break
        if completed_batch is None or completed_idx is None:
            raise UpgradeCampaignError("workflow_fact_missing", "verify_job completion fact missing")
        pub = last_json_line(
            run_cmd([
                str(old_bin), "workflow", "publish", str(node), TENANT, REPOSITORY, "refs/heads/feature",
                "--trusted-local", "--object-format", algorithm,
                "--run-directory", str(run_dir), "--journal-id", marker,
                "--batch", completed_batch, "--fact-index", str(completed_idx),
                "--principal-id", OWNER, "--idempotency-key", "upgrade-wf-publish-1",
                "--minimum-pin", hist["snapshot"], "--expected-incarnation", incarnation,
            ]),
            "old workflow publish",
        )
        return {"incarnation": incarnation, "workflow_published": pub}

    timed("old_create", "old_workflow_run_and_publish", run_old_workflow)

    # Old-binary backup archive + baseline bundle + fsck + doctor
    old_backup = root / "old-backup.fgb"
    old_baseline_bundle = root / "old-baseline.bundle"

    def old_backup_and_baseline() -> dict[str, str]:
        run_cmd([
            str(old_bin), "backup", "export", str(node), str(old_backup), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", algorithm,
        ])
        run_cmd([str(old_bin), "fsck", *common])
        run_cmd([str(old_bin), "doctor", str(node), TENANT, REPOSITORY])
        run_cmd([
            str(old_bin), "bundle", "export", str(node), TENANT, REPOSITORY, str(old_baseline_bundle),
            "--trusted-local", "--object-format", algorithm,
        ])
        return {
            "backup_sha256": sha256_file(old_backup),
            "baseline_bundle_sha256": sha256_file(old_baseline_bundle),
        }

    old_digests = timed("old_create", "old_backup_fsck_doctor_bundle", old_backup_and_baseline)

    # Snapshot clean post-Stage-1 node copy for planted-future-major & permitted twin!
    snapshot_for_negative = root / "node-snapshot-clean"
    shutil.copytree(node, snapshot_for_negative)

    # ---- Stage 2: In-place upgrade to NEW binary ----
    def new_open_and_verify() -> dict[str, Any]:
        run_cmd([str(new_bin), "fsck", *common])
        run_cmd([str(new_bin), "doctor", str(node), TENANT, REPOSITORY])
        prot = last_json_line(run_cmd([str(new_bin), "protection", "show", *common]), "new protection show")
        issues = last_json_line(run_cmd([str(new_bin), "issue", "list", *common]), "new issue list")
        if len(issues.get("issues", issues.get("items", []))) < 1 and "Pre-upgrade issue" not in json.dumps(issues):
            raise UpgradeCampaignError("upgrade_issue_missing", f"pre-upgrade issue missing after upgrade: {issues}")
        if REVIEWER not in json.dumps(prot):
            raise UpgradeCampaignError("upgrade_protection_missing", f"branch protection missing after upgrade: {prot}")
        new_bundle = root / "new-after-upgrade.bundle"
        run_cmd([
            str(new_bin), "bundle", "export", str(node), TENANT, REPOSITORY, str(new_bundle),
            "--trusted-local", "--object-format", algorithm,
        ])
        got_sha = sha256_file(new_bundle)
        if got_sha != old_digests["baseline_bundle_sha256"]:
            raise UpgradeCampaignError(
                "upgrade_bundle_mismatch",
                f"new binary bundle {got_sha} != old baseline {old_digests['baseline_bundle_sha256']}",
            )
        return {"bundle_sha256": got_sha}

    timed("upgrade_in_place", "new_fsck_doctor_metadata_bundle", new_open_and_verify)

    # Stock clone + stock push + new issue under NEW binary
    new_git_res = timed(
        "upgrade_in_place",
        "new_serve_http_clone_and_push",
        lambda: serve_and_exercise_git(
            new_bin,
            node,
            root / "new-http",
            allow_receive=True,
            expected_refs={"main": corpus["main_oid"], "feature": corpus["feature_oid"]},
            push_branch="upgraded",
        ),
    )
    pushed_oid = new_git_res["pushed_oid"]
    assert pushed_oid is not None

    timed("upgrade_in_place", "new_issue_open_and_fsck", lambda: (
        run_cmd([
            str(new_bin), "issue", "open", str(node), TENANT, REPOSITORY, "2",
            "--trusted-local", "--object-format", algorithm,
            "--principal", OWNER, "--idempotency-key", "upgrade-issue-2",
            "--expected-version", "0", "--title", "Post-upgrade issue", "--body", "Created on new fg build",
        ]),
        run_cmd([str(new_bin), "fsck", *common]),
        run_cmd([str(new_bin), "doctor", str(node), TENANT, REPOSITORY]),
    ))

    # ---- Stage 3: Roll back to OLD binary on upgraded storage ----
    def rollback_check() -> dict[str, Any]:
        if effective_upgrade_class == "compatible":
            run_cmd([str(old_bin), "fsck", *common])
            run_cmd([str(old_bin), "doctor", str(node), TENANT, REPOSITORY])
            prot = last_json_line(run_cmd([str(old_bin), "protection", "show", *common]), "old rollback protection")
            issues = last_json_line(run_cmd([str(old_bin), "issue", "list", *common]), "old rollback issues")
            issues_json = json.dumps(issues)
            if "Pre-upgrade issue" not in issues_json or "Post-upgrade issue" not in issues_json:
                raise UpgradeCampaignError("rollback_issue_missing", f"issues missing after rollback: {issues}")
            if REVIEWER not in json.dumps(prot):
                raise UpgradeCampaignError("rollback_protection_missing", f"protection missing after rollback: {prot}")
            serve_and_exercise_git(
                old_bin,
                node,
                root / "old-rollback-http",
                allow_receive=False,
                expected_refs={
                    "main": corpus["main_oid"],
                    "feature": corpus["feature_oid"],
                    "upgraded": pushed_oid,
                },
                push_branch=None,
            )
            return {"mode": "forward_compatible_read", "reads_post_upgrade_state": True}
        # Strict refuse-older / migrate-forward: old binary must refuse with typed exit 2!
        fsck_proc = run_cmd([str(old_bin), "fsck", *common], check=False)
        doc_proc = run_cmd([str(old_bin), "doctor", str(node), TENANT, REPOSITORY], check=False)
        if fsck_proc.returncode == 0 or doc_proc.returncode == 0:
            raise UpgradeCampaignError(
                "rollback_silent_misread",
                f"old binary unexpectedly accepted {effective_upgrade_class} store "
                f"(fsck={fsck_proc.returncode}, doctor={doc_proc.returncode})",
            )
        return {
            "mode": "typed_refusal",
            "fsck_exit": fsck_proc.returncode,
            "doctor_exit": doc_proc.returncode,
        }

    rollback_info = timed("rollback_to_old", "rollback_verification", rollback_check)

    # ---- Stage 4: Planted future-major body refused by BOTH binaries (+ permitted twin) ----
    def planted_future_major_check() -> dict[str, Any]:
        twin_ok = root / "node-twin-permitted"
        planted = root / "node-planted-future-major"
        shutil.copytree(snapshot_for_negative, twin_ok)
        shutil.copytree(snapshot_for_negative, planted)

        # Permitted twin MUST pass on BOTH binaries.
        run_cmd([str(old_bin), "doctor", str(twin_ok), TENANT, REPOSITORY])
        run_cmd([str(new_bin), "doctor", str(twin_ok), TENANT, REPOSITORY])

        planted_meta = plant_future_major_in_authority_db(planted, FUTURE_SCHEMA_MAJOR)

        def assert_refuses_future_major(bin_path: Path, who: str) -> dict[str, Any]:
            fsck_p = run_cmd(
                [str(bin_path), "fsck", str(planted), TENANT, REPOSITORY, "--trusted-local", "--object-format", algorithm],
                check=False,
            )
            doc_p = run_cmd(
                [str(bin_path), "doctor", str(planted), TENANT, REPOSITORY],
                check=False,
            )
            if fsck_p.returncode != 2:
                raise UpgradeCampaignError(
                    "future_major_not_refused",
                    f"{who} fg fsck did not refuse future major {FUTURE_SCHEMA_MAJOR} with exit 2 "
                    f"(got {fsck_p.returncode}): stdout={fsck_p.stdout} stderr={fsck_p.stderr}",
                )
            if doc_p.returncode != 2:
                raise UpgradeCampaignError(
                    "future_major_not_refused",
                    f"{who} fg doctor did not refuse future major {FUTURE_SCHEMA_MAJOR} with exit 2 "
                    f"(got {doc_p.returncode}): stdout={doc_p.stdout} stderr={doc_p.stderr}",
                )
            for cmd_label, proc in (("fg fsck", fsck_p), ("fg doctor", doc_p)):
                text = (proc.stderr + "\n" + proc.stdout).lower()
                if "major" not in text and "schema" not in text and "unsupported" not in text:
                    raise UpgradeCampaignError(
                        "future_major_untyped_error",
                        f"{who} {cmd_label} refusal did not name schema/major/unsupported: {text[:600]}",
                    )
            return {
                "fsck_exit": fsck_p.returncode,
                "doctor_exit": doc_p.returncode,
                "fsck_stderr_excerpt": fsck_p.stderr.strip()[:240],
                "doctor_stderr_excerpt": doc_p.stderr.strip()[:240],
            }

        old_refusal = assert_refuses_future_major(old_bin, "old")
        new_refusal = assert_refuses_future_major(new_bin, "new")
        return {
            "planted": planted_meta,
            "permitted_twin_passed": True,
            "old_refusal": old_refusal,
            "new_refusal": new_refusal,
        }

    future_major_info = timed("planted_future_major", "both_binaries_refuse_future_major_99", planted_future_major_check)

    # ---- Stage 5: Mixed-version recovery (old backup -> new restore -> new doctor & parity) ----
    def mixed_version_restore_check() -> dict[str, Any]:
        restored_dir = root / "restored-under-new"
        run_cmd([
            str(new_bin), "backup", "restore", str(old_backup), str(restored_dir),
            "--trusted-local",
            "--expected-sha256", old_digests["backup_sha256"],
            "--destination-instance", "2",
        ])
        run_cmd([str(new_bin), "doctor", str(restored_dir), TENANT, REPOSITORY])
        restored_common = [str(restored_dir), TENANT, REPOSITORY, "--trusted-local", "--object-format", algorithm]
        run_cmd([str(new_bin), "fsck", *restored_common])
        prot = last_json_line(run_cmd([str(new_bin), "protection", "show", *restored_common]), "restored protection")
        issues = last_json_line(run_cmd([str(new_bin), "issue", "list", *restored_common]), "restored issues")
        if "Pre-upgrade issue" not in json.dumps(issues) or REVIEWER not in json.dumps(prot):
            raise UpgradeCampaignError("restore_metadata_mismatch", "restored node lost issue or branch protection")
        restored_bundle = root / "restored.bundle"
        run_cmd([
            str(new_bin), "bundle", "export", str(restored_dir), TENANT, REPOSITORY, str(restored_bundle),
            "--trusted-local", "--object-format", algorithm,
        ])
        restored_sha = sha256_file(restored_bundle)
        if restored_sha != old_digests["baseline_bundle_sha256"]:
            raise UpgradeCampaignError(
                "restore_bundle_mismatch",
                f"restored bundle {restored_sha} != old baseline {old_digests['baseline_bundle_sha256']}",
            )
        return {
            "doctor_passed": True,
            "fsck_passed": True,
            "restored_bundle_sha256": restored_sha,
            "matches_old_baseline": True,
        }

    restore_info = timed("mixed_version_restore", "old_backup_restored_under_new_binary", mixed_version_restore_check)

    return {
        "algorithm": algorithm,
        "old_backup_sha256": old_digests["backup_sha256"],
        "baseline_bundle_sha256": old_digests["baseline_bundle_sha256"],
        "post_upgrade_pushed_oid": pushed_oid,
        "rollback": rollback_info,
        "planted_future_major": future_major_info,
        "mixed_version_restore": restore_info,
        "status": "pass",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".", help="FrankenGit repository root")
    parser.add_argument("--old-sha", default=os.environ.get("FG_OLD_SHA", ""), help="Old pinned commit SHA")
    parser.add_argument("--new-sha", default=os.environ.get("FG_NEW_SHA", ""), help="New commit SHA (default HEAD)")
    parser.add_argument("--old-bin", default=os.environ.get("FG_OLD_BIN", ""), help="Prebuilt old fg binary")
    parser.add_argument("--new-bin", default=os.environ.get("FG_NEW_BIN", ""), help="Prebuilt new fg binary")
    parser.add_argument(
        "--old-sha-selection",
        default=os.environ.get("FG_OLD_SHA_SELECTION", ""),
        help="Provenance note explaining how old_sha was selected",
    )
    parser.add_argument("--out-dir", default=os.environ.get("FG_UPGRADE_OUT_DIR", ""), help="Receipt & NDJSON output dir")
    parser.add_argument("--keep-temp", action="store_true", help="Keep scratch directories after pass")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    policy_path = repo_root / "scripts" / "upgrade_schema_policy.json"
    if not policy_path.is_file():
        print(f"upgrade: missing schema policy file: {policy_path}", file=sys.stderr)
        return 2
    policy = json.loads(policy_path.read_text(encoding="utf-8"))

    old_sha_raw = args.old_sha.strip() or policy["default_old_sha"]
    new_sha_raw = args.new_sha.strip() or "HEAD"
    old_sha_selection = args.old_sha_selection.strip() or (
        "Operator-supplied FG_OLD_SHA" if args.old_sha.strip() else policy["default_old_sha_selection"]
    )

    try:
        sha_old = run_cmd(["git", "rev-parse", "--verify", f"{old_sha_raw}^{{commit}}"], cwd=repo_root).stdout.strip()
        sha_new = run_cmd(["git", "rev-parse", "--verify", f"{new_sha_raw}^{{commit}}"], cwd=repo_root).stdout.strip()
        if sha_old == sha_new:
            raise UpgradeCampaignError(
                "same_sha_refused",
                f"upgrade campaign refuses identical SHAs ({sha_old} == {sha_new}); "
                f"old and new builds must come from two distinct commits",
            )

        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
        out_dir = Path(args.out_dir).resolve() if args.out_dir else (repo_root / "target" / "e2e-artifacts" / "upgrade" / run_id)
        out_dir.mkdir(parents=True, exist_ok=True)
        ndjson_path = out_dir / "steps.ndjson"
        receipt_path = out_dir / "upgrade_receipt.json"
        logger = StepLogger(ndjson_path, sha_old, sha_new)

        # 1. Schema-family audit across BOTH SHAs
        t_schema = time.monotonic()
        old_families = extract_canonical_families_at_sha(repo_root, sha_old)
        new_families = extract_canonical_families_at_sha(repo_root, sha_new)
        schema_diff = diff_canonical_families(old_families, new_families, policy)
        logger.record(
            repo="workspace",
            stage="schema_audit",
            step="canonical_body_major_version_diff",
            elapsed_ms=int((time.monotonic() - t_schema) * 1000),
            outcome="pass",
            detail=(
                f"old_families={schema_diff['old_family_count']} new_families={schema_diff['new_family_count']} "
                f"major_changes={len(schema_diff['major_changes'])} class={schema_diff['effective_upgrade_class']}"
            ),
        )

        # 2. Resolve or build BOTH distinct `fg` binaries
        scratch_parent = Path(tempfile.mkdtemp(prefix="fg-upgrade-campaign-"))
        try:
            t_bins = time.monotonic()
            if args.old_bin.strip():
                old_bin = Path(args.old_bin).resolve()
                if not old_bin.is_file() or not os.access(old_bin, os.X_OK):
                    raise UpgradeCampaignError("missing_old_binary", f"old binary not executable: {old_bin}")
            else:
                old_bin = build_fg_from_archive(repo_root, sha_old, scratch_parent / "builds", "old")

            if args.new_bin.strip():
                new_bin = Path(args.new_bin).resolve()
                if not new_bin.is_file() or not os.access(new_bin, os.X_OK):
                    raise UpgradeCampaignError("missing_new_binary", f"new binary not executable: {new_bin}")
            else:
                new_bin = build_fg_current(repo_root, scratch_parent / "builds")

            old_bin_sha = sha256_file(old_bin)
            new_bin_sha = sha256_file(new_bin)
            if old_bin_sha == new_bin_sha:
                raise UpgradeCampaignError(
                    "same_binary_digest_refused",
                    f"old and new fg binaries have identical SHA-256 ({old_bin_sha}); refusing degenerate test",
                )
            logger.record(
                repo="workspace",
                stage="binaries",
                step="resolve_two_distinct_builds",
                elapsed_ms=int((time.monotonic() - t_bins) * 1000),
                outcome="pass",
                detail=f"old_sha256={old_bin_sha} new_sha256={new_bin_sha}",
            )

            # 3. Execute live campaign across BOTH SHA-1 and SHA-256
            formats_out: dict[str, Any] = {}
            for alg in ("sha1", "sha256"):
                formats_out[alg] = run_format_campaign(
                    algorithm=alg,
                    old_bin=old_bin,
                    new_bin=new_bin,
                    effective_upgrade_class=schema_diff["effective_upgrade_class"],
                    scratch_root=scratch_parent / "repos",
                    logger=logger,
                )

            receipt = {
                "schema": "frankengit.upgrade_campaign.v1",
                "bead": "frankengit-root-doctrine-x2mv.4.62",
                "created_at_utc": datetime.now(timezone.utc).isoformat(),
                "sha_old": sha_old,
                "sha_new": sha_new,
                "old_sha_selection": old_sha_selection,
                "old_binary_path": str(old_bin),
                "old_binary_sha256": old_bin_sha,
                "new_binary_path": str(new_bin),
                "new_binary_sha256": new_bin_sha,
                "schema_audit": schema_diff,
                "formats": formats_out,
                "steps_ndjson": str(ndjson_path),
                "non_claims": [
                    "Covers single-node embedded/self-hosted repositories (SHA-1 and SHA-256) only.",
                    "Does not cover hosted multi-node rolling upgrades (FG-036b) or multi-region mixed versions.",
                ],
                "status": "pass",
            }
            receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(receipt, indent=2, sort_keys=True))
            return 0
        finally:
            if not args.keep_temp:
                shutil.rmtree(scratch_parent, ignore_errors=True)
    except UpgradeCampaignError as err:
        err_doc = {
            "schema": "frankengit.upgrade_campaign_error.v1",
            "status": "fail",
            "refusal_cause": err.cause,
            "message": err.message,
        }
        print(json.dumps(err_doc, sort_keys=True), file=sys.stderr)
        return err.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
