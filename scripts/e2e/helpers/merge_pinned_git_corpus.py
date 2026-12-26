#!/usr/bin/env python3
"""Whole-tree differential merge corpus against pinned Git 2.54.0 (`oracle.sh`).

Implements `frankengit-merge-pinned-git-corpus-lzcdj`:
1. Deterministic seeded whole-tree synthetic generator across BOTH SHA-1 and
   SHA-256 covering renames, edits, rename/rename, rename/delete, rename onto
   added file, directory renames, mode changes, symlinks & gitlinks, two merge
   bases (clean & conflicting virtual ancestors), no-final-newline, CRLF,
   binary files, empty files, and raw non-UTF-8 filenames (with permitted twins).
2. Explicit, non-inherited Git rename settings (`merge.renames=true`,
   `merge.renameLimit=1000`, `merge.directoryRenames=conflict`) executed through
   `scripts/e2e/oracle/oracle.sh` (`git-2.54.0` inside Bubblewrap).
3. Imports each repository ONCE into `fg` and runs `fg merge prepare` across
   all declared profiles, classifying every `(case, format, profile)` cell into
   the exact outcome table — failing closed on ANY `DIFFERENT_CLEAN_TREE`.
4. Real-history merge replay (curated public-repo manifest + any caller-named
   `--real-repo <path>` with sharding), skipping and counting one-sided and
   multi-base merges, and recording per-file bytes, lines, and changed lines
   for every file modified on both sides.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import pathlib
import random
import subprocess
import sys
import time
import zlib
from typing import Any

TENANT = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"

PIN_ID = "git-2.54.0"

ALL_FG_MERGE_PROFILES: tuple[str, ...] = (
    "path-v1",
    "exact-renames-v1",
    "similarity-renames-v1",
    "builtin-attributes-v1",
    "builtin-attributes-compact-v2",
    "recursive-path-merge-v1",
    "compact-path-merge-v1",
)

# Explicit Git 2.54.0 default merge rename settings (never inherited from host config).
GIT_MERGE_CONFIG: dict[str, str] = {
    "merge.renames": "true",
    "merge.renameLimit": "1000",
    "merge.directoryRenames": "conflict",
}

# Curated list of public repositories and verified real two-parent merge commits
# (each with two parents, one merge base, and changes on both sides) for
# offline/local replay when clones are supplied via `--public-repo-root <dir>`.
PUBLIC_REAL_MERGE_CORPUS: list[dict[str, Any]] = [
    {
        "name": "flask",
        "upstream": "https://github.com/pallets/flask",
        "merge_commits": [
            "6b054f8f3876ff4c31580b014d344c4cf491059d",
            "bca18041b055102857a7e8a12f8694fddda9571b",
            "6a2f545bfd8ed31e19066a299296917e034aca58",
        ],
    },
    {
        "name": "requests",
        "upstream": "https://github.com/psf/requests",
        "merge_commits": [
            "9b6c62e235429eeaa059544d1516d5e0c58c9a7f",
            "85ec7d759e1442e074b2eac59f9527e645ab8f6e",
            "6a74c70a3ab00435281bf70f8be581a6f9e0419d",
        ],
    },
    {
        "name": "click",
        "upstream": "https://github.com/pallets/click",
        "merge_commits": [
            "843879880e94023317699ac2e85e5f7a44fb1b68",
            "9f63c3b477d444245b0cc21ac23c28f6e8f4c385",
            "0a9c496967e5e021a2d1831b7c80d2761dda687a",
        ],
    },
    {
        "name": "jinja",
        "upstream": "https://github.com/pallets/jinja",
        "merge_commits": [
            "3fd91e4d11bdd131d8c12805177dbe74d85e7b82",
            "186aa82f7e385c9c796e47cec83cc289c3cbe497",
            "5dcc676e88997352a8b1b5fbd7aa6b6f3bd1ee4f",
        ],
    },
    {
        "name": "werkzeug",
        "upstream": "https://github.com/pallets/werkzeug",
        "merge_commits": [
            "4032d5c198e85086f1379f694a4b59e8400dbad0",
            "b43ad6ec8679d20a778e93b1a9e852c1e2937f2a",
            "efa80bff0ac50824ea4f7d848a10001cc614c893",
        ],
    },
    {
        "name": "markupsafe",
        "upstream": "https://github.com/pallets/markupsafe",
        "merge_commits": [
            "dfd4dafebf38ef3be9dd90168cc590b72ba53a6c",
            "d2bb5bdc882d091f2b9a2b819b61aba17cc461b7",
            "f197e448d704b0b70f63250cabf6c79581970b45",
        ],
    },
]

OUTCOME_BUCKETS: tuple[str, ...] = (
    "same_tree",
    "DIFFERENT_CLEAN_TREE",
    "both_conflict_same_paths",
    "both_conflict_different_paths",
    "stock_clean_fg_conflicts",
    "stock_clean_fg_refuses",
    "stock_conflicts_fg_refuses",
    "stock_conflicts_fg_clean",
)


def file_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def redact(text: str) -> str:
    for sensitive in (TENANT, REPO_ID, PRINCIPAL):
        text = text.replace(sensitive, "[REDACTED]")
    return text


def git_object_id(fmt: str, kind: str, body: bytes) -> str:
    header = f"{kind} {len(body)}\0".encode("ascii")
    h = hashlib.sha1() if fmt == "sha1" else hashlib.sha256()
    h.update(header)
    h.update(body)
    return h.hexdigest()


def write_loose_object(repo_dir: pathlib.Path, fmt: str, kind: str, body: bytes) -> tuple[str, bytes]:
    oid_hex = git_object_id(fmt, kind, body)
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    obj_dir = repo_dir / "objects" / oid_hex[:2]
    obj_dir.mkdir(parents=True, exist_ok=True)
    obj_path = obj_dir / oid_hex[2:]
    if not obj_path.exists():
        obj_path.write_bytes(zlib.compress(raw))
    return oid_hex, bytes.fromhex(oid_hex)


def _tree_sort_key(item: tuple[str, bytes, bytes]) -> bytes:
    mode, name, _ = item
    return name + (b"/" if mode == "40000" else b"\x00")


def write_raw_tree(
    repo_dir: pathlib.Path,
    fmt: str,
    entries: dict[bytes, tuple[str, bytes]],
) -> str:
    """Build nested Git tree objects from raw-byte slash-separated paths.

    `entries` maps raw path bytes -> `(mode, payload)`:
      - mode `"100644"`, `"100755"`, `"120000"`: `payload` is raw blob/symlink bytes.
      - mode `"160000"` (gitlink): `payload` is raw 20-byte (SHA-1) or 32-byte (SHA-256) commit OID bytes.
    """
    expected_oid_len = 20 if fmt == "sha1" else 32
    leaves: list[tuple[str, bytes, bytes]] = []
    subdirs: dict[bytes, dict[bytes, tuple[str, bytes]]] = {}
    for rel, (mode, payload) in entries.items():
        if b"/" in rel:
            head, tail = rel.split(b"/", 1)
            subdirs.setdefault(head, {})[tail] = (mode, payload)
        else:
            if mode == "160000":
                if len(payload) != expected_oid_len:
                    raise ValueError(
                        f"gitlink oid length {len(payload)} != {expected_oid_len} for {fmt}"
                    )
                oid_bytes = payload
            else:
                _, oid_bytes = write_loose_object(repo_dir, fmt, "blob", payload)
            leaves.append((mode, rel, oid_bytes))
    for dirname, subentries in subdirs.items():
        sub_oid_hex = write_raw_tree(repo_dir, fmt, subentries)
        leaves.append(("40000", dirname, bytes.fromhex(sub_oid_hex)))
    leaves.sort(key=_tree_sort_key)
    body = b"".join(f"{mode} ".encode("ascii") + name + b"\x00" + oid for mode, name, oid in leaves)
    oid_hex, _ = write_loose_object(repo_dir, fmt, "tree", body)
    return oid_hex


def write_commit(
    repo_dir: pathlib.Path,
    fmt: str,
    tree_hex: str,
    parents: list[str],
    msg: str,
    timestamp: int = 100,
) -> str:
    lines = [f"tree {tree_hex}\n"]
    for parent in parents:
        lines.append(f"parent {parent}\n")
    lines.append(f"author MergeCorpus <corpus@example.invalid> {timestamp} +0000\n")
    lines.append(f"committer MergeCorpus <corpus@example.invalid> {timestamp} +0000\n\n")
    lines.append(msg + "\n")
    oid_hex, _ = write_loose_object(repo_dir, fmt, "commit", "".join(lines).encode("utf-8"))
    return oid_hex


def init_bare_repo_structure(repo_dir: pathlib.Path, fmt: str) -> None:
    (repo_dir / "objects").mkdir(parents=True, exist_ok=True)
    (repo_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (repo_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = (
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n"
            "[extensions]\n\tobjectformat = sha256\n"
        )
    (repo_dir / "config").write_text(cfg, encoding="utf-8")


def _seeded_lines(rng: random.Random, prefix: str, count: int, eol: str = "\n") -> list[str]:
    return [f"{prefix}-{i:03d}-{rng.randrange(100000, 999999)}{eol}" for i in range(count)]


def _fake_gitlink_oid(fmt: str, tag: str) -> bytes:
    h = hashlib.sha1() if fmt == "sha1" else hashlib.sha256()
    h.update(f"gitlink:{tag}".encode("utf-8"))
    return h.digest()


def generate_synthetic_cases(seed: int, fmt: str) -> list[dict[str, Any]]:
    """Deterministically generate all DELIVER-1 whole-tree merge cases for `fmt`."""
    rng = random.Random(seed)
    cases: list[dict[str, Any]] = []

    def add_three_way(
        name: str,
        category: str,
        base: dict[bytes, tuple[str, bytes]],
        ours: dict[bytes, tuple[str, bytes]],
        theirs: dict[bytes, tuple[str, bytes]],
    ) -> None:
        cases.append(
            {
                "name": name,
                "category": category,
                "dag": "three_way",
                "base": base,
                "ours": ours,
                "theirs": theirs,
            }
        )

    # 1. Rename + edit on ours (target edits & moves, source edits original path)
    base_l = _seeded_lines(rng, "alpha", 40)
    ours_l = list(base_l)
    ours_l[4] = "ours-moved-edit-line-004\n"
    theirs_l = list(base_l)
    theirs_l[34] = "theirs-in-place-edit-line-034\n"
    add_three_way(
        "rename_plus_edit_ours",
        "rename_edit",
        {b"src/alpha.txt": ("100644", "".join(base_l).encode("utf-8"))},
        {b"src/alpha_moved.txt": ("100644", "".join(ours_l).encode("utf-8"))},
        {b"src/alpha.txt": ("100644", "".join(theirs_l).encode("utf-8"))},
    )

    # 2. Rename + edit on theirs (source edits & moves, target edits original path)
    base_l = _seeded_lines(rng, "beta", 40)
    ours_l = list(base_l)
    ours_l[6] = "ours-in-place-edit-line-006\n"
    theirs_l = list(base_l)
    theirs_l[32] = "theirs-moved-edit-line-032\n"
    add_three_way(
        "rename_plus_edit_theirs",
        "rename_edit",
        {b"src/beta.txt": ("100644", "".join(base_l).encode("utf-8"))},
        {b"src/beta.txt": ("100644", "".join(ours_l).encode("utf-8"))},
        {b"src/beta_moved.txt": ("100644", "".join(theirs_l).encode("utf-8"))},
    )

    # 3. Same rename on both sides with different disjoint edits
    base_l = _seeded_lines(rng, "gamma", 40)
    ours_l = list(base_l)
    ours_l[3] = "ours-same-dest-edit-003\n"
    theirs_l = list(base_l)
    theirs_l[36] = "theirs-same-dest-edit-036\n"
    add_three_way(
        "same_rename_both_sides_diff_edits",
        "rename_same_dest",
        {b"src/gamma.txt": ("100644", "".join(base_l).encode("utf-8"))},
        {b"pkg/gamma_v2.txt": ("100644", "".join(ours_l).encode("utf-8"))},
        {b"pkg/gamma_v2.txt": ("100644", "".join(theirs_l).encode("utf-8"))},
    )

    # 4. Rename/rename to two different names
    base_b = "".join(_seeded_lines(rng, "delta", 30)).encode("utf-8")
    add_three_way(
        "rename_rename_two_names",
        "rename_rename",
        {b"src/delta.txt": ("100644", base_b)},
        {b"src/delta_ours.txt": ("100644", base_b)},
        {b"src/delta_theirs.txt": ("100644", base_b)},
    )

    # 5. Rename/delete
    base_b = "".join(_seeded_lines(rng, "epsilon", 30)).encode("utf-8")
    add_three_way(
        "rename_delete",
        "rename_delete",
        {b"src/epsilon.txt": ("100644", base_b), b"keep.txt": ("100644", b"keep\n")},
        {b"src/epsilon_moved.txt": ("100644", base_b), b"keep.txt": ("100644", b"keep\n")},
        {b"keep.txt": ("100644", b"keep\n")},
    )

    # 6. Rename onto an added file
    base_b = "".join(_seeded_lines(rng, "zeta", 30)).encode("utf-8")
    added_b = "".join(_seeded_lines(rng, "added", 20)).encode("utf-8")
    add_three_way(
        "rename_onto_added_file",
        "rename_add",
        {b"src/zeta.txt": ("100644", base_b)},
        {b"src/collision.txt": ("100644", base_b)},
        {b"src/zeta.txt": ("100644", base_b), b"src/collision.txt": ("100644", added_b)},
    )

    # 7. Directory rename with a new file added under old directory on the other side
    d_a = "".join(_seeded_lines(rng, "dira", 25)).encode("utf-8")
    d_b = "".join(_seeded_lines(rng, "dirb", 25)).encode("utf-8")
    d_c = "".join(_seeded_lines(rng, "dirc", 25)).encode("utf-8")
    d_new = "".join(_seeded_lines(rng, "dirnew", 25)).encode("utf-8")
    add_three_way(
        "dir_rename_plus_new_file",
        "dir_rename",
        {
            b"old_dir/a.txt": ("100644", d_a),
            b"old_dir/b.txt": ("100644", d_b),
            b"old_dir/c.txt": ("100644", d_c),
        },
        {
            b"new_dir/a.txt": ("100644", d_a),
            b"new_dir/b.txt": ("100644", d_b),
            b"new_dir/c.txt": ("100644", d_c),
        },
        {
            b"old_dir/a.txt": ("100644", d_a),
            b"old_dir/b.txt": ("100644", d_b),
            b"old_dir/c.txt": ("100644", d_c),
            b"old_dir/added.txt": ("100644", d_new),
        },
    )

    # 8. Mode change (100644 -> 100755) + content edit on the other side
    base_l = _seeded_lines(rng, "script", 20)
    theirs_l = list(base_l)
    theirs_l[10] = "echo updated-by-theirs\n"
    add_three_way(
        "mode_change_plus_edit",
        "mode_change",
        {b"bin/tool.sh": ("100644", "".join(base_l).encode("utf-8"))},
        {b"bin/tool.sh": ("100755", "".join(base_l).encode("utf-8"))},
        {b"bin/tool.sh": ("100644", "".join(theirs_l).encode("utf-8"))},
    )

    # 9a. Symlink + gitlink disjoint changes (permitted twin)
    gl_base = _fake_gitlink_oid(fmt, f"base-{seed}")
    gl_theirs = _fake_gitlink_oid(fmt, f"theirs-{seed}")
    add_three_way(
        "symlink_and_gitlink_disjoint",
        "symlink_gitlink",
        {
            b"docs/current": ("120000", b"v1.md"),
            b"deps/sub": ("160000", gl_base),
            b"README.txt": ("100644", b"readme\n"),
        },
        {
            b"docs/current": ("120000", b"v2.md"),
            b"deps/sub": ("160000", gl_base),
            b"README.txt": ("100644", b"readme\n"),
        },
        {
            b"docs/current": ("120000", b"v1.md"),
            b"deps/sub": ("160000", gl_theirs),
            b"README.txt": ("100644", b"readme\n"),
        },
    )

    # 9b. Symlink + gitlink conflicting changes
    gl_ours = _fake_gitlink_oid(fmt, f"ours-{seed}")
    add_three_way(
        "symlink_and_gitlink_conflict",
        "symlink_gitlink",
        {
            b"docs/current": ("120000", b"v1.md"),
            b"deps/sub": ("160000", gl_base),
        },
        {
            b"docs/current": ("120000", b"v2-ours.md"),
            b"deps/sub": ("160000", gl_ours),
        },
        {
            b"docs/current": ("120000", b"v2-theirs.md"),
            b"deps/sub": ("160000", gl_theirs),
        },
    )

    # 10. Two merge bases (criss-cross) with clean virtual ancestors
    cc_root = {
        b"shared.txt": ("100644", b"l1\nl2\nl3\nl4\nl5\nl6\n"),
        b"side_a.txt": ("100644", b"a0\n"),
        b"side_b.txt": ("100644", b"b0\n"),
    }
    cc_b1 = {**cc_root, b"side_a.txt": ("100644", b"a1\n")}
    cc_b2 = {**cc_root, b"side_b.txt": ("100644", b"b1\n")}
    cc_ours = {
        b"shared.txt": ("100644", b"L1-OURS\nl2\nl3\nl4\nl5\nl6\n"),
        b"side_a.txt": ("100644", b"a1\n"),
        b"side_b.txt": ("100644", b"b1\n"),
    }
    cc_theirs = {
        b"shared.txt": ("100644", b"l1\nl2\nl3\nl4\nl5\nL6-THEIRS\n"),
        b"side_a.txt": ("100644", b"a1\n"),
        b"side_b.txt": ("100644", b"b1\n"),
    }
    cases.append(
        {
            "name": "two_merge_bases_clean_ancestors",
            "category": "criss_cross",
            "dag": "criss_cross",
            "root": cc_root,
            "b1": cc_b1,
            "b2": cc_b2,
            "ours": cc_ours,
            "theirs": cc_theirs,
        }
    )

    # 11. Two merge bases (criss-cross) with conflicting virtual ancestors
    ccc_root = {b"conflict.txt": ("100644", b"root\n"), b"other.txt": ("100644", b"x\n")}
    ccc_b1 = {b"conflict.txt": ("100644", b"from-b1\n"), b"other.txt": ("100644", b"x\n")}
    ccc_b2 = {b"conflict.txt": ("100644", b"from-b2\n"), b"other.txt": ("100644", b"x\n")}
    ccc_ours = {b"conflict.txt": ("100644", b"from-b1\n"), b"other.txt": ("100644", b"ours\n")}
    ccc_theirs = {b"conflict.txt": ("100644", b"from-b2\n"), b"other.txt": ("100644", b"x\n")}
    cases.append(
        {
            "name": "two_merge_bases_conflicting_ancestors",
            "category": "criss_cross",
            "dag": "criss_cross",
            "root": ccc_root,
            "b1": ccc_b1,
            "b2": ccc_b2,
            "ours": ccc_ours,
            "theirs": ccc_theirs,
        }
    )

    # 12. Files without a final newline (disjoint top + bottom edit)
    add_three_way(
        "no_final_newline",
        "no_final_newline",
        {b"no_nl.txt": ("100644", b"first\nmiddle-1\nmiddle-2\nmiddle-3\nlast-no-nl")},
        {b"no_nl.txt": ("100644", b"FIRST-OURS\nmiddle-1\nmiddle-2\nmiddle-3\nlast-no-nl")},
        {b"no_nl.txt": ("100644", b"first\nmiddle-1\nmiddle-2\nmiddle-3\nLAST-THEIRS-NO-NL")},
    )

    # 13. CRLF files (disjoint edits preserving \r\n)
    base_crlf = _seeded_lines(rng, "crlf", 20, eol="\r\n")
    ours_crlf = list(base_crlf)
    ours_crlf[1] = "OURS-CRLF-LINE-1\r\n"
    theirs_crlf = list(base_crlf)
    theirs_crlf[18] = "THEIRS-CRLF-LINE-18\r\n"
    add_three_way(
        "crlf_lines",
        "crlf",
        {b"win/config.ini": ("100644", "".join(base_crlf).encode("utf-8"))},
        {b"win/config.ini": ("100644", "".join(ours_crlf).encode("utf-8"))},
        {b"win/config.ini": ("100644", "".join(theirs_crlf).encode("utf-8"))},
    )

    # 14a. Binary files disjoint change (permitted twin)
    bin_a = bytes([0x00, 0x01, 0xFF, 0xFE]) + bytes(rng.randrange(256) for _ in range(128))
    bin_a_ours = bytes([0x00, 0x02, 0xFF, 0xFE]) + bin_a[4:]
    bin_b = bytes([0x89, 0x50, 0x4E, 0x47, 0x00]) + bytes(rng.randrange(256) for _ in range(128))
    bin_b_theirs = bytes([0x89, 0x50, 0x4E, 0x47, 0x00, 0xAA]) + bin_b[6:]
    add_three_way(
        "binary_files_disjoint",
        "binary",
        {b"assets/a.bin": ("100644", bin_a), b"assets/b.bin": ("100644", bin_b)},
        {b"assets/a.bin": ("100644", bin_a_ours), b"assets/b.bin": ("100644", bin_b)},
        {b"assets/a.bin": ("100644", bin_a), b"assets/b.bin": ("100644", bin_b_theirs)},
    )

    # 14b. Binary files conflicting change
    bin_a_theirs = bytes([0x00, 0x03, 0xFF, 0xFE]) + bin_a[4:]
    add_three_way(
        "binary_files_conflict",
        "binary",
        {b"assets/a.bin": ("100644", bin_a)},
        {b"assets/a.bin": ("100644", bin_a_ours)},
        {b"assets/a.bin": ("100644", bin_a_theirs)},
    )

    # 15. Empty files (non-pairing + empty/non-empty updates)
    add_three_way(
        "empty_files",
        "empty",
        {b"empty/keep.txt": ("100644", b""), b"empty/drop.txt": ("100644", b"")},
        {b"empty/keep.txt": ("100644", b""), b"empty/added_empty.txt": ("100644", b"")},
        {b"empty/keep.txt": ("100644", b"filled-by-theirs\n"), b"empty/drop.txt": ("100644", b"")},
    )

    # 16a. Non-UTF-8 raw filename bytes (disjoint edits)
    raw_name = b"raw/caf\xe9_\xff.txt"
    base_raw = _seeded_lines(rng, "nonutf8", 20)
    ours_raw = list(base_raw)
    ours_raw[2] = "OURS-NON-UTF8-EDIT\n"
    theirs_raw = list(base_raw)
    theirs_raw[17] = "THEIRS-NON-UTF8-EDIT\n"
    add_three_way(
        "non_utf8_names",
        "non_utf8",
        {raw_name: ("100644", "".join(base_raw).encode("utf-8"))},
        {raw_name: ("100644", "".join(ours_raw).encode("utf-8"))},
        {raw_name: ("100644", "".join(theirs_raw).encode("utf-8"))},
    )

    # 16b. Permitted ASCII twin of non-UTF-8 case
    add_three_way(
        "non_utf8_names_ascii_twin",
        "non_utf8",
        {b"raw/cafe_ascii.txt": ("100644", "".join(base_raw).encode("utf-8"))},
        {b"raw/cafe_ascii.txt": ("100644", "".join(ours_raw).encode("utf-8"))},
        {b"raw/cafe_ascii.txt": ("100644", "".join(theirs_raw).encode("utf-8"))},
    )

    return cases


def materialize_case_repo(repo_dir: pathlib.Path, fmt: str, case: dict[str, Any]) -> tuple[str, str]:
    """Write a bare Git repo for `case` and return `(main_oid, topic_oid)`."""
    init_bare_repo_structure(repo_dir, fmt)
    if case["dag"] == "three_way":
        base_tree = write_raw_tree(repo_dir, fmt, case["base"])
        base_c = write_commit(repo_dir, fmt, base_tree, [], "base", timestamp=100)
        ours_tree = write_raw_tree(repo_dir, fmt, case["ours"])
        ours_c = write_commit(repo_dir, fmt, ours_tree, [base_c], "ours", timestamp=110)
        theirs_tree = write_raw_tree(repo_dir, fmt, case["theirs"])
        theirs_c = write_commit(repo_dir, fmt, theirs_tree, [base_c], "theirs", timestamp=120)
    elif case["dag"] == "criss_cross":
        root_tree = write_raw_tree(repo_dir, fmt, case["root"])
        root_c = write_commit(repo_dir, fmt, root_tree, [], "root", timestamp=100)
        b1_tree = write_raw_tree(repo_dir, fmt, case["b1"])
        b1_c = write_commit(repo_dir, fmt, b1_tree, [root_c], "b1", timestamp=110)
        b2_tree = write_raw_tree(repo_dir, fmt, case["b2"])
        b2_c = write_commit(repo_dir, fmt, b2_tree, [root_c], "b2", timestamp=120)
        ours_tree = write_raw_tree(repo_dir, fmt, case["ours"])
        ours_c = write_commit(repo_dir, fmt, ours_tree, [b1_c, b2_c], "ours", timestamp=130)
        theirs_tree = write_raw_tree(repo_dir, fmt, case["theirs"])
        theirs_c = write_commit(repo_dir, fmt, theirs_tree, [b2_c, b1_c], "theirs", timestamp=140)
    else:
        raise ValueError(f"unsupported dag kind: {case['dag']}")

    (repo_dir / "refs" / "heads" / "main").write_text(ours_c + "\n", encoding="utf-8")
    (repo_dir / "refs" / "heads" / "topic").write_text(theirs_c + "\n", encoding="utf-8")
    return ours_c, theirs_c


def parse_git_merge_tree_z(exit_code: int, stdout_bytes: bytes) -> dict[str, Any]:
    """Parse `git merge-tree --write-tree --name-only -z` output."""
    if exit_code not in (0, 1):
        return {
            "status": "error",
            "exit_code": exit_code,
            "tree_id": None,
            "conflicted_paths_hex": [],
        }
    parts = stdout_bytes.split(b"\x00")
    if not parts or not parts[0]:
        return {
            "status": "error",
            "exit_code": exit_code,
            "tree_id": None,
            "conflicted_paths_hex": [],
        }
    tree_id = parts[0].decode("ascii", errors="strict")
    if exit_code == 0:
        return {
            "status": "clean",
            "exit_code": 0,
            "tree_id": tree_id,
            "conflicted_paths_hex": [],
        }
    conflicted_hex: list[str] = []
    for token in parts[1:]:
        if token == b"":
            break
        conflicted_hex.append(token.hex())
    conflicted_hex = sorted(set(conflicted_hex))
    return {
        "status": "conflict",
        "exit_code": 1,
        "tree_id": tree_id,
        "conflicted_paths_hex": conflicted_hex,
    }


def parse_fg_merge_prepare(exit_code: int, stdout_text: str, stderr_text: str) -> dict[str, Any]:
    """Parse `fg merge prepare` JSON receipt or typed refusal."""
    stripped = stdout_text.strip()
    parsed: dict[str, Any] | None = None
    if stripped:
        first_line = stripped.splitlines()[0]
        try:
            obj = json.loads(first_line)
            if isinstance(obj, dict) and obj.get("type") == "merge_preparation":
                parsed = obj
        except json.JSONDecodeError:
            parsed = None

    if parsed is not None:
        outcome = parsed.get("outcome")
        if exit_code == 0 and outcome == "prepared":
            return {
                "status": "clean",
                "exit_code": exit_code,
                "tree_id": parsed.get("root_tree"),
                "conflicted_paths_hex": [],
                "conflict_kinds": [],
                "refusal_reason": None,
            }
        if exit_code == 0 and outcome == "already_up_to_date":
            return {
                "status": "already_up_to_date",
                "exit_code": exit_code,
                "tree_id": parsed.get("expected_target"),
                "conflicted_paths_hex": [],
                "conflict_kinds": [],
                "refusal_reason": None,
            }
        if outcome == "conflicted":
            conflicts = parsed.get("conflicts") or []
            paths_hex = sorted({str(c.get("path_hex", "")).lower() for c in conflicts if c.get("path_hex")})
            kinds = sorted({str(c.get("kind", "unknown")) for c in conflicts})
            return {
                "status": "conflict",
                "exit_code": exit_code,
                "tree_id": None,
                "conflicted_paths_hex": paths_hex,
                "conflict_kinds": kinds,
                "refusal_reason": None,
            }

    reason = (stderr_text or stdout_text).strip().splitlines()[0] if (stderr_text or stdout_text).strip() else f"exit={exit_code}"
    return {
        "status": "refused",
        "exit_code": exit_code,
        "tree_id": None,
        "conflicted_paths_hex": [],
        "conflict_kinds": [],
        "refusal_reason": redact(reason[:240]),
    }


def classify_comparison(git_res: dict[str, Any], fg_res: dict[str, Any]) -> tuple[str, str]:
    """Classify `(git_res, fg_res)` into `(outcome_bucket, detail_tag)`."""
    g_status = git_res["status"]
    f_status = fg_res["status"]
    if g_status == "clean":
        if f_status == "clean":
            if git_res["tree_id"] == fg_res["tree_id"]:
                return "same_tree", "exact_tree_match"
            return "DIFFERENT_CLEAN_TREE", f"git={git_res['tree_id']}!=fg={fg_res['tree_id']}"
        if f_status == "conflict":
            kinds = ",".join(fg_res.get("conflict_kinds") or ["unknown"])
            return "stock_clean_fg_conflicts", kinds
        return "stock_clean_fg_refuses", classify_refusal_limit(fg_res.get("refusal_reason") or "")

    if g_status == "conflict":
        if f_status == "conflict":
            if git_res["conflicted_paths_hex"] == fg_res["conflicted_paths_hex"]:
                return "both_conflict_same_paths", "exact_path_set"
            return (
                "both_conflict_different_paths",
                f"git={len(git_res['conflicted_paths_hex'])},fg={len(fg_res['conflicted_paths_hex'])}",
            )
        if f_status == "clean":
            return "stock_conflicts_fg_clean", f"fg_tree={fg_res['tree_id']}"
        return "stock_conflicts_fg_refuses", classify_refusal_limit(fg_res.get("refusal_reason") or "")

    return "stock_clean_fg_refuses", f"unexpected_git_status={g_status}"


def classify_refusal_limit(reason: str) -> str:
    low = reason.lower()
    if "merge base" in low or "multiple" in low or "criss" in low or "unique" in low:
        return "multiple_merge_bases"
    if "limit" in low or "budget" in low or "lines" in low or "bytes" in low or "cells" in low or "exceed" in low:
        return "size_or_work_limit"
    if "attribute" in low or "driver" in low:
        return "unsupported_attributes"
    if "symlink" in low or "gitlink" in low or "submodule" in low or "mode" in low:
        return "entry_mode_unsupported"
    if "utf" in low or "path" in low:
        return "path_policy"
    return "other_refusal"


def compute_both_sides_file_metrics(
    base_bytes: bytes,
    target_bytes: bytes,
    source_bytes: bytes,
) -> dict[str, int]:
    """Compute bytes, line counts, and changed lines for a file modified on both sides."""
    base_lines = base_bytes.splitlines()
    target_lines = target_bytes.splitlines()
    source_lines = source_bytes.splitlines()

    def changed_line_count(a: list[bytes], b: list[bytes]) -> int:
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        changed = 0
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag != "equal":
                changed += max(i2 - i1, j2 - j1)
        return changed

    t_changed = changed_line_count(base_lines, target_lines)
    s_changed = changed_line_count(base_lines, source_lines)
    return {
        "base_bytes": len(base_bytes),
        "target_bytes": len(target_bytes),
        "source_bytes": len(source_bytes),
        "max_bytes": max(len(base_bytes), len(target_bytes), len(source_bytes)),
        "base_lines": len(base_lines),
        "target_lines": len(target_lines),
        "source_lines": len(source_lines),
        "max_lines": max(len(base_lines), len(target_lines), len(source_lines)),
        "target_changed_lines": t_changed,
        "source_changed_lines": s_changed,
        "total_changed_lines": t_changed + s_changed,
    }


def summarize_records(records: list[dict[str, Any]], profiles: tuple[str, ...]) -> dict[str, Any]:
    """Build per-profile outcome tables (both 4-bucket DELIVER-3 and 8-bucket DELIVER-6)."""
    per_profile: dict[str, dict[str, Any]] = {}
    different_clean_trees: list[dict[str, Any]] = []
    for prof in profiles:
        counts = {bucket: 0 for bucket in OUTCOME_BUCKETS}
        conflict_kinds: dict[str, int] = {}
        refusal_limits: dict[str, int] = {}
        for rec in records:
            if rec["profile"] != prof:
                continue
            bucket = rec["outcome"]
            counts[bucket] = counts.get(bucket, 0) + 1
            if bucket == "stock_clean_fg_conflicts":
                tag = rec["detail"]
                conflict_kinds[tag] = conflict_kinds.get(tag, 0) + 1
            elif bucket in ("stock_clean_fg_refuses", "stock_conflicts_fg_refuses"):
                tag = rec["detail"]
                refusal_limits[tag] = refusal_limits.get(tag, 0) + 1
            elif bucket == "DIFFERENT_CLEAN_TREE":
                different_clean_trees.append(
                    {
                        "case": rec["case"],
                        "object_format": rec["object_format"],
                        "profile": prof,
                        "detail": rec["detail"],
                    }
                )
        per_profile[prof] = {
            "total": sum(counts.values()),
            "deliver3_four_outcomes": {
                "same_tree": counts["same_tree"],
                "both_conflict_same_paths": counts["both_conflict_same_paths"],
                "typed_refusal": counts["stock_clean_fg_refuses"] + counts["stock_conflicts_fg_refuses"],
                "DIFFERENT_CLEAN_TREE": counts["DIFFERENT_CLEAN_TREE"],
                "other_conflict_divergence": (
                    counts["both_conflict_different_paths"]
                    + counts["stock_clean_fg_conflicts"]
                    + counts["stock_conflicts_fg_clean"]
                ),
            },
            "outcomes": counts,
            "stock_clean_fg_conflicts_by_kind": conflict_kinds,
            "fg_refuses_by_limit": refusal_limits,
        }
    return {
        "per_profile": per_profile,
        "different_clean_trees": different_clean_trees,
        "different_clean_tree_count": len(different_clean_trees),
    }


def render_markdown_table(title: str, summary: dict[str, Any]) -> str:
    lines = [
        f"## {title}",
        "",
        "| profile | total | same_tree | DIFFERENT_CLEAN_TREE | both_conflict_same | both_conflict_diff | stock_clean_fg_conflict | stock_clean_fg_refuse | stock_conflict_fg_refuse | stock_conflict_fg_clean |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for prof, row in summary["per_profile"].items():
        o = row["outcomes"]
        lines.append(
            f"| `{prof}` | {row['total']} | {o['same_tree']} | {o['DIFFERENT_CLEAN_TREE']} | "
            f"{o['both_conflict_same_paths']} | {o['both_conflict_different_paths']} | "
            f"{o['stock_clean_fg_conflicts']} | {o['stock_clean_fg_refuses']} | "
            f"{o['stock_conflicts_fg_refuses']} | {o['stock_conflicts_fg_clean']} |"
        )
    lines.append("")
    return "\n".join(lines)


class CorpusRunner:
    def __init__(
        self,
        *,
        fg_bin: pathlib.Path,
        oracle_sh: pathlib.Path,
        oracle_root: pathlib.Path,
        work_dir: pathlib.Path,
        ndjson_path: pathlib.Path,
        git_sha: str,
        seed: int,
        profiles: tuple[str, ...],
    ) -> None:
        self.fg = fg_bin
        self.oracle_sh = oracle_sh
        self.oracle_root = oracle_root
        self.work = work_dir
        self.ndjson = ndjson_path
        self.git_sha = git_sha
        self.seed = seed
        self.profiles = profiles
        self.fg_digest = file_sha256(fg_bin)
        self.oracle_env = dict(os.environ, FGIT_ORACLE_ROOT=str(oracle_root))
        self.pinned_git_bin = oracle_root / "installs" / PIN_ID / "bin" / "git"
        self.run_dir = self._create_oracle_run()
        self.oracle_receipt_sha256 = file_sha256(oracle_root / "installs" / PIN_ID / "receipt.tsv")
        self.label_seq = 0
        self.steps = 0

    def _create_oracle_run(self) -> pathlib.Path:
        out = subprocess.check_output(
            ["bash", str(self.oracle_sh), "create-run", PIN_ID, f"merge-corpus-{self.seed}"],
            env=self.oracle_env,
            text=True,
            timeout=60,
        ).strip()
        return pathlib.Path(out)

    def log(
        self,
        fmt: str,
        step_input: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "sha": self.git_sha,
            "fg_digest": self.fg_digest,
            "oracle_pin": PIN_ID,
            "oracle_receipt_sha256": self.oracle_receipt_sha256,
            "seed": self.seed,
            "object_format": fmt,
            "input": redact(step_input),
            "expected": redact(expected),
            "actual": redact(actual),
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        line = json.dumps(rec, sort_keys=True)
        for forbidden in (TENANT, REPO_ID, PRINCIPAL):
            if forbidden in line:
                raise AssertionError(f"forbidden identifier leaked into NDJSON log: {forbidden}")
        with self.ndjson.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        self.steps += 1

    def _oracle_run(self, rel_workdir: str, git_args: list[str]) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["bash", str(self.oracle_sh), "run", PIN_ID, str(self.run_dir), rel_workdir, "--", *git_args],
            env=self.oracle_env,
            capture_output=True,
            timeout=60,
            check=False,
        )

    def _oracle_capture_merge_tree(self, rel_workdir: str, label: str, target_oid: str, source_oid: str) -> tuple[dict[str, Any], int]:
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                "bash",
                str(self.oracle_sh),
                "capture",
                PIN_ID,
                str(self.run_dir),
                rel_workdir,
                label,
                "--",
                "merge-tree",
                "--write-tree",
                "--name-only",
                "-z",
                target_oid,
                source_oid,
            ],
            env=self.oracle_env,
            capture_output=True,
            timeout=60,
            check=False,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        stdout_path = self.run_dir / "transcripts" / label / "stdout.bin"
        stdout_bytes = stdout_path.read_bytes() if stdout_path.is_file() else b""
        return parse_git_merge_tree_z(proc.returncode, stdout_bytes), elapsed_ms

    def _configure_git_merge_settings(self, rel_workdir: str) -> None:
        for key, value in GIT_MERGE_CONFIG.items():
            res = self._oracle_run(rel_workdir, ["config", key, value])
            if res.returncode != 0:
                raise RuntimeError(
                    f"oracle config {key}={value} failed in {rel_workdir}: {res.stderr.decode(errors='replace')}"
                )

    def _run_fg(self, args: list[str], *, timeout: int = 300) -> tuple[int, str, str, int]:
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(self.fg), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return proc.returncode, proc.stdout, proc.stderr, elapsed_ms

    def _import_once(self, fmt: str, case_key: str, repo_dir: pathlib.Path) -> pathlib.Path:
        storage = self.work / f"store-{fmt}-{case_key}"
        rc, _, err, ms = self._run_fg(["init", str(storage), TENANT, REPO_ID, fmt])
        self.log(fmt, f"init {case_key}", "exit=0", f"exit={rc}", rc, ms)
        if rc != 0:
            raise RuntimeError(f"fg init failed ({fmt}/{case_key}): {err}")
        rc, _, err, ms = self._run_fg(
            ["import", str(storage), TENANT, REPO_ID, PRINCIPAL, f"imp-{case_key}", str(repo_dir)],
            timeout=360,
        )
        self.log(fmt, f"import {case_key}", "exit=0", f"exit={rc}", rc, ms)
        if rc != 0:
            raise RuntimeError(f"fg import failed ({fmt}/{case_key}): {err}")
        return storage

    def _evaluate_repo_across_profiles(
        self,
        *,
        case_name: str,
        category: str,
        fmt: str,
        rel_workdir: str,
        repo_dir: pathlib.Path,
        target_oid: str,
        source_oid: str,
    ) -> list[dict[str, Any]]:
        self._configure_git_merge_settings(rel_workdir)
        self.label_seq += 1
        label = f"mt-{self.label_seq:04d}-{fmt}"
        git_res, git_ms = self._oracle_capture_merge_tree(rel_workdir, label, target_oid, source_oid)
        self.log(
            fmt,
            f"oracle merge-tree {case_name}",
            "clean_or_conflict",
            f"status={git_res['status']} tree={git_res['tree_id']} conflicts={len(git_res['conflicted_paths_hex'])}",
            git_res["exit_code"],
            git_ms,
        )

        storage = self._import_once(fmt, f"{self.label_seq:04d}-{case_name}", repo_dir)
        records: list[dict[str, Any]] = []
        for prof in self.profiles:
            bundle = self.work / f"bundle-{self.label_seq:04d}-{fmt}-{prof}.bundle"
            rc, out, err, fg_ms = self._run_fg(
                [
                    "merge",
                    "prepare",
                    str(storage),
                    TENANT,
                    REPO_ID,
                    "refs/heads/main",
                    str(bundle),
                    "--trusted-local",
                    "--profile",
                    prof,
                    "--source-ref",
                    "refs/heads/topic",
                    "--author",
                    "MergeCorpus <corpus@example.invalid>",
                    "--timestamp",
                    "200",
                    "--message",
                    f"merge {case_name}",
                    "--object-format",
                    fmt,
                ]
            )
            fg_res = parse_fg_merge_prepare(rc, out, err)
            outcome, detail = classify_comparison(git_res, fg_res)
            self.log(
                fmt,
                f"fg merge prepare {case_name} [{prof}]",
                "no_DIFFERENT_CLEAN_TREE",
                f"outcome={outcome} detail={detail}",
                rc,
                fg_ms,
            )
            records.append(
                {
                    "case": case_name,
                    "category": category,
                    "object_format": fmt,
                    "profile": prof,
                    "git": git_res,
                    "fg": fg_res,
                    "outcome": outcome,
                    "detail": detail,
                    "git_elapsed_ms": git_ms,
                    "fg_elapsed_ms": fg_ms,
                }
            )
        return records

    def run_synthetic_corpus(self, formats: tuple[str, ...] = ("sha1", "sha256")) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for fmt in formats:
            cases = generate_synthetic_cases(self.seed, fmt)
            for idx, case in enumerate(cases, start=1):
                rel = f"syn-{fmt}-{idx:02d}-{case['name']}"
                repo_dir = self.run_dir / "work" / rel
                target_oid, source_oid = materialize_case_repo(repo_dir, fmt, case)
                records.extend(
                    self._evaluate_repo_across_profiles(
                        case_name=case["name"],
                        category=case["category"],
                        fmt=fmt,
                        rel_workdir=rel,
                        repo_dir=repo_dir,
                        target_oid=target_oid,
                        source_oid=source_oid,
                    )
                )
        return records

    def _pinned_git_ro(self, repo_path: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
        if not self.pinned_git_bin.is_file():
            raise RuntimeError(f"pinned oracle git missing at {self.pinned_git_bin}")
        clean_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.work),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        }
        return subprocess.run(
            [str(self.pinned_git_bin), "-C", str(repo_path), *args],
            env=clean_env,
            capture_output=True,
            timeout=120,
            check=False,
        )

    def _read_tree_map(self, repo_path: pathlib.Path, commit_oid: str) -> dict[bytes, tuple[str, str]]:
        res = self._pinned_git_ro(repo_path, ["ls-tree", "-r", "-z", commit_oid])
        if res.returncode != 0:
            raise RuntimeError(f"ls-tree failed for {commit_oid}: {res.stderr.decode(errors='replace')}")
        out: dict[bytes, tuple[str, str]] = {}
        for rec in res.stdout.split(b"\x00"):
            if not rec:
                continue
            meta, path_b = rec.split(b"\t", 1)
            parts = meta.decode("ascii").split(" ")
            mode, _kind, oid = parts[0], parts[1], parts[2]
            out[path_b] = (mode, oid)
        return out

    def _batch_read_blobs(self, repo_path: pathlib.Path, oids: list[str]) -> dict[str, bytes]:
        if not oids:
            return {}
        clean_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.work),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        }
        proc = subprocess.run(
            [str(self.pinned_git_bin), "-C", str(repo_path), "cat-file", "--batch"],
            input=("\n".join(oids) + "\n").encode("ascii"),
            env=clean_env,
            capture_output=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"cat-file --batch failed: {proc.stderr.decode(errors='replace')}")
        data = proc.stdout
        pos = 0
        result: dict[str, bytes] = {}
        for oid in oids:
            nl = data.index(b"\n", pos)
            header = data[pos:nl].decode("ascii")
            pos = nl + 1
            parts = header.split(" ")
            if len(parts) >= 3 and parts[1] != "missing":
                size = int(parts[2])
                result[oid] = data[pos : pos + size]
                pos += size + 1  # trailing LF
        return result

    def _rebuild_real_merge_tree_dict(
        self,
        repo_path: pathlib.Path,
        tree_map: dict[bytes, tuple[str, str]],
        blob_cache: dict[str, bytes],
    ) -> dict[bytes, tuple[str, bytes]]:
        entries: dict[bytes, tuple[str, bytes]] = {}
        for path_b, (mode, oid) in tree_map.items():
            if mode == "160000":
                entries[path_b] = (mode, bytes.fromhex(oid))
            else:
                entries[path_b] = (mode, blob_cache[oid])
        return entries

    def run_real_history_replay(
        self,
        repo_path: pathlib.Path,
        *,
        max_merges: int = 8,
        shard_index: int = 0,
        shard_count: int = 1,
        commit_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Replay real two-parent merges from `repo_path` (DELIVER 5, 6, 7)."""
        fmt_res = self._pinned_git_ro(repo_path, ["rev-parse", "--show-object-format"])
        fmt = fmt_res.stdout.decode("ascii").strip() if fmt_res.returncode == 0 else "sha1"
        if fmt not in ("sha1", "sha256"):
            fmt = "sha1"

        strict_explicit = commit_ids is not None
        if commit_ids is not None:
            candidates = list(commit_ids)
        else:
            rev_res = self._pinned_git_ro(
                repo_path,
                ["rev-list", "--merges", "--min-parents=2", "--max-parents=2", "--max-count=400", "HEAD"],
            )
            if rev_res.returncode != 0:
                raise RuntimeError(
                    f"rev-list failed on {repo_path}: {rev_res.stderr.decode(errors='replace')}"
                )
            all_merges = [line.strip() for line in rev_res.stdout.decode("ascii").splitlines() if line.strip()]
            rng = random.Random(self.seed)
            rng.shuffle(all_merges)
            candidates = [c for idx, c in enumerate(all_merges) if idx % shard_count == shard_index]

        skipped_one_sided = 0
        skipped_multi_base = 0
        skipped_unreadable = 0
        replayed_merges: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        both_sides_files: list[dict[str, Any]] = []

        for merge_oid in candidates:
            if not strict_explicit and len(replayed_merges) >= max_merges:
                break
            p_res = self._pinned_git_ro(repo_path, ["rev-list", "--parents", "-n", "1", merge_oid])
            if p_res.returncode != 0:
                if strict_explicit:
                    raise RuntimeError(
                        f"explicit merge commit {merge_oid} not found in {repo_path}: "
                        f"{p_res.stderr.decode(errors='replace').strip()}"
                    )
                skipped_unreadable += 1
                continue
            tokens = p_res.stdout.decode("ascii").strip().split()
            if len(tokens) != 3:
                if strict_explicit:
                    raise RuntimeError(
                        f"explicit commit {merge_oid} in {repo_path} is not a two-parent merge "
                        f"(observed {max(0, len(tokens) - 1)} parent(s))"
                    )
                skipped_unreadable += 1
                continue
            _, p1, p2 = tokens

            mb_res = self._pinned_git_ro(repo_path, ["merge-base", "--all", p1, p2])
            if mb_res.returncode != 0:
                if strict_explicit:
                    raise RuntimeError(
                        f"merge-base failed for explicit merge commit {merge_oid} in {repo_path}: "
                        f"{mb_res.stderr.decode(errors='replace').strip()}"
                    )
                skipped_unreadable += 1
                continue
            bases = [line.strip() for line in mb_res.stdout.decode("ascii").splitlines() if line.strip()]
            if len(bases) != 1:
                if strict_explicit:
                    raise RuntimeError(
                        f"explicit merge commit {merge_oid} in {repo_path} has {len(bases)} merge bases (expected 1)"
                    )
                skipped_multi_base += 1
                continue
            base_oid = bases[0]

            # Check tree IDs to skip merges where one side changed nothing.
            t_res = self._pinned_git_ro(
                repo_path, ["rev-parse", f"{base_oid}^{{tree}}", f"{p1}^{{tree}}", f"{p2}^{{tree}}"]
            )
            if t_res.returncode != 0:
                if strict_explicit:
                    raise RuntimeError(
                        f"rev-parse trees failed for explicit merge commit {merge_oid} in {repo_path}"
                    )
                skipped_unreadable += 1
                continue
            t_lines = [line.strip() for line in t_res.stdout.decode("ascii").splitlines() if line.strip()]
            if len(t_lines) != 3:
                if strict_explicit:
                    raise RuntimeError(
                        f"unexpected tree count ({len(t_lines)}) for explicit merge commit {merge_oid} in {repo_path}"
                    )
                skipped_unreadable += 1
                continue
            base_tree_oid, p1_tree_oid, p2_tree_oid = t_lines
            if p1_tree_oid == base_tree_oid or p2_tree_oid == base_tree_oid or p1_tree_oid == p2_tree_oid:
                if strict_explicit:
                    raise RuntimeError(
                        f"explicit merge commit {merge_oid} in {repo_path} is one-sided or identical-tree"
                    )
                skipped_one_sided += 1
                continue

            base_map = self._read_tree_map(repo_path, base_oid)
            p1_map = self._read_tree_map(repo_path, p1)
            p2_map = self._read_tree_map(repo_path, p2)

            # Collect only changed paths plus unchanged representative tree (for exact whole-tree match
            # we rebuild the full trees of base, p1, p2, bounded to avoid multi-GB monoliths).
            needed_oids: set[str] = set()
            for tree_map in (base_map, p1_map, p2_map):
                for mode, oid in tree_map.values():
                    if mode != "160000":
                        needed_oids.add(oid)
            # Keep shard replay bounded on very large repos if tree exceeds 6000 blobs.
            if len(needed_oids) > 6000:
                if strict_explicit:
                    raise RuntimeError(
                        f"explicit merge commit {merge_oid} in {repo_path} exceeds 6000-blob replay cap ({len(needed_oids)} blobs)"
                    )
                skipped_unreadable += 1
                continue

            blobs = self._batch_read_blobs(repo_path, sorted(needed_oids))
            # Record DELIVER-7 metrics for every file modified on BOTH sides.
            common_paths = sorted(set(base_map.keys()) & set(p1_map.keys()) & set(p2_map.keys()))
            both_changed_in_merge = 0
            for path_b in common_paths:
                bm, bo = base_map[path_b]
                pm, po = p1_map[path_b]
                qm, qo = p2_map[path_b]
                if "160000" in (bm, pm, qm):
                    continue
                if bo != po and bo != qo and po != qo:
                    metrics = compute_both_sides_file_metrics(blobs[bo], blobs[po], blobs[qo])
                    metrics["merge_commit"] = merge_oid[:12]
                    metrics["path_hex"] = path_b.hex()
                    both_sides_files.append(metrics)
                    both_changed_in_merge += 1

            rel = f"real-{fmt}-{len(replayed_merges) + 1:03d}-{merge_oid[:12]}"
            scratch_repo = self.run_dir / "work" / rel
            case_spec = {
                "name": f"real_{repo_path.name}_{merge_oid[:12]}",
                "category": "real_history",
                "dag": "three_way",
                "base": self._rebuild_real_merge_tree_dict(repo_path, base_map, blobs),
                "ours": self._rebuild_real_merge_tree_dict(repo_path, p1_map, blobs),
                "theirs": self._rebuild_real_merge_tree_dict(repo_path, p2_map, blobs),
            }
            target_oid, source_oid = materialize_case_repo(scratch_repo, fmt, case_spec)
            merge_records = self._evaluate_repo_across_profiles(
                case_name=case_spec["name"],
                category="real_history",
                fmt=fmt,
                rel_workdir=rel,
                repo_dir=scratch_repo,
                target_oid=target_oid,
                source_oid=source_oid,
            )
            records.extend(merge_records)
            replayed_merges.append(
                {
                    "merge_commit": merge_oid,
                    "base": base_oid,
                    "target_parent": p1,
                    "source_parent": p2,
                    "both_sides_changed_files": both_changed_in_merge,
                }
            )

        return {
            "repository_name": repo_path.name,
            "object_format": fmt,
            "shard_index": shard_index,
            "shard_count": shard_count,
            "candidates_inspected": len(candidates),
            "replayed_count": len(replayed_merges),
            "skipped_one_sided": skipped_one_sided,
            "skipped_multi_base": skipped_multi_base,
            "skipped_unreadable_or_oversized": skipped_unreadable,
            "replayed_merges": replayed_merges,
            "both_sides_changed_file_metrics": both_sides_files,
            "records": records,
            "summary": summarize_records(records, self.profiles),
        }


def resolve_public_repo_path(public_repo_root: pathlib.Path, name: str) -> pathlib.Path:
    """Resolve `<root>/<name>` or `<root>/<name>.git`, failing closed if absent."""
    for candidate in (public_repo_root / name, public_repo_root / f"{name}.git"):
        if candidate.is_dir():
            return candidate
    raise RuntimeError(
        f"public corpus repository `{name}` not found under {public_repo_root} "
        f"(checked `{name}` and `{name}.git`)"
    )


def run_public_real_merge_corpus(
    runner: CorpusRunner,
    public_repo_root: pathlib.Path,
    corpus: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Replay every commit named in `PUBLIC_REAL_MERGE_CORPUS` from local clones, failing closed."""
    entries = PUBLIC_REAL_MERGE_CORPUS if corpus is None else corpus
    replays: list[dict[str, Any]] = []
    for entry in entries:
        repo_name = str(entry["name"])
        commit_ids = [str(c) for c in entry["merge_commits"]]
        repo_path = resolve_public_repo_path(public_repo_root, repo_name)
        replay = runner.run_real_history_replay(
            repo_path,
            max_merges=len(commit_ids),
            commit_ids=commit_ids,
        )
        if replay["replayed_count"] != len(commit_ids):
            raise RuntimeError(
                f"public corpus `{repo_name}` replayed {replay['replayed_count']} of "
                f"{len(commit_ids)} required merge commits"
            )
        replay["corpus_source"] = "public_real_merge_corpus"
        replay["corpus_name"] = repo_name
        replays.append(replay)
    return replays


def build_report(
    *,
    runner: CorpusRunner,
    synthetic_records: list[dict[str, Any]],
    real_replays: list[dict[str, Any]],
    public_replays: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    syn_summary = summarize_records(synthetic_records, runner.profiles)
    pub_list = list(public_replays or [])
    all_real_replays = list(real_replays) + pub_list
    real_records: list[dict[str, Any]] = []
    for replay in all_real_replays:
        real_records.extend(replay["records"])
    public_records: list[dict[str, Any]] = []
    for replay in pub_list:
        public_records.extend(replay["records"])
    real_summary = summarize_records(real_records, runner.profiles)
    public_summary = summarize_records(public_records, runner.profiles)
    total_different_clean = (
        syn_summary["different_clean_tree_count"] + real_summary["different_clean_tree_count"]
    )
    public_executed = len(pub_list) > 0
    return {
        "schema": "frankengit.merge-pinned-git-corpus.v1",
        "bead": "frankengit-merge-pinned-git-corpus-lzcdj",
        "seed": runner.seed,
        "git_sha": runner.git_sha,
        "fg_sha256": runner.fg_digest,
        "oracle_pin": PIN_ID,
        "oracle_receipt_sha256": runner.oracle_receipt_sha256,
        "git_merge_config": GIT_MERGE_CONFIG,
        "profiles": list(runner.profiles),
        "public_real_merge_corpus_executed": public_executed,
        "public_real_merge_corpus_note": (
            f"replayed {sum(r['replayed_count'] for r in pub_list)} explicit merges across {len(pub_list)} public repositories"
            if public_executed
            else "public real merge corpus did not run (--public-repo-root was not supplied)"
        ),
        "public_real_merge_corpus_manifest": PUBLIC_REAL_MERGE_CORPUS,
        "public_real_merge_corpus": {
            "executed": public_executed,
            "repository_count": len(pub_list),
            "replayed_merges": sum(r["replayed_count"] for r in pub_list),
            "record_count": len(public_records),
            "summary": public_summary,
        },
        "synthetic": {
            "record_count": len(synthetic_records),
            "summary": syn_summary,
            "records": synthetic_records,
        },
        "real_history": {
            "replay_count": len(all_real_replays),
            "record_count": len(real_records),
            "summary": real_summary,
            "replays": all_real_replays,
        },
        "different_clean_tree_count": total_different_clean,
        "passed": total_different_clean == 0 and len(synthetic_records) > 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Whole-tree differential merge corpus against pinned Git 2.54.0"
    )
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--oracle-sh", required=True)
    parser.add_argument("--oracle-root", required=True)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--ndjson", required=True)
    parser.add_argument("--report-out", required=True)
    parser.add_argument("--markdown-out", default=None)
    parser.add_argument("--git-sha", default="unknown")
    parser.add_argument("--seed", type=int, default=20261225)
    parser.add_argument(
        "--profiles",
        default=",".join(ALL_FG_MERGE_PROFILES),
        help="Comma-separated fg merge prepare profiles",
    )
    parser.add_argument(
        "--formats",
        default="sha1,sha256",
        help="Comma-separated object formats for synthetic corpus",
    )
    parser.add_argument(
        "--real-repo",
        action="append",
        default=[],
        help="Optional local Git repository path(s) for real-history merge replay",
    )
    parser.add_argument(
        "--public-repo-root",
        default=None,
        help="Optional directory containing local clones (<name> or <name>.git) for PUBLIC_REAL_MERGE_CORPUS replay",
    )
    parser.add_argument("--max-real-merges", type=int, default=6)
    parser.add_argument("--real-shard-index", type=int, default=0)
    parser.add_argument("--real-shard-count", type=int, default=1)
    args = parser.parse_args(argv)

    profiles = tuple(p.strip() for p in args.profiles.split(",") if p.strip())
    formats = tuple(f.strip() for f in args.formats.split(",") if f.strip())
    work_dir = pathlib.Path(args.workdir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    ndjson_path = pathlib.Path(args.ndjson).resolve()
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    if ndjson_path.exists():
        ndjson_path.unlink()

    runner = CorpusRunner(
        fg_bin=pathlib.Path(args.fg_bin).resolve(),
        oracle_sh=pathlib.Path(args.oracle_sh).resolve(),
        oracle_root=pathlib.Path(args.oracle_root).resolve(),
        work_dir=work_dir,
        ndjson_path=ndjson_path,
        git_sha=args.git_sha,
        seed=args.seed,
        profiles=profiles,
    )
    synthetic_records = runner.run_synthetic_corpus(formats=formats)
    real_replays: list[dict[str, Any]] = []
    for raw_repo in args.real_repo:
        repo_path = pathlib.Path(raw_repo).resolve()
        if not repo_path.is_dir():
            raise RuntimeError(f"--real-repo directory does not exist: {repo_path}")
        real_replays.append(
            runner.run_real_history_replay(
                repo_path,
                max_merges=args.max_real_merges,
                shard_index=args.real_shard_index,
                shard_count=args.real_shard_count,
            )
        )
    public_replays: list[dict[str, Any]] = []
    if args.public_repo_root:
        public_root = pathlib.Path(args.public_repo_root).resolve()
        if not public_root.is_dir():
            raise RuntimeError(f"--public-repo-root directory does not exist: {public_root}")
        public_replays = run_public_real_merge_corpus(runner, public_root)

    report = build_report(
        runner=runner,
        synthetic_records=synthetic_records,
        real_replays=real_replays,
        public_replays=public_replays,
    )
    report_path = pathlib.Path(args.report_out).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md_parts = [
        f"# Whole-Tree Merge Differential Corpus (seed={runner.seed}, oracle={PIN_ID})",
        "",
        f"- `fg_sha256`: `{runner.fg_digest}`",
        f"- `git_merge_config`: `{json.dumps(GIT_MERGE_CONFIG, sort_keys=True)}`",
        f"- `public_real_merge_corpus_executed`: `{report['public_real_merge_corpus_executed']}` ({report['public_real_merge_corpus_note']})",
        f"- `different_clean_tree_count`: `{report['different_clean_tree_count']}`",
        "",
        render_markdown_table("Synthetic Whole-Tree Corpus (SHA-1 + SHA-256)", report["synthetic"]["summary"]),
    ]
    if public_replays:
        md_parts.append(
            render_markdown_table("Public Real-Merge Corpus Replay", report["public_real_merge_corpus"]["summary"])
        )
    if real_replays:
        md_parts.append(
            render_markdown_table("Real-History Merge Replay", report["real_history"]["summary"])
        )
    if args.markdown_out:
        md_path = pathlib.Path(args.markdown_out).resolve()
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text("\n".join(md_parts), encoding="utf-8")

    print(
        json.dumps(
            {
                "status": "pass" if report["passed"] else "fail",
                "seed": runner.seed,
                "synthetic_records": len(synthetic_records),
                "real_records": report["real_history"]["record_count"],
                "public_real_merge_corpus_executed": report["public_real_merge_corpus_executed"],
                "public_replayed_merges": report["public_real_merge_corpus"]["replayed_merges"],
                "different_clean_tree_count": report["different_clean_tree_count"],
                "steps_logged": runner.steps,
            },
            sort_keys=True,
        )
    )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
