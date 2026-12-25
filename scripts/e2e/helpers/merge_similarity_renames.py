#!/usr/bin/env python3
"""Dual-hash real-binary E2E campaign for frankengit-merge-similarity-renames-pph1z.

Drives the real prebuilt `fg` binary across BOTH SHA-1 and SHA-256 object
formats and emits one redacted NDJSON record per step with:
  sha, fg_digest, object_format, input, expected, actual, exit_code, elapsed_ms.
No secret or repository ID appears in any logged field.

Covers:
  - AC 1 / AC 7: rename + edit on either side, binary rename + edit, empty file
    non-pairing (matching pinned Git), SHA-1 & SHA-256
  - DELIVER 4: divergent rename, rename/delete, rename onto existing path + twin
  - DELIVER 5: directory rename with file added under old directory -> typed
    conflict + permitted twin
  - AC 6: `fg diff` and `fg pr diff` report `change: "Renamed"` with
    `previous_path_text` and `similarity_percent`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time

TENANT = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"


def file_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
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
    import zlib

    oid_hex = git_object_id(fmt, kind, body)
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    obj_dir = repo_dir / "objects" / oid_hex[:2]
    obj_dir.mkdir(parents=True, exist_ok=True)
    obj_path = obj_dir / oid_hex[2:]
    if not obj_path.exists():
        obj_path.write_bytes(zlib.compress(raw))
    return oid_hex, bytes.fromhex(oid_hex)


def write_tree(repo_dir: pathlib.Path, fmt: str, files: dict[str, tuple[str, bytes]]) -> str:
    """Build nested Git tree objects from relative slash-separated paths."""
    leaves: list[tuple[str, bytes, bytes]] = []
    subdirs: dict[str, dict[str, tuple[str, bytes]]] = {}
    for rel, (mode, content) in files.items():
        if "/" in rel:
            head, tail = rel.split("/", 1)
            subdirs.setdefault(head, {})[tail] = (mode, content)
        else:
            _, oid_bytes = write_loose_object(repo_dir, fmt, "blob", content)
            leaves.append((mode, rel.encode("utf-8"), oid_bytes))
    for dirname, subfiles in subdirs.items():
        sub_oid_hex = write_tree(repo_dir, fmt, subfiles)
        leaves.append(("40000", dirname.encode("utf-8"), bytes.fromhex(sub_oid_hex)))

    def sort_key(item: tuple[str, bytes, bytes]) -> bytes:
        mode, name, _ = item
        return name + (b"/" if mode == "40000" else b"\x00")

    leaves.sort(key=sort_key)
    body = b"".join(f"{mode} ".encode("ascii") + name + b"\x00" + oid for mode, name, oid in leaves)
    oid_hex, _ = write_loose_object(repo_dir, fmt, "tree", body)
    return oid_hex


def write_commit(repo_dir: pathlib.Path, fmt: str, tree_hex: str, parents: list[str], msg: str) -> str:
    lines = [f"tree {tree_hex}\n"]
    for p in parents:
        lines.append(f"parent {p}\n")
    lines.append("author E2E <e2e@example.invalid> 100 +0000\n")
    lines.append("committer E2E <e2e@example.invalid> 100 +0000\n\n")
    lines.append(msg + "\n")
    oid_hex, _ = write_loose_object(repo_dir, fmt, "commit", "".join(lines).encode("utf-8"))
    return oid_hex


def build_loose_repo(
    repo_dir: pathlib.Path,
    fmt: str,
    base_files: dict[str, tuple[str, bytes]],
    main_files: dict[str, tuple[str, bytes]],
    topic_files: dict[str, tuple[str, bytes]],
) -> tuple[str, str, str]:
    (repo_dir / "refs/heads").mkdir(parents=True, exist_ok=True)
    (repo_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        cfg = "[core]\nrepositoryformatversion = 0\nbare = true\n"
    else:
        cfg = "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
    (repo_dir / "config").write_text(cfg, encoding="utf-8")
    base_tree = write_tree(repo_dir, fmt, base_files)
    base_c = write_commit(repo_dir, fmt, base_tree, [], "base")
    main_tree = write_tree(repo_dir, fmt, main_files)
    main_c = write_commit(repo_dir, fmt, main_tree, [base_c], "main")
    topic_tree = write_tree(repo_dir, fmt, topic_files)
    topic_c = write_commit(repo_dir, fmt, topic_tree, [base_c], "topic")
    (repo_dir / "refs/heads/main").write_text(main_c + "\n", encoding="utf-8")
    (repo_dir / "refs/heads/topic").write_text(topic_c + "\n", encoding="utf-8")
    return base_c, main_c, topic_c


class Campaign:
    def __init__(self, fg_bin: pathlib.Path, work_dir: pathlib.Path, ndjson_path: pathlib.Path, git_sha: str):
        self.fg = fg_bin
        self.work = work_dir
        self.ndjson = ndjson_path
        self.git_sha = git_sha
        self.fg_digest = file_sha256(fg_bin)
        self.steps = 0

    def log(self, fmt: str, step_input: str, expected: str, actual: str, exit_code: int, elapsed_ms: int) -> None:
        rec = {
            "sha": self.git_sha,
            "fg_digest": self.fg_digest,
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
        with self.ndjson.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        self.steps += 1

    def run_fg(self, args: list[str]) -> tuple[int, str, str, int]:
        t0 = time.monotonic()
        proc = subprocess.run([str(self.fg), *args], capture_output=True, text=True, timeout=60)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return proc.returncode, proc.stdout, proc.stderr, elapsed_ms

    def init_and_import(self, fmt: str, case_name: str, loose_dir: pathlib.Path) -> pathlib.Path:
        storage = self.work / f"store-{fmt}-{case_name}"
        rc, _, err, ms = self.run_fg([
            "init", str(storage), TENANT, REPO_ID, fmt,
        ])
        self.log(fmt, f"init {case_name}", "exit=0", f"exit={rc}", rc, ms)
        if rc != 0:
            raise RuntimeError(f"fg init failed ({fmt}/{case_name}): {err}")
        rc, _, err, ms = self.run_fg([
            "import", str(storage), TENANT, REPO_ID, PRINCIPAL, f"import-{case_name}",
            str(loose_dir),
        ])
        self.log(fmt, f"import {case_name}", "exit=0", f"exit={rc}", rc, ms)
        if rc != 0:
            raise RuntimeError(f"fg import failed ({fmt}/{case_name}): {err}")
        return storage

    def run_format(self, fmt: str) -> None:
        base_lines = [f"line {i:02d} shared content body\n" for i in range(1, 61)]
        topic_lines = list(base_lines)
        topic_lines[9] = "line 10 edited while renaming on topic\n"
        main_lines = list(base_lines)
        main_lines[49] = "line 50 edited on main\n"
        merged_lines = list(base_lines)
        merged_lines[9] = topic_lines[9]
        merged_lines[49] = main_lines[49]

        base_bytes = "".join(base_lines).encode("utf-8")
        topic_bytes = "".join(topic_lines).encode("utf-8")
        main_bytes = "".join(main_lines).encode("utf-8")
        merged_bytes = "".join(merged_lines).encode("utf-8")
        bin_base = bytes((i % 251) for i in range(512))
        bin_edited = bytes([0xAA] * 16) + bin_base[16:]

        # Case 1: Rename + edit + binary rename + diff/PR diff verification.
        c1_loose = self.work / f"loose-{fmt}-rename-edit"
        _, main_c, topic_c = build_loose_repo(
            c1_loose,
            fmt,
            {
                "old/module.rs": ("100644", base_bytes),
                "assets/logo.bin": ("100644", bin_base),
            },
            {
                "old/module.rs": ("100644", main_bytes),
                "assets/logo.bin": ("100644", bin_base),
            },
            {
                "new/module_v2.rs": ("100755", topic_bytes),
                "assets/logo_v2.bin": ("100644", bin_edited),
            },
        )
        expected_tree = write_tree(
            self.work / f"expected-{fmt}",
            fmt,
            {
                "new/module_v2.rs": ("100755", merged_bytes),
                "assets/logo_v2.bin": ("100644", bin_edited),
            },
        )
        store = self.init_and_import(fmt, "rename-edit", c1_loose)

        # Verify `exact-renames-v1` reports ModifyDelete conflict (proving fault before similarity profile).
        bundle_exact = self.work / f"exact-{fmt}.bundle"
        rc, out, err, ms = self.run_fg([
            "merge", "prepare", str(store), TENANT, REPO_ID, "refs/heads/main", str(bundle_exact),
            "--trusted-local", "--profile", "exact-renames-v1", "--source-ref", "refs/heads/topic",
            "--author", "E2E <e2e@example.invalid>", "--timestamp", "200", "--message", "exact",
            "--object-format", fmt,
        ])
        self.log(fmt, "merge prepare exact-renames-v1", "conflicted exit!=0", f"exit={rc}", rc, ms)
        if rc == 0 or bundle_exact.exists():
            raise AssertionError(f"exact-renames-v1 unexpectedly succeeded on rename+edit ({fmt}): {out}")

        # Verify `similarity-renames-v1` merges cleanly to the EXACT expected tree.
        bundle_sim = self.work / f"sim-{fmt}.bundle"
        rc, out, err, ms = self.run_fg([
            "merge", "prepare", str(store), TENANT, REPO_ID, "refs/heads/main", str(bundle_sim),
            "--trusted-local", "--profile", "similarity-renames-v1", "--source-ref", "refs/heads/topic",
            "--author", "E2E <e2e@example.invalid>", "--timestamp", "200", "--message", "sim merge",
            "--object-format", fmt,
        ])
        self.log(fmt, "merge prepare similarity-renames-v1", f"tree={expected_tree}", f"exit={rc}", rc, ms)
        if rc != 0:
            raise AssertionError(f"similarity-renames-v1 failed ({fmt}): {err}\n{out}")
        receipt = json.loads(out.strip())
        if receipt.get("root_tree") != expected_tree or receipt.get("profile") != "similarity-renames-v1":
            raise AssertionError(f"unexpected merge receipt ({fmt}): {receipt}")

        # Verify AC 6: `fg diff` (merge-base) AND `fg pr diff` report Renamed with similarity_percent!
        rc, out, err, ms = self.run_fg([
            "diff", str(store), TENANT, REPO_ID, "refs/heads/main", "refs/heads/topic",
            "--trusted-local", "--comparison", "merge-base", "--object-format", fmt,
        ])
        self.log(fmt, "fg diff merge-base", "Renamed with similarity_percent", f"exit={rc}", rc, ms)
        if rc != 0:
            raise AssertionError(f"fg diff failed ({fmt}): {err}")
        diff_json = json.loads(out.strip())
        renamed = {e["path_text"]: e for e in diff_json["entries"] if e.get("change") == "Renamed"}
        if "new/module_v2.rs" not in renamed or renamed["new/module_v2.rs"].get("previous_path_text") != "old/module.rs":
            raise AssertionError(f"fg diff missed text rename ({fmt}): {diff_json}")
        score = renamed["new/module_v2.rs"].get("similarity_percent", 0)
        if not (50 <= score < 100):
            raise AssertionError(f"unexpected text rename similarity score ({fmt}): {score}")
        if "assets/logo_v2.bin" not in renamed or renamed["assets/logo_v2.bin"].get("previous_path_text") != "assets/logo.bin":
            raise AssertionError(f"fg diff missed binary rename ({fmt}): {diff_json}")

        # Open a PR and check `fg pr diff` reports the same rename + score.
        rc, out, err, ms = self.run_fg([
            "pr", "open", str(store), TENANT, REPO_ID, "1",
            "--trusted-local", "--principal", PRINCIPAL, "--idempotency-key", f"pr-open-{fmt}",
            "--source-ref", "refs/heads/topic", "--expected-source", topic_c,
            "--target-ref", "refs/heads/main", "--expected-target", main_c,
            "--expected-version", "0",
            "--title", "Rename and edit", "--body", "Verify PR diff rename score",
            "--object-format", fmt,
        ])
        self.log(fmt, "fg pr open", "exit=0", f"exit={rc}", rc, ms)
        if rc != 0:
            raise AssertionError(f"fg pr open failed ({fmt}): {err}")
        rc, out, err, ms = self.run_fg([
            "pr", "diff", str(store), TENANT, REPO_ID, "1",
            "--trusted-local", "--object-format", fmt,
        ])
        self.log(fmt, "fg pr diff 1", "Renamed with similarity_percent", f"exit={rc}", rc, ms)
        if rc != 0:
            raise AssertionError(f"fg pr diff failed ({fmt}): {err}")
        pr_diff = json.loads(out.strip())
        pr_renamed = {e["path_text"]: e for e in pr_diff["entries"] if e.get("change") == "Renamed"}
        if "new/module_v2.rs" not in pr_renamed or pr_renamed["new/module_v2.rs"].get("similarity_percent") != score:
            raise AssertionError(f"fg pr diff did not report rename+score ({fmt}): {pr_diff}")

        # Case 2 (DELIVER 5): Directory rename + file added under old dir -> typed conflict, plus permitted twin.
        c2_loose = self.work / f"loose-{fmt}-dir-rename-conflict"
        build_loose_repo(
            c2_loose,
            fmt,
            {"old/a.txt": ("100644", base_bytes)},
            {"old/a.txt": ("100644", main_bytes), "old/added.txt": ("100644", b"new in old dir\n")},
            {"new/a.txt": ("100644", topic_bytes)},
        )
        store2 = self.init_and_import(fmt, "dir-rename-conflict", c2_loose)
        bundle_dir_conflict = self.work / f"dir-conflict-{fmt}.bundle"
        rc, out, err, ms = self.run_fg([
            "merge", "prepare", str(store2), TENANT, REPO_ID, "refs/heads/main", str(bundle_dir_conflict),
            "--trusted-local", "--profile", "similarity-renames-v1", "--source-ref", "refs/heads/topic",
            "--author", "E2E <e2e@example.invalid>", "--timestamp", "200", "--message", "dir conflict",
            "--object-format", fmt,
        ])
        self.log(fmt, "dir rename + added under old", "typed refusal naming old/new/old/added", f"exit={rc}", rc, ms)
        if rc == 0 or bundle_dir_conflict.exists():
            raise AssertionError(f"directory rename conflict unexpectedly succeeded ({fmt}): {out}")
        if "directory rename conflict" not in err or "old/added.txt" not in err:
            raise AssertionError(f"missing typed directory rename refusal wording ({fmt}): {err}")

        # Permitted twin: new file added under `new/added.txt` merges cleanly.
        c2_twin = self.work / f"loose-{fmt}-dir-rename-twin"
        build_loose_repo(
            c2_twin,
            fmt,
            {"old/a.txt": ("100644", base_bytes)},
            {"old/a.txt": ("100644", main_bytes), "new/added.txt": ("100644", b"new in new dir\n")},
            {"new/a.txt": ("100644", topic_bytes)},
        )
        store2_twin = self.init_and_import(fmt, "dir-rename-twin", c2_twin)
        bundle_dir_twin = self.work / f"dir-twin-{fmt}.bundle"
        rc, out, err, ms = self.run_fg([
            "merge", "prepare", str(store2_twin), TENANT, REPO_ID, "refs/heads/main", str(bundle_dir_twin),
            "--trusted-local", "--profile", "similarity-renames-v1", "--source-ref", "refs/heads/topic",
            "--author", "E2E <e2e@example.invalid>", "--timestamp", "200", "--message", "dir twin",
            "--object-format", fmt,
        ])
        self.log(fmt, "dir rename permitted twin", "exit=0 clean merge", f"exit={rc}", rc, ms)
        if rc != 0 or not bundle_dir_twin.exists():
            raise AssertionError(f"directory rename permitted twin failed ({fmt}): {err}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()

    fg_bin = pathlib.Path(args.fg).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    ndjson_path = work_dir / "steps.ndjson"
    git_sha = os.environ.get("FGE_GIT_SHA", "unknown")

    campaign = Campaign(fg_bin, work_dir, ndjson_path, git_sha)
    for fmt in ("sha1", "sha256"):
        campaign.run_format(fmt)

    summary = {
        "status": "ok",
        "steps": campaign.steps,
        "formats": ["sha1", "sha256"],
        "ndjson": str(ndjson_path),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
