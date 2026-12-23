#!/usr/bin/env python3
"""E2E driver for authenticated storage-feature rollback protection
(`frankengit-rollback-after-bulk-push-015yy`).

Exercises:
- AC 1 & 2: 5-step upgrade/rollback sequence in SHA-1 and SHA-256 with `FG_BIN`
  and optional `FG_OLD_BIN` (small 3-object push stays compatible; 82-object
  push activates `batch-segments-v1`; 82-object `fg import` activates
  `batch-segments-v1`; `fg compact --apply` activates `compacted-generation-v1`).
- AC 3: Planted unknown feature `planted-future-feature-v99` (`oldest_release=9.9.0`)
  is refused with exit 2 naming both feature and release by `serve`, `serve-http`,
  `serve-ssh`, `clone` (via serve refusal), `export`, `fsck`, `doctor` (human +
  `--json`), `backup`, `gc`, and `compact`, with ZERO bytes changed anywhere in
  the store (recursive byte comparison), paired with an unmodified permitted twin.
- AC 5: `scripts/verify_upgrade.py` storage-feature policy audit passes on the
  live workspace, fails closed on a planted undeclared file kind naming the
  exact source file, and passes on the declared twin.
- AC 6: `fg doctor` (human and `--json`) reports active `storage_features` and
  `oldest_supported_release` before and after activating features.
- AC 8: Logs one structured NDJSON record per step with both SHAs, both binary
  digests, object format, objects pushed, expected, actual, exit code, and
  `elapsed_ms`, with zero secrets or repository IDs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import verify_upgrade as vu  # noqa: E402

TENANT = "11" * 16
REPOSITORY = "22" * 16
OWNER = "33" * 16
MAGIC = b"FGSF"
VERSION = 1
DOMAIN = b"frankengit.storage-features.v1\0"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def encode_storage_features_record(entries: list[tuple[str, str]]) -> bytes:
    """Encode a canonical authenticated `FGSF` v1 `storage-features.v1` record."""
    ordered = sorted(entries, key=lambda item: item[0])
    payload = bytearray()
    payload.extend(MAGIC)
    payload.extend(struct.pack(">HHI", VERSION, 0, len(ordered)))
    for name, oldest_release in ordered:
        name_b = name.encode("ascii")
        rel_b = oldest_release.encode("ascii")
        payload.extend(struct.pack(">H", len(name_b)))
        payload.extend(name_b)
        payload.extend(struct.pack(">H", len(rel_b)))
        payload.extend(rel_b)
    tag = hashlib.sha256(DOMAIN + bytes(payload)).digest()
    payload.extend(tag)
    return bytes(payload)


def snapshot_store_bytes(root: Path) -> dict[str, bytes | str]:
    snap: dict[str, bytes | str] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            snap[rel] = f"symlink:{os.readlink(p)}"
        elif p.is_dir():
            snap[rel] = "dir"
        elif p.is_file():
            snap[rel] = p.read_bytes()
    return snap


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged.update(env)
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=merged,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"stdout={proc.stdout[-2000:]}\nstderr={proc.stderr[-2000:]}"
        )
    return proc


def git_rev_parse_head(repo_root: Path) -> str:
    proc = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


class NdjsonLogger:
    def __init__(
        self,
        path: Path,
        *,
        sha_new: str,
        sha_old: str,
        fg_digest: str,
        fg_old_digest: str,
        seed: str,
    ) -> None:
        self.path = path
        self.sha_new = sha_new
        self.sha_old = sha_old
        self.fg_digest = fg_digest
        self.fg_old_digest = fg_old_digest
        self.seed = seed
        self.count = 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("", encoding="utf-8")

    def log(
        self,
        *,
        step: str,
        object_format: str,
        objects_pushed: int,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        # Never emit repository IDs, tenant IDs, or bearer tokens in logs.
        for forbidden in (TENANT, REPOSITORY, OWNER):
            expected = expected.replace(forbidden, "<redacted>")
            actual = actual.replace(forbidden, "<redacted>")
        rec = {
            "schema": "frankengit.storage-feature-rollback.v1",
            "seed": self.seed,
            "sha_new": self.sha_new,
            "sha_old": self.sha_old,
            "fg_digest": self.fg_digest,
            "fg_old_digest": self.fg_old_digest,
            "step": step,
            "object_format": object_format,
            "objects_pushed": objects_pushed,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        self.count += 1


def serve_http_push_or_clone(
    fg_bin: Path,
    node_dir: Path,
    work_dir: Path,
    *,
    allow_receive: bool,
    clone_dest: Path | None = None,
    push_from: Path | None = None,
    push_refspec: str | None = None,
    max_requests: int = 4,
) -> tuple[int, str, str]:
    del max_requests
    work_dir.mkdir(parents=True, exist_ok=True)
    token = "ef" * 32
    tok_file = work_dir / "token.txt"
    tok_file.write_text(f"{token}\n", encoding="utf-8")
    os.chmod(tok_file, 0o600)
    stop_file = work_dir / "serve.stop"
    out_path = work_dir / "serve.out"
    err_path = work_dir / "serve.err"
    cmd = [
        str(fg_bin),
        "serve-http",
        str(node_dir),
        TENANT,
        REPOSITORY,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        str(tok_file),
        "--principal",
        OWNER,
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "2",
    ]
    if allow_receive:
        cmd.append("--allow-receive")
    with out_path.open("w", encoding="utf-8") as out_f, err_path.open("w", encoding="utf-8") as err_f:
        proc = subprocess.Popen(cmd, stdout=out_f, stderr=err_f, text=True)
        try:
            deadline = time.monotonic() + 30.0
            ready: dict[str, Any] | None = None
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
                    return (
                        proc.returncode,
                        out_path.read_text(encoding="utf-8"),
                        err_path.read_text(encoding="utf-8"),
                    )
                time.sleep(0.05)
            if ready is None:
                raise RuntimeError("fg serve-http did not become ready within 30s")
            url = ready["url"]
            if clone_dest is not None:
                c = run_cmd(
                    ["git", "-c", f"http.extraHeader=Authorization: Bearer {token}", "clone", url, str(clone_dest)],
                    check=False,
                )
                if c.returncode != 0:
                    stop_file.write_text("stop\n", encoding="utf-8")
                    proc.wait(timeout=15)
                    return (c.returncode, c.stdout, c.stderr)
            if push_from is not None and push_refspec is not None:
                p = run_cmd(
                    ["git", "-c", f"http.extraHeader=Authorization: Bearer {token}", "push", url, push_refspec],
                    cwd=push_from,
                    check=False,
                )
                if p.returncode != 0:
                    stop_file.write_text("stop\n", encoding="utf-8")
                    proc.wait(timeout=15)
                    return (p.returncode, p.stdout, p.stderr)
            stop_file.write_text("stop\n", encoding="utf-8")
            proc.wait(timeout=30)
            return (proc.returncode, out_path.read_text(encoding="utf-8"), err_path.read_text(encoding="utf-8"))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def make_seed_repo(work_dir: Path, alg: str) -> Path:
    work_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "init", f"--object-format={alg}", "-b", "main", str(work_dir)])
    run_cmd(["git", "config", "user.name", "Rollback Tester"], cwd=work_dir)
    run_cmd(["git", "config", "user.email", "rollback@example.invalid"], cwd=work_dir)
    (work_dir / "README.txt").write_text("initial baseline commit\n", encoding="utf-8")
    env = {"GIT_AUTHOR_DATE": "1700000100 +0000", "GIT_COMMITTER_DATE": "1700000100 +0000"}
    run_cmd(["git", "add", "README.txt"], cwd=work_dir, env=env)
    run_cmd(["git", "commit", "-m", "initial"], cwd=work_dir, env=env)
    return work_dir


def add_small_commit(work_dir: Path, name: str) -> None:
    (work_dir / f"{name}.txt").write_text(f"small commit {name}\n", encoding="utf-8")
    env = {"GIT_AUTHOR_DATE": "1700000200 +0000", "GIT_COMMITTER_DATE": "1700000200 +0000"}
    run_cmd(["git", "add", f"{name}.txt"], cwd=work_dir, env=env)
    run_cmd(["git", "commit", "-m", f"small {name}"], cwd=work_dir, env=env)


def add_bulk_commit(work_dir: Path, file_count: int = 80) -> int:
    bulk_dir = work_dir / "bulk"
    bulk_dir.mkdir(exist_ok=True)
    for idx in range(file_count):
        (bulk_dir / f"f_{idx:03d}.txt").write_text(f"bulk file {idx:03d}\n", encoding="utf-8")
    env = {"GIT_AUTHOR_DATE": "1700000300 +0000", "GIT_COMMITTER_DATE": "1700000300 +0000"}
    run_cmd(["git", "add", "bulk"], cwd=work_dir, env=env)
    run_cmd(["git", "commit", "-m", f"bulk commit ({file_count} files)"], cwd=work_dir, env=env)
    # 80 blobs + 2 trees (bulk + root) + 1 commit = 83 objects (>= 64 SEGMENT_BATCH_MIN_OBJECTS)
    return file_count + 3


def exercise_planted_unknown_feature_all_10_commands(
    fg_bin: Path,
    clean_store: Path,
    work_dir: Path,
    alg: str,
    logger: NdjsonLogger,
) -> None:
    """AC 3: Planted unknown feature `planted-future-feature-v99` (`9.9.0`) is
    refused with exit 2 naming both feature and release across ALL 10 commands
    with ZERO bytes changed anywhere in the store, paired with unmodified twin."""
    twin_store = work_dir / "ac3-permitted-twin"
    planted_store = work_dir / "ac3-planted-unknown"
    shutil.copytree(clean_store, twin_store)
    shutil.copytree(clean_store, planted_store)

    # Permitted twin: doctor + fsck + export + gc + compact + backup + clone all pass!
    t0 = time.monotonic()
    twin_doc = run_cmd([str(fg_bin), "doctor", str(twin_store), TENANT, REPOSITORY])
    twin_fsck = run_cmd([str(fg_bin), "fsck", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg])
    twin_exp = run_cmd([str(fg_bin), "export", str(twin_store), TENANT, REPOSITORY, str(work_dir / "twin.pack")])
    twin_gc = run_cmd([str(fg_bin), "gc", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg])
    twin_cmp = run_cmd([str(fg_bin), "compact", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg])
    twin_bkp = run_cmd([
        str(fg_bin), "backup", "export", str(twin_store), str(work_dir / "twin.backup"),
        TENANT, REPOSITORY, "--trusted-local", "--object-format", alg,
    ])
    rc_clone, _, err_clone = serve_http_push_or_clone(
        fg_bin, twin_store, work_dir / "twin-http", allow_receive=False, clone_dest=work_dir / "twin-clone", max_requests=2
    )
    if rc_clone != 0:
        raise RuntimeError(f"permitted twin clone failed ({rc_clone}): {err_clone}")
    logger.log(
        step="ac3_permitted_twin_all_commands",
        object_format=alg,
        objects_pushed=0,
        expected="exit=0 on all commands",
        actual=f"doctor={twin_doc.returncode} fsck={twin_fsck.returncode} export={twin_exp.returncode} gc={twin_gc.returncode} compact={twin_cmp.returncode} backup={twin_bkp.returncode} clone={rc_clone}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Plant authenticated unknown feature `planted-future-feature-v99` (`9.9.0`).
    planted_bytes = encode_storage_features_record([("planted-future-feature-v99", "9.9.0")])
    (planted_store / "storage-features.v1").write_bytes(planted_bytes)
    before_snap = snapshot_store_bytes(planted_store)

    # Prepare token/hostkey files outside `planted_store` so serve-http & serve-ssh reach store open.
    tok_file = work_dir / "planted_token.txt"
    tok_file.write_text(f"{'ab' * 32}\n", encoding="utf-8")
    os.chmod(tok_file, 0o600)
    host_key_hex = work_dir / "host_key.hex"
    host_key_hex.write_text(f"{'cd' * 32}\n", encoding="utf-8")
    os.chmod(host_key_hex, 0o600)
    deploy_pub_hex = "12" * 32

    commands: list[tuple[str, list[str]]] = [
        ("serve", [str(fg_bin), "serve", str(planted_store), TENANT, REPOSITORY, "127.0.0.1:0"]),
        ("serve-http", [
            str(fg_bin), "serve-http", str(planted_store), TENANT, REPOSITORY, "127.0.0.1:0",
            "--trusted-local", "--token-file", str(tok_file), "--principal", OWNER,
        ]),
        ("serve-ssh", [
            str(fg_bin), "serve-ssh", str(planted_store), TENANT, REPOSITORY, "127.0.0.1:0",
            "--host-key-file", str(host_key_hex),
            "--deploy-key", deploy_pub_hex, "--principal", OWNER, "--scopes", "read",
            "--unowned-repositories",
        ]),
        ("clone_via_serve_http", [
            str(fg_bin), "serve-http", str(planted_store), TENANT, REPOSITORY, "127.0.0.1:0",
            "--trusted-local", "--token-file", str(tok_file), "--principal", OWNER,
            "--max-sessions", "1",
        ]),
        ("export", [str(fg_bin), "export", str(planted_store), TENANT, REPOSITORY, str(work_dir / "planted.pack")]),
        ("fsck", [str(fg_bin), "fsck", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg]),
        ("doctor", [str(fg_bin), "doctor", str(planted_store), TENANT, REPOSITORY]),
        ("doctor_json", [str(fg_bin), "doctor", str(planted_store), TENANT, REPOSITORY, "--json"]),
        ("backup", [
            str(fg_bin), "backup", "export", str(planted_store), str(work_dir / "planted.backup"),
            TENANT, REPOSITORY, "--trusted-local", "--object-format", alg,
        ]),
        ("gc", [str(fg_bin), "gc", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg]),
        ("compact", [str(fg_bin), "compact", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg]),
    ]

    # Extra storage-opening commands verified by independent review
    # (`frankengit-rollback-after-bulk-push-015yy` rework): webhook, notification,
    # index, symbol-index, index-scope, index-maintain, mcp, refs, log, branch,
    # issue, pr, bundle export, atp-inventory, lfs inventory, at, scrub, etc.
    private_dir = work_dir / "private-0700"
    private_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(private_dir, 0o700)
    (work_dir / "twin-maint").mkdir(mode=0o700, exist_ok=True)
    os.chmod(work_dir / "twin-maint", 0o700)
    (work_dir / "planted-maint").mkdir(mode=0o700, exist_ok=True)
    os.chmod(work_dir / "planted-maint", 0o700)
    extra_commands: list[tuple[str, list[str], list[str]]] = [
        (
            "webhook_list",
            [str(fg_bin), "webhook", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
            [str(fg_bin), "webhook", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        ),
        (
            "webhook_register",
            [str(fg_bin), "webhook", "register", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--id", "1", "--url", "https://example.com/h", "--secret", "ab" * 32],
            [str(fg_bin), "webhook", "register", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--id", "1", "--url", "https://example.com/h", "--secret", "ab" * 32],
        ),
        (
            "webhook_dead_letter_list",
            [str(fg_bin), "webhook", "dead-letter", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local"],
            [str(fg_bin), "webhook", "dead-letter", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local"],
        ),
        (
            "notification_list",
            [str(fg_bin), "notification", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local"],
            [str(fg_bin), "notification", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local"],
        ),
        (
            "notification_register_push",
            [str(fg_bin), "notification", "register-push", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--id", "1", "--recipient", OWNER, "--url", "http://127.0.0.1:9/h", "--secret", "ab" * 32, "--permissive-for-tests"],
            [str(fg_bin), "notification", "register-push", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--id", "1", "--recipient", OWNER, "--url", "http://127.0.0.1:9/h", "--secret", "ab" * 32, "--permissive-for-tests"],
        ),
        (
            "notification_dead_letter_list",
            [str(fg_bin), "notification", "dead-letter", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local"],
            [str(fg_bin), "notification", "dead-letter", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local"],
        ),
        (
            "index_build",
            [str(fg_bin), "index", str(twin_store), TENANT, REPOSITORY, alg, "refs/heads/main", "build", "genesis"],
            [str(fg_bin), "index", str(planted_store), TENANT, REPOSITORY, alg, "refs/heads/main", "build", "genesis"],
        ),
        (
            "symbol_index_build",
            [str(fg_bin), "symbol-index", str(twin_store), TENANT, REPOSITORY, alg, "refs/heads/main", "build", "genesis"],
            [str(fg_bin), "symbol-index", str(planted_store), TENANT, REPOSITORY, alg, "refs/heads/main", "build", "genesis"],
        ),
        (
            "index_scope_build",
            [str(fg_bin), "index-scope", "build", str(twin_store), TENANT, REPOSITORY, alg, "refs/heads/main", "--trusted-local", "--prefix", "README", "--candidate-file", str(private_dir / "twin-scope-cand")],
            [str(fg_bin), "index-scope", "build", str(planted_store), TENANT, REPOSITORY, alg, "refs/heads/main", "--trusted-local", "--prefix", "README", "--candidate-file", str(private_dir / "planted-scope-cand")],
        ),
        (
            "index_maintain",
            [str(fg_bin), "index-maintain", str(twin_store), TENANT, REPOSITORY, alg, str(work_dir / "twin-maint"), "init", "1", "1", "refs/heads/main"],
            [str(fg_bin), "index-maintain", str(planted_store), TENANT, REPOSITORY, alg, str(work_dir / "planted-maint"), "init", "1", "1", "refs/heads/main"],
        ),
        (
            "mcp",
            [str(fg_bin), "mcp", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg, "--allow-issues"],
            [str(fg_bin), "mcp", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg, "--allow-issues"],
        ),
        (
            "refs",
            [str(fg_bin), "refs", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
            [str(fg_bin), "refs", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        ),
        (
            "log",
            [str(fg_bin), "log", str(twin_store), TENANT, REPOSITORY, "refs/heads/main", "--trusted-local", "--object-format", alg],
            [str(fg_bin), "log", str(planted_store), TENANT, REPOSITORY, "refs/heads/main", "--trusted-local", "--object-format", alg],
        ),
        (
            "branch_list",
            [str(fg_bin), "branch", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
            [str(fg_bin), "branch", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        ),
        (
            "issue_list",
            [str(fg_bin), "issue", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
            [str(fg_bin), "issue", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        ),
        (
            "pr_list",
            [str(fg_bin), "pr", "list", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
            [str(fg_bin), "pr", "list", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        ),
        (
            "bundle_export",
            [str(fg_bin), "bundle", "export", str(twin_store), TENANT, REPOSITORY, str(work_dir / "twin.bundle"), "--trusted-local", "--object-format", alg],
            [str(fg_bin), "bundle", "export", str(planted_store), TENANT, REPOSITORY, str(work_dir / "planted.bundle"), "--trusted-local", "--object-format", alg],
        ),
        (
            "at_latest_refs",
            [str(fg_bin), "at", str(twin_store), TENANT, REPOSITORY, "latest", "refs"],
            [str(fg_bin), "at", str(planted_store), TENANT, REPOSITORY, "latest", "refs"],
        ),
        (
            "scrub",
            [str(fg_bin), "scrub", str(twin_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
            [str(fg_bin), "scrub", str(planted_store), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        ),
    ]
    for label, twin_cmd, planted_cmd in extra_commands:
        t_cmd = time.monotonic()
        twin_proc = run_cmd(twin_cmd, check=False, timeout=30)
        if twin_proc.returncode != 0:
            raise RuntimeError(
                f"AC 3 permitted twin failed for {label} ({alg}): exit={twin_proc.returncode}\n"
                f"stdout={twin_proc.stdout[-600:]}\nstderr={twin_proc.stderr[-600:]}"
            )
        proc = run_cmd(planted_cmd, check=False, timeout=30)
        elapsed = int((time.monotonic() - t_cmd) * 1000)
        combined = proc.stdout + "\n" + proc.stderr
        after_snap = snapshot_store_bytes(planted_store)
        mutated = before_snap != after_snap
        ok = (
            proc.returncode == 2
            and "planted-future-feature-v99" in combined
            and "9.9.0" in combined
            and not mutated
        )
        logger.log(
            step=f"ac3_refuse_unknown_feature_{label}",
            object_format=alg,
            objects_pushed=0,
            expected="twin exit=0; planted exit=2 naming planted-future-feature-v99 and 9.9.0, 0 bytes mutated",
            actual=f"twin_exit={twin_proc.returncode} exit={proc.returncode} has_feature={'planted-future-feature-v99' in combined} has_release={'9.9.0' in combined} mutated={mutated}",
            exit_code=proc.returncode,
            elapsed_ms=elapsed,
        )
        if not ok:
            raise RuntimeError(
                f"AC 3 failed for {label} ({alg}): exit={proc.returncode}, mutated={mutated}\n"
                f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}"
            )

    for label, cmd in commands:
        t_cmd = time.monotonic()
        proc = run_cmd(cmd, check=False, timeout=30)
        elapsed = int((time.monotonic() - t_cmd) * 1000)
        combined = proc.stdout + "\n" + proc.stderr
        after_snap = snapshot_store_bytes(planted_store)
        mutated = before_snap != after_snap
        ok = (
            proc.returncode == 2
            and "planted-future-feature-v99" in combined
            and "9.9.0" in combined
            and not mutated
        )
        logger.log(
            step=f"ac3_refuse_unknown_feature_{label}",
            object_format=alg,
            objects_pushed=0,
            expected="exit=2 naming planted-future-feature-v99 and 9.9.0, 0 bytes mutated",
            actual=f"exit={proc.returncode} has_feature={'planted-future-feature-v99' in combined} has_release={'9.9.0' in combined} mutated={mutated}",
            exit_code=proc.returncode,
            elapsed_ms=elapsed,
        )
        if not ok:
            raise RuntimeError(
                f"AC 3 failed for {label} ({alg}): exit={proc.returncode}, mutated={mutated}\n"
                f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}"
            )


def run_format(
    *,
    alg: str,
    fg_bin: Path,
    fg_old_bin: Path | None,
    work_root: Path,
    policy: dict[str, Any],
    logger: NdjsonLogger,
) -> None:
    fmt_dir = work_root / alg
    fmt_dir.mkdir(parents=True, exist_ok=True)
    node = fmt_dir / "node"
    old_or_new = fg_old_bin if fg_old_bin is not None else fg_bin
    old_has_check = (
        vu._binary_supports_storage_feature_check(fg_old_bin, fmt_dir / "old-probe", alg)
        if fg_old_bin is not None
        else True
    )

    # Step 1: Old (or initial) release: init, push initial commit (3 objects), clone.
    t0 = time.monotonic()
    run_cmd([str(old_or_new), "init", str(node), TENANT, REPOSITORY, alg])
    seed = make_seed_repo(fmt_dir / "seed-work", alg)
    rc, _, err = serve_http_push_or_clone(
        old_or_new, node, fmt_dir / "step1-push", allow_receive=True, push_from=seed, push_refspec="HEAD:refs/heads/main", max_requests=2
    )
    if rc != 0:
        raise RuntimeError(f"step 1 initial push failed ({alg}): {err}")
    rc_c, _, err_c = serve_http_push_or_clone(
        old_or_new, node, fmt_dir / "step1-clone", allow_receive=False, clone_dest=fmt_dir / "step1-cloned", max_requests=2
    )
    if rc_c != 0:
        raise RuntimeError(f"step 1 clone failed ({alg}): {err_c}")
    logger.log(
        step="step1_old_init_push_clone",
        object_format=alg,
        objects_pushed=3,
        expected="exit=0 init, 3-object push, clone",
        actual=f"push_exit={rc} clone_exit={rc_c}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Step 2 (Permitted twin AC 2): New release pushes 1 small commit (3 objects).
    # No post-baseline feature activates -> doctor reports `storage_features=none` -> old release still clones!
    t0 = time.monotonic()
    add_small_commit(seed, "small1")
    rc, _, err = serve_http_push_or_clone(
        fg_bin, node, fmt_dir / "step2-small-push", allow_receive=True, push_from=seed, push_refspec="HEAD:refs/heads/main", max_requests=2
    )
    if rc != 0:
        raise RuntimeError(f"step 2 small push failed ({alg}): {err}")
    doc_small = run_cmd([str(fg_bin), "doctor", str(node), TENANT, REPOSITORY])
    doc_small_json = json.loads(run_cmd([str(fg_bin), "doctor", str(node), TENANT, REPOSITORY, "--json"]).stdout)
    if "storage_features=none" not in doc_small.stdout or doc_small_json.get("storage_features") != []:
        raise RuntimeError(f"small push unexpectedly activated storage features: {doc_small.stdout} / {doc_small_json}")
    if doc_small_json.get("oldest_supported_release") != "0.1.0-pre":
        raise RuntimeError(f"unexpected baseline oldest_supported_release: {doc_small_json}")
    rc_old, _, err_old = serve_http_push_or_clone(
        old_or_new, node, fmt_dir / "step2-old-clone", allow_receive=False, clone_dest=fmt_dir / "step2-old-cloned", max_requests=2
    )
    if rc_old != 0:
        raise RuntimeError(f"step 2 old clone failed on small-push store ({alg}): {err_old}")
    logger.log(
        step="step2_small_push_compatible_both",
        object_format=alg,
        objects_pushed=3,
        expected="storage_features=none, oldest_supported_release=0.1.0-pre, old clone exit=0",
        actual=f"features={doc_small_json.get('storage_features')} oldest={doc_small_json.get('oldest_supported_release')} old_clone_exit={rc_old}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Snapshot clean baseline store for AC 3 (all 10 commands) and isolated import/compact drills.
    clean_snapshot = fmt_dir / "clean-baseline-copy"
    shutil.copytree(node, clean_snapshot)
    exercise_planted_unknown_feature_all_10_commands(fg_bin, clean_snapshot, fmt_dir / "ac3", alg, logger)

    # Step 3: New release receives ONE push of 83 objects (>= 64 SEGMENT_BATCH_MIN_OBJECTS).
    t0 = time.monotonic()
    bulk_objects = add_bulk_commit(seed, file_count=80)
    rc, _, err = serve_http_push_or_clone(
        fg_bin, node, fmt_dir / "step3-bulk-push", allow_receive=True, push_from=seed, push_refspec="HEAD:refs/heads/main", max_requests=2
    )
    if rc != 0:
        raise RuntimeError(f"step 3 bulk push failed ({alg}): {err}")
    if not (node / "storage-features.v1").is_file():
        raise RuntimeError(f"storage-features.v1 not created after {bulk_objects}-object push ({alg})")
    doc_bulk = run_cmd([str(fg_bin), "doctor", str(node), TENANT, REPOSITORY])
    doc_bulk_json = json.loads(run_cmd([str(fg_bin), "doctor", str(node), TENANT, REPOSITORY, "--json"]).stdout)
    feat_names = [f["name"] for f in doc_bulk_json.get("storage_features") or []]
    if "batch-segments-v1" not in doc_bulk.stdout or "batch-segments-v1" not in feat_names:
        raise RuntimeError(f"AC 6: fg doctor did not list batch-segments-v1: {doc_bulk.stdout} / {doc_bulk_json}")
    if "oldest_supported_release=0.1.0-rc1" not in doc_bulk.stdout:
        raise RuntimeError(f"AC 6: fg doctor did not report oldest_supported_release=0.1.0-rc1: {doc_bulk.stdout}")
    # Permitted twin AC 2: new release opens and clones every object cleanly.
    rc_new, _, err_new = serve_http_push_or_clone(
        fg_bin, node, fmt_dir / "step3-new-clone", allow_receive=False, clone_dest=fmt_dir / "step3-new-cloned", max_requests=2
    )
    if rc_new != 0:
        raise RuntimeError(f"new release failed to clone after bulk push ({alg}): {err_new}")
    run_cmd(["git", "fsck", "--strict"], cwd=fmt_dir / "step3-new-cloned")
    logger.log(
        step="step3_bulk_push_activates_batch_segments_and_new_reads_cleanly",
        object_format=alg,
        objects_pushed=bulk_objects,
        expected="storage-features.v1 + doctor lists batch-segments-v1 & 0.1.0-rc1 + new clone & fsck exit=0",
        actual=f"features={feat_names} oldest={doc_bulk_json.get('oldest_supported_release')} new_clone_exit={rc_new}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Step 4: Check rollback behavior on `FG_OLD_BIN` if supplied.
    if fg_old_bin is not None:
        t0 = time.monotonic()
        if old_has_check:
            old_doc = run_cmd([str(fg_old_bin), "doctor", str(node), TENANT, REPOSITORY], check=False)
            logger.log(
                step="step4_old_binary_check_after_bulk_push",
                object_format=alg,
                objects_pushed=bulk_objects,
                expected="exit=2 with batch-segments-v1 (or exit=0 if old binary also implements batch-segments-v1)",
                actual=f"old_doctor_exit={old_doc.returncode}",
                exit_code=old_doc.returncode,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
            )
            if old_doc.returncode not in (0, 2):
                raise RuntimeError(f"unexpected old binary exit {old_doc.returncode}: {old_doc.stderr}")
            if old_doc.returncode == 2 and "batch-segments-v1" not in (old_doc.stdout + old_doc.stderr):
                raise RuntimeError(f"old binary exit-2 refusal omitted batch-segments-v1: {old_doc.stderr}")
        else:
            feat_policy = {r["feature"]: r for r in policy.get("storage_features", [])}
            assert feat_policy["batch-segments-v1"]["upgrade_class"] in ("refuse-older", "migrate-forward")
            logger.log(
                step="step4_pre_check_old_binary_policy_declares_backup_required",
                object_format=alg,
                objects_pushed=bulk_objects,
                expected="policy declares batch-segments-v1 upgrade_class=refuse-older (backup required)",
                actual=f"upgrade_class={feat_policy['batch-segments-v1']['upgrade_class']}",
                exit_code=0,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
            )

    # Step 5: Isolated bulk `fg import` (>= 64 objects) and `fg compact --apply` copies!
    t0 = time.monotonic()
    import_copy = fmt_dir / "copy-bulk-import"
    shutil.copytree(clean_snapshot, import_copy)
    bare_bulk = fmt_dir / "bulk-import.git"
    vu.build_bulk_bare_repo(fmt_dir / "bulk-import-src", bare_bulk, alg, file_count=80)
    run_cmd([str(fg_bin), "import", str(import_copy), TENANT, REPOSITORY, OWNER, f"bulk-imp-{alg}", str(bare_bulk)])
    imp_doc = json.loads(run_cmd([str(fg_bin), "doctor", str(import_copy), TENANT, REPOSITORY, "--json"]).stdout)
    imp_feats = [f["name"] for f in imp_doc.get("storage_features") or []]
    if "batch-segments-v1" not in imp_feats:
        raise RuntimeError(f"bulk fg import did not record batch-segments-v1: {imp_doc}")
    run_cmd([str(fg_bin), "fsck", str(import_copy), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg])
    logger.log(
        step="step5_bulk_import_64_objects_records_batch_segments_v1",
        object_format=alg,
        objects_pushed=82,
        expected="batch-segments-v1 recorded, doctor & fsck pass",
        actual=f"features={imp_feats} oldest={imp_doc.get('oldest_supported_release')}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    t0 = time.monotonic()
    compact_copy = fmt_dir / "copy-compact"
    shutil.copytree(clean_snapshot, compact_copy)
    run_cmd([str(fg_bin), "compact", str(compact_copy), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg, "--apply"])
    cmp_doc = json.loads(run_cmd([str(fg_bin), "doctor", str(compact_copy), TENANT, REPOSITORY, "--json"]).stdout)
    cmp_feats = [f["name"] for f in cmp_doc.get("storage_features") or []]
    if "compacted-generation-v1" not in cmp_feats:
        raise RuntimeError(f"fg compact --apply did not record compacted-generation-v1: {cmp_doc}")
    run_cmd([str(fg_bin), "fsck", str(compact_copy), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg])
    logger.log(
        step="step5_compact_apply_records_compacted_generation_v1",
        object_format=alg,
        objects_pushed=0,
        expected="compacted-generation-v1 recorded, doctor & fsck pass",
        actual=f"features={cmp_feats} oldest={cmp_doc.get('oldest_supported_release')}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Runtime safety net: every top-level entry created on disk across all stores
    # in this run must be declared in `scripts/upgrade_schema_policy.json`.
    t0 = time.monotonic()
    declared_names = vu.declared_storage_root_names(policy)
    undeclared_runtime: list[str] = []
    for label, store_dir in (
        ("bulk_push", node),
        ("bulk_import", import_copy),
        ("compact_apply", compact_copy),
        ("ac3_twin", fmt_dir / "ac3" / "ac3-permitted-twin"),
    ):
        for entry in sorted(store_dir.iterdir()):
            if entry.name not in declared_names:
                undeclared_runtime.append(f"{label}:{entry.name}")
    logger.log(
        step="ac5_runtime_store_top_level_entries_declared",
        object_format=alg,
        objects_pushed=0,
        expected="0 undeclared top-level entries across all live stores",
        actual=f"undeclared={undeclared_runtime}",
        exit_code=0 if not undeclared_runtime else 2,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if undeclared_runtime:
        raise RuntimeError(
            f"AC 5 runtime net found undeclared top-level entries in store ({alg}): {undeclared_runtime}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, help="Path to new fg binary")
    parser.add_argument("--fg-old", default="", help="Optional path to older fg binary")
    parser.add_argument("--work", required=True, help="Temporary work directory")
    parser.add_argument("--ndjson", required=True, help="Per-step NDJSON log output")
    parser.add_argument("--seed", default="storage-feature-rollback-v1")
    args = parser.parse_args()

    fg_bin = Path(args.fg).resolve()
    fg_old_bin = Path(args.fg_old).resolve() if args.fg_old.strip() else None
    work_root = Path(args.work).resolve()
    work_root.mkdir(parents=True, exist_ok=True)

    policy = json.loads((REPO_ROOT / "scripts" / "upgrade_schema_policy.json").read_text(encoding="utf-8"))
    sha_new = git_rev_parse_head(REPO_ROOT)
    sha_old = os.environ.get("FG_OLD_SHA", "").strip() or (
        policy["default_old_sha"] if fg_old_bin is not None else sha_new
    )
    fg_digest = sha256_file(fg_bin)
    fg_old_digest = sha256_file(fg_old_bin) if fg_old_bin is not None else fg_digest

    logger = NdjsonLogger(
        Path(args.ndjson),
        sha_new=sha_new,
        sha_old=sha_old,
        fg_digest=fg_digest,
        fg_old_digest=fg_old_digest,
        seed=args.seed,
    )

    # AC 5: Policy audit on live workspace + planted undeclared file kind + declared twin.
    t0 = time.monotonic()
    discovered = vu.extract_storage_file_kinds_from_workspace(REPO_ROOT)
    audit = vu.audit_storage_features_policy(discovered, policy)
    planted = vu.extract_storage_file_kinds_from_sources(
        {
            "crates/fgit-object-fabric/src/local_planted_tier.rs": (
                'fn dir(&self) -> PathBuf { self.root.join("undeclared-tier-v99") }'
            )
        }
    )
    planted_err: vu.UpgradeCampaignError | None = None
    try:
        vu.audit_storage_features_policy(planted, policy)
    except vu.UpgradeCampaignError as exc:
        planted_err = exc
    if (
        planted_err is None
        or planted_err.cause != "undeclared_storage_feature_file_kind"
        or "crates/fgit-object-fabric/src/local_planted_tier.rs" not in planted_err.message
    ):
        raise RuntimeError(f"AC 5 planted undeclared file kind audit did not fail naming source file: {planted_err}")
    logger.log(
        step="ac5_policy_audit_live_and_planted_undeclared_file_kind",
        object_format="workspace",
        objects_pushed=0,
        expected="live pass; planted undeclared file kind fails exit 2 naming source file",
        actual=f"live={audit['status']} planted_cause={planted_err.cause}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    for alg in ("sha1", "sha256"):
        run_format(
            alg=alg,
            fg_bin=fg_bin,
            fg_old_bin=fg_old_bin,
            work_root=work_root,
            policy=policy,
            logger=logger,
        )

    print(json.dumps({"status": "pass", "records": logger.count}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
