#!/usr/bin/env python3
"""Live E2E harness for frankengit-doctor-damaged-store-00ziy.

Exercises all seven acceptance criteria across SHA-1 and SHA-256:
  1. >= 20 damaged copies per format: `fg doctor` exit code agrees with whether
     stock `git clone` works; a copy that cannot be cloned never exits 0.
  2. Permitted twins: healthy store, new empty store, and post-`kill -9` store
     all exit 0.
  3. Planted unreadable body behind a readable head is reported by kind,
     impact, and next step.
  4. `--json` carries the same finding with a stable code and preserves
     existing fields.
  5. 10,000-ref store completes under 2 seconds (or prints the hit bound).
  6. Default `fg doctor` changes nothing on disk (byte-for-byte verified).
  7. One NDJSON record per step with SHA, fg digest, object format, input,
     expected, actual, exit code, elapsed_ms; zero secrets or repository IDs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_ID = "33333333333333333333333333333333"
BEARER_TOKEN = "d" * 64
GIT_ENV_BASE = {
    "GIT_AUTHOR_NAME": "Doctor E2E",
    "GIT_AUTHOR_EMAIL": "doctor@example.test",
    "GIT_COMMITTER_NAME": "Doctor E2E",
    "GIT_COMMITTER_EMAIL": "doctor@example.test",
    "GIT_TERMINAL_PROMPT": "0",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_head_sha(repo_root: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def snapshot_tree(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in filenames:
            full = base / name
            rel = str(full.relative_to(root))
            snap[rel] = (full.stat().st_size, sha256_file(full))
    return snap


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def sanitize(text: str, forbidden: tuple[str, ...]) -> str:
    out = text
    for item in forbidden:
        if item:
            out = out.replace(item, "[REDACTED_ID]")
    return out


class NdjsonLogger:
    def __init__(self, path: Path, git_sha: str, fg_digest: str, forbidden: tuple[str, ...]):
        self.path = path
        self.git_sha = git_sha
        self.fg_digest = fg_digest
        self.forbidden = forbidden
        self.records: list[dict[str, object]] = []
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        *,
        object_format: str,
        step_input: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "git_sha": self.git_sha,
            "fg_digest": self.fg_digest,
            "object_format": object_format,
            "input": sanitize(step_input, self.forbidden),
            "expected": sanitize(expected, self.forbidden),
            "actual": sanitize(actual, self.forbidden),
            "exit_code": int(exit_code),
            "elapsed_ms": int(elapsed_ms),
        }
        self.records.append(rec)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
    stdin_data: str | None = None,
) -> tuple[int, str, str, int]:
    merged_env = os.environ.copy()
    merged_env.update(GIT_ENV_BASE)
    if env:
        merged_env.update(env)
    start = time.monotonic()
    res = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return res.returncode, res.stdout, res.stderr, elapsed_ms


def auth_git_env() -> dict[str, str]:
    return {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {BEARER_TOKEN}",
    }


def start_http_server(
    fg_bin: Path,
    storage_root: Path,
    work_dir: Path,
    *,
    allow_push: bool = False,
) -> tuple[subprocess.Popen[str], Path, Path, str]:
    work_dir.mkdir(parents=True, exist_ok=True)
    token_file = work_dir / "token.txt"
    token_file.write_text(f"{BEARER_TOKEN}\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    stop_file = work_dir / "stop.flag"
    if stop_file.exists():
        stop_file.unlink()
    stderr_log = work_dir / "serve_http.stderr"
    cmd = [
        str(fg_bin),
        "serve-http",
        str(storage_root),
        TENANT_ID,
        REPO_ID,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        str(token_file),
        "--principal",
        PRINCIPAL_ID,
        "--continuous",
        "--stop-file",
        str(stop_file),
    ]
    if allow_push:
        cmd.append("--allow-receive")
    stderr_fh = stderr_log.open("wb")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
        start_new_session=True,
    )
    stderr_fh.close()
    assert proc.stdout is not None
    url = ""
    ready = proc.stdout.readline()
    if ready:
        ready_s = ready.strip()
        if ready_s.startswith("{"):
            try:
                url = str(json.loads(ready_s).get("url", ""))
            except json.JSONDecodeError:
                url = ""
        if not url:
            m = re.search(r"(https?://\S+)", ready_s)
            if m:
                url = m.group(1)
    return proc, stop_file, stderr_log, url


def stop_server(proc: subprocess.Popen[str], stop_file: Path, *, sigkill: bool = False) -> None:
    if proc.poll() is None:
        if sigkill:
            proc.send_signal(signal.SIGKILL)
        else:
            try:
                stop_file.write_text("stop\n", encoding="utf-8")
            except OSError:
                proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def test_clone_store(fg_bin: Path, git_bin: Path, storage_root: Path, work_dir: Path) -> tuple[bool, int, str]:
    proc, stop_file, stderr_log, url = start_http_server(
        fg_bin, storage_root, work_dir / "srv", allow_push=False
    )
    try:
        if not url:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            rc = proc.poll()
            err = stderr_log.read_text(encoding="utf-8", errors="replace")[:200] if stderr_log.exists() else ""
            return False, rc if rc is not None else 1, f"server_refused_start:{err}"
        clone_dst = work_dir / "cloned"
        if clone_dst.exists():
            shutil.rmtree(clone_dst)
        rc, _out, err, _ms = run_cmd(
            [str(git_bin), "clone", url, str(clone_dst)],
            env=auth_git_env(),
            timeout=60,
        )
        return rc == 0, rc, err.strip()[:200]
    finally:
        stop_server(proc, stop_file, sigkill=False)


def init_and_populate_store(
    fg_bin: Path,
    git_bin: Path,
    work_dir: Path,
    fmt: str,
) -> tuple[Path, Path]:
    store = work_dir / f"populated-{fmt}"
    store.mkdir(parents=True, exist_ok=True)
    rc, out, err, _ = run_cmd([str(fg_bin), "init", str(store), TENANT_ID, REPO_ID, fmt])
    if rc != 0:
        raise RuntimeError(f"fg init failed ({fmt}): {out} {err}")

    seed = work_dir / f"seed-{fmt}"
    seed.mkdir(parents=True, exist_ok=True)
    rc, _, err, _ = run_cmd(
        [str(git_bin), "init", f"--object-format={fmt}", "-b", "main", str(seed)]
    )
    if rc != 0:
        raise RuntimeError(f"git init failed ({fmt}): {err}")

    proc, stop_file, stderr_log, url = start_http_server(
        fg_bin, store, work_dir / f"seed-srv-{fmt}", allow_push=True
    )
    try:
        if not url:
            err_txt = stderr_log.read_text(encoding="utf-8", errors="replace") if stderr_log.exists() else ""
            raise RuntimeError(f"fg serve-http failed to start for seed ({fmt}): {err_txt}")
        for idx in range(1, 5):
            (seed / f"file_{idx}.txt").write_text(f"payload {fmt} commit {idx}\n", encoding="utf-8")
            run_cmd([str(git_bin), "-C", str(seed), "add", "."])
            rc, _, err, _ = run_cmd(
                [str(git_bin), "-C", str(seed), "commit", "-m", f"commit {idx}"]
            )
            if rc != 0:
                raise RuntimeError(f"git commit {idx} failed ({fmt}): {err}")
            rc, _, err, _ = run_cmd(
                [str(git_bin), "-C", str(seed), "push", url, "main"],
                env=auth_git_env(),
            )
            if rc != 0:
                raise RuntimeError(f"git push {idx} failed ({fmt}): {err}")
    finally:
        stop_server(proc, stop_file, sigkill=False)

    return store, seed


def delete_body_row_by_prefix(db_path: Path, prefix: bytes) -> bool:
    """Deletes the matching immutable body row while keeping head_slot intact."""
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT body_key FROM fgit_immutable_body WHERE substr(body_key, 1, ?) = ?",
            (len(prefix), prefix),
        ).fetchall()
        if not rows:
            conn.close()
            return False
        # Delete the newest/all matching rows for this prefix so the head points to a missing body.
        cur.execute(
            "DELETE FROM fgit_immutable_body WHERE substr(body_key, 1, ?) = ?",
            (len(prefix), prefix),
        )
        conn.commit()
        conn.close()
        return True
    except sqlite3.Error:
        return False


def corrupt_body_row_by_prefix(db_path: Path, prefix: bytes) -> bool:
    """Flips the last payload byte of the matching immutable body row."""
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT body_key, body_bytes FROM fgit_immutable_body WHERE substr(body_key, 1, ?) = ?",
            (len(prefix), prefix),
        ).fetchall()
        if not rows:
            conn.close()
            return False
        for key, body in rows:
            if not body:
                continue
            mutated = bytearray(body)
            mutated[-1] ^= 0xFF
            cur.execute(
                "UPDATE fgit_immutable_body SET body_bytes = ? WHERE body_key = ?",
                (bytes(mutated), key),
            )
        conn.commit()
        conn.close()
        return True
    except sqlite3.Error:
        return False


def make_damaged_copy(source: Path, dest: Path, variant: int) -> str:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    db_path = dest / "authority.fsqlite"
    data = bytearray(db_path.read_bytes())
    size = len(data)
    page_size = 4096

    if variant == 1:
        db_path.write_bytes(b"")
        return "truncate_0_bytes"
    if variant == 2:
        db_path.write_bytes(bytes(data[:64]))
        return "truncate_64_bytes"
    if variant == 3:
        db_path.write_bytes(bytes(data[:100]))
        return "truncate_100_bytes"
    if variant == 4:
        db_path.write_bytes(bytes(data[: max(1024, size // 4)]))
        return "truncate_quarter"
    if variant == 5:
        db_path.write_bytes(bytes(data[: max(2048, size // 2)]))
        return "truncate_half"
    if variant == 6:
        db_path.write_bytes(bytes(data[: max(4096, (size * 3) // 4)]))
        return "truncate_three_quarters"
    if variant == 7:
        data[:16] = b"CORRUPT_HEADER!!"
        db_path.write_bytes(bytes(data))
        return "corrupt_sqlite_magic"
    if variant == 8:
        data[:page_size] = b"\x00" * min(page_size, size)
        db_path.write_bytes(bytes(data))
        return "zero_page_1"
    if variant == 9:
        start = min(page_size, max(0, size - 512))
        end = min(size, start + page_size)
        data[start:end] = b"\x00" * (end - start)
        db_path.write_bytes(bytes(data))
        return "zero_page_2"
    if variant == 10:
        start = min(page_size * 2, max(0, size - 512))
        end = min(size, start + page_size)
        data[start:end] = b"\xff" * (end - start)
        db_path.write_bytes(bytes(data))
        return "fill_page_3_ff"
    if variant == 11:
        start = max(0, size - page_size)
        data[start:size] = b"\x00" * (size - start)
        db_path.write_bytes(bytes(data))
        return "zero_last_page"
    if variant == 12:
        ok = delete_body_row_by_prefix(db_path, b"frankengit/admission/ref-state/v1/")
        if not ok:
            data[size // 2 : min(size, size // 2 + 512)] = b"\xaa" * min(512, size - size // 2)
            db_path.write_bytes(bytes(data))
        return "delete_ref_state_body_behind_head"
    if variant == 13:
        ok = corrupt_body_row_by_prefix(db_path, b"frankengit/admission/ref-state/v1/")
        if not ok:
            data[size // 3 : min(size, size // 3 + 512)] = b"\x55" * min(512, size - size // 3)
            db_path.write_bytes(bytes(data))
        return "corrupt_ref_state_body_behind_head"
    if variant == 14:
        ok = delete_body_row_by_prefix(db_path, b"frankengit/admission/object-closure/v1/")
        if not ok:
            data[size // 3 : min(size, size // 3 + 256)] = b"\x77" * min(256, size - size // 3)
            db_path.write_bytes(bytes(data))
        return "delete_object_closure_body_behind_head"
    if variant == 15:
        ok = corrupt_body_row_by_prefix(db_path, b"frankengit/admission/object-closure/v1/")
        if not ok:
            data[size // 4 : min(size, size // 4 + 256)] = b"\x99" * min(256, size - size // 4)
            db_path.write_bytes(bytes(data))
        return "corrupt_object_closure_body_behind_head"
    if variant == 16:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("DELETE FROM fgit_immutable_body")
            conn.commit()
            conn.close()
        except sqlite3.Error:
            data[page_size : min(size, page_size * 2)] = b"\xde" * min(page_size, max(0, size - page_size))
            db_path.write_bytes(bytes(data))
        return "delete_all_immutable_bodies_keep_head"
    if variant == 17:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("DELETE FROM fgit_version_issuance")
            conn.commit()
            conn.close()
        except sqlite3.Error:
            data[:256] = b"\xee" * min(256, size)
            db_path.write_bytes(bytes(data))
        return "delete_version_issuance_ledger"
    if variant == 18:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("UPDATE fgit_store_identity SET schema_version = 99")
            conn.commit()
            conn.close()
        except sqlite3.Error:
            data[16:32] = b"\x00" * 16
            db_path.write_bytes(bytes(data))
        return "corrupt_schema_version"
    if variant == 19:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("DELETE FROM fgit_head_slot")
            conn.commit()
            conn.close()
        except sqlite3.Error:
            db_path.write_bytes(bytes(data[:512]))
        return "delete_head_slot"
    # variant == 20: corrupt B-tree page header bytes across interior pages.
    for pos in range(page_size, size, page_size):
        data[pos] = 0xFF
    db_path.write_bytes(bytes(data))
    return "corrupt_all_nonroot_page_type_bytes"


def run_format_suite(
    fmt: str,
    fg_bin: Path,
    git_bin: Path,
    work_root: Path,
    logger: NdjsonLogger,
) -> dict[str, object]:
    fmt_work = work_root / fmt
    fmt_work.mkdir(parents=True, exist_ok=True)
    populated, seed = init_and_populate_store(fg_bin, git_bin, fmt_work, fmt)

    # AC 2a + AC 6: Healthy store exits 0 and changes zero bytes on disk.
    snap_before = snapshot_tree(populated)
    rc_h, out_h, err_h, ms_h = run_cmd([str(fg_bin), "doctor", str(populated), TENANT_ID, REPO_ID])
    rc_hj, out_hj, err_hj, ms_hj = run_cmd(
        [str(fg_bin), "doctor", str(populated), TENANT_ID, REPO_ID, "--json"]
    )
    snap_after = snapshot_tree(populated)
    if rc_h != 0 or rc_hj != 0:
        raise AssertionError(f"healthy store failed doctor ({fmt}): human={rc_h} {out_h} {err_h}, json={rc_hj} {out_hj} {err_hj}")
    if snap_before != snap_after:
        raise AssertionError(f"default doctor mutated files on healthy store ({fmt})")
    healthy_json = json.loads(out_hj)
    if healthy_json.get("overall_status") != "ok" or healthy_json.get("auto_repaired") is not False:
        raise AssertionError(f"unexpected healthy JSON ({fmt}): {out_hj}")
    logger.log(
        object_format=fmt,
        step_input="permitted_twin_healthy_store",
        expected="exit=0,disk_unchanged=true",
        actual=f"human_rc={rc_h},json_rc={rc_hj},disk_unchanged={snap_before == snap_after}",
        exit_code=rc_h,
        elapsed_ms=ms_h + ms_hj,
    )

    # AC 2b + AC 6: New empty store exits 0 and changes zero bytes on disk.
    empty_store = fmt_work / "empty-store"
    empty_store.mkdir(parents=True, exist_ok=True)
    rc, _, err, _ = run_cmd([str(fg_bin), "init", str(empty_store), TENANT_ID, REPO_ID, fmt])
    if rc != 0:
        raise RuntimeError(f"init empty store failed ({fmt}): {err}")
    empty_before = snapshot_tree(empty_store)
    rc_e, out_e, err_e, ms_e = run_cmd([str(fg_bin), "doctor", str(empty_store), TENANT_ID, REPO_ID])
    empty_after = snapshot_tree(empty_store)
    if rc_e != 0 or empty_before != empty_after:
        raise AssertionError(f"empty store failed doctor or mutated disk ({fmt}): rc={rc_e} {out_e} {err_e}")
    logger.log(
        object_format=fmt,
        step_input="permitted_twin_empty_store",
        expected="exit=0,disk_unchanged=true",
        actual=f"rc={rc_e},disk_unchanged={empty_before == empty_after}",
        exit_code=rc_e,
        elapsed_ms=ms_e,
    )

    # AC 2c + AC 6: Post-SIGKILL store exits 0 and changes zero bytes on disk.
    sigkill_store = fmt_work / "sigkill-store"
    shutil.copytree(populated, sigkill_store)
    proc, stop_file, stderr_log, url = start_http_server(
        fg_bin, sigkill_store, fmt_work / "sigkill-srv", allow_push=True
    )
    try:
        if not url:
            err_txt = stderr_log.read_text(encoding="utf-8", errors="replace") if stderr_log.exists() else ""
            raise RuntimeError(f"sigkill server failed to start ({fmt}): {err_txt}")
        (seed / "after_kill_test.txt").write_text(f"sigkill payload {fmt}\n", encoding="utf-8")
        run_cmd([str(git_bin), "-C", str(seed), "add", "."])
        run_cmd([str(git_bin), "-C", str(seed), "commit", "-m", "before sigkill"])
        rc_p, _, err_p, _ = run_cmd(
            [str(git_bin), "-C", str(seed), "push", url, "main"],
            env=auth_git_env(),
        )
        if rc_p != 0:
            raise RuntimeError(f"push before sigkill failed ({fmt}): {err_p}")
    finally:
        stop_server(proc, stop_file, sigkill=True)
    kill_before = snapshot_tree(sigkill_store)
    rc_k, out_k, err_k, ms_k = run_cmd(
        [str(fg_bin), "doctor", str(sigkill_store), TENANT_ID, REPO_ID]
    )
    kill_after = snapshot_tree(sigkill_store)
    if rc_k != 0:
        raise AssertionError(f"post-kill-9 store failed doctor ({fmt}): rc={rc_k} {out_k} {err_k}")
    if kill_before != kill_after:
        raise AssertionError(f"doctor mutated files on post-kill-9 store ({fmt})")
    logger.log(
        object_format=fmt,
        step_input="permitted_twin_post_sigkill",
        expected="exit=0,disk_unchanged=true",
        actual=f"rc={rc_k},disk_unchanged={kill_before == kill_after}",
        exit_code=rc_k,
        elapsed_ms=ms_k,
    )

    # AC 3 & AC 4: Planted unreadable ref_state body behind readable head.
    planted = fmt_work / "planted-ref-state"
    make_damaged_copy(populated, planted, 12)
    planted_before = snapshot_tree(planted)
    rc_ph, out_ph, err_ph, ms_ph = run_cmd([str(fg_bin), "doctor", str(planted), TENANT_ID, REPO_ID])
    rc_pj, out_pj, err_pj, ms_pj = run_cmd(
        [str(fg_bin), "doctor", str(planted), TENANT_ID, REPO_ID, "--json"]
    )
    planted_after = snapshot_tree(planted)
    if rc_ph == 0 or rc_pj == 0:
        raise AssertionError(f"planted unreadable ref_state exited 0 ({fmt}): {out_ph} {out_pj}")
    if planted_before != planted_after:
        raise AssertionError(f"doctor mutated planted damaged store ({fmt})")
    if "FG_DOCTOR_REF_STATE_UNREADABLE" not in out_ph or "affects:" not in out_ph or "next_step:" not in out_ph:
        raise AssertionError(f"human output missing kind/affects/next_step ({fmt}): {out_ph} {err_ph}")
    pj = json.loads(out_pj)
    if (
        pj.get("schema") != "frankengit.repo-doctor.v1"
        or pj.get("overall_status") != "failed"
        or pj.get("code") != "FG_DOCTOR_REF_STATE_UNREADABLE"
        or pj.get("auto_repaired") is not False
        or pj.get("generation") is None
        or pj.get("object_format") != fmt
    ):
        raise AssertionError(f"planted JSON failed AC 4 checks ({fmt}): {out_pj}")
    logger.log(
        object_format=fmt,
        step_input="planted_unreadable_ref_state_behind_head",
        expected="exit=1,code=FG_DOCTOR_REF_STATE_UNREADABLE,disk_unchanged=true",
        actual=f"human_rc={rc_ph},json_rc={rc_pj},code={pj.get('code')}",
        exit_code=rc_pj,
        elapsed_ms=ms_ph + ms_pj,
    )

    # AC 1: 20 damaged copies per format — doctor exit code agrees with stock git clone.
    damaged_agreed = 0
    damaged_false_ok = 0
    for variant in range(1, 21):
        copy_dir = fmt_work / f"damaged-{variant:02d}"
        label = make_damaged_copy(populated, copy_dir, variant)
        copy_before = snapshot_tree(copy_dir)
        doc_rc, doc_out, doc_err, doc_ms = run_cmd(
            [str(fg_bin), "doctor", str(copy_dir), TENANT_ID, REPO_ID]
        )
        docj_rc, _docj_out, _docj_err, _ = run_cmd(
            [str(fg_bin), "doctor", str(copy_dir), TENANT_ID, REPO_ID, "--json"]
        )
        copy_after = snapshot_tree(copy_dir)
        if copy_before != copy_after:
            raise AssertionError(f"doctor mutated damaged copy {variant} ({label}, {fmt})")
        if (doc_rc == 0) != (docj_rc == 0):
            raise AssertionError(f"human vs json exit mismatch on {label} ({fmt}): {doc_rc} vs {docj_rc}")

        clone_copy = fmt_work / f"damaged-clone-{variant:02d}"
        if clone_copy.exists():
            shutil.rmtree(clone_copy)
        shutil.copytree(copy_dir, clone_copy)
        clone_ok, clone_rc, clone_note = test_clone_store(
            fg_bin, git_bin, clone_copy, fmt_work / f"clone-work-{variant:02d}"
        )
        doc_ok = doc_rc == 0
        if not clone_ok and doc_ok:
            damaged_false_ok += 1
        if doc_ok == clone_ok:
            damaged_agreed += 1
        logger.log(
            object_format=fmt,
            step_input=f"damaged_copy_{variant:02d}_{label}",
            expected="doctor_ok==clone_ok and never(not clone_ok and doctor_ok)",
            actual=f"doctor_rc={doc_rc},clone_ok={clone_ok},clone_rc={clone_rc}",
            exit_code=doc_rc,
            elapsed_ms=doc_ms,
        )
        if not clone_ok and doc_ok:
            raise AssertionError(
                f"AC 1 VIOLATION ({fmt} {label}): clone failed ({clone_note}) but doctor exited 0: {doc_out} {doc_err}"
            )
        if doc_ok != clone_ok:
            raise AssertionError(
                f"AC 1 disagreement ({fmt} {label}): doctor_ok={doc_ok} != clone_ok={clone_ok}"
            )

    # AC 5: 10,000-ref store timing (< 2000ms or bound hit printed).
    tenk_store = fmt_work / "tenk-refs-store"
    tenk_store.mkdir(parents=True, exist_ok=True)
    rc, _, err, _ = run_cmd([str(fg_bin), "init", str(tenk_store), TENANT_ID, REPO_ID, fmt])
    if rc != 0:
        raise RuntimeError(f"init 10k store failed ({fmt}): {err}")

    tenk_seed = fmt_work / "tenk-seed"
    tenk_seed.mkdir(parents=True, exist_ok=True)
    run_cmd([str(git_bin), "init", f"--object-format={fmt}", "-b", "main", str(tenk_seed)])
    (tenk_seed / "README.md").write_text(f"10k ref test {fmt}\n", encoding="utf-8")
    run_cmd([str(git_bin), "-C", str(tenk_seed), "add", "."])
    run_cmd([str(git_bin), "-C", str(tenk_seed), "commit", "-m", "root"])
    rc, head_oid, _, _ = run_cmd([str(git_bin), "-C", str(tenk_seed), "rev-parse", "HEAD"])
    head_oid = head_oid.strip()
    if rc != 0 or not head_oid:
        raise RuntimeError(f"failed to resolve 10k seed HEAD ({fmt})")

    batch_lines = "".join(
        f"create refs/heads/bulk/b-{idx:05d} {head_oid}\n" for idx in range(10000)
    )
    rc, _, err, _ = run_cmd(
        [str(git_bin), "-C", str(tenk_seed), "update-ref", "--stdin"],
        stdin_data=batch_lines,
        timeout=120,
    )
    if rc != 0:
        raise RuntimeError(f"update-ref 10k failed ({fmt}): {err}")

    proc, stop_file, stderr_log, url = start_http_server(
        fg_bin, tenk_store, fmt_work / "tenk-srv", allow_push=True
    )
    try:
        if not url:
            err_txt = stderr_log.read_text(encoding="utf-8", errors="replace") if stderr_log.exists() else ""
            raise RuntimeError(f"10k server failed to start ({fmt}): {err_txt}")
        # Push in chunks of 2,500 refs so push stays well within receive command bounds.
        for start_idx in range(0, 10000, 2500):
            refs = [f"refs/heads/bulk/b-{i:05d}" for i in range(start_idx, start_idx + 2500)]
            rc, _, err, _ = run_cmd(
                [str(git_bin), "-C", str(tenk_seed), "push", url, *refs],
                env=auth_git_env(),
                timeout=180,
            )
            if rc != 0:
                raise RuntimeError(f"10k push chunk {start_idx} failed ({fmt}): {err}")
    finally:
        stop_server(proc, stop_file, sigkill=False)

    rc_10k, out_10k, err_10k, ms_10k = run_cmd(
        [str(fg_bin), "doctor", str(tenk_store), TENANT_ID, REPO_ID, "--json"]
    )
    if rc_10k != 0:
        raise AssertionError(f"10k-ref store failed doctor ({fmt}): {rc_10k} {out_10k} {err_10k}")
    j10k = json.loads(out_10k)
    ac10k = j10k.get("authority_checks", {})
    refs_total = int(ac10k.get("refs_total", 0))
    refs_bound_hit = bool(ac10k.get("refs_bound_hit", False))
    elapsed_inner_ms = int(ac10k.get("elapsed_ms", ms_10k))
    if refs_total < 10000:
        raise AssertionError(f"expected >= 10000 refs in 10k store ({fmt}), got {refs_total}")
    if elapsed_inner_ms >= 2000 and not refs_bound_hit:
        raise AssertionError(
            f"AC 5 timing exceeded 2000ms without hitting bound ({fmt}): inner={elapsed_inner_ms}ms wall={ms_10k}ms"
        )
    logger.log(
        object_format=fmt,
        step_input="ten_thousand_refs_timing",
        expected="exit=0 and (elapsed_ms<2000 or refs_bound_hit=true)",
        actual=f"refs_total={refs_total},inner_ms={elapsed_inner_ms},wall_ms={ms_10k},bound_hit={refs_bound_hit}",
        exit_code=rc_10k,
        elapsed_ms=ms_10k,
    )

    return {
        "object_format": fmt,
        "damaged_copies_tested": 20,
        "damaged_copies_agreed": damaged_agreed,
        "damaged_false_ok": damaged_false_ok,
        "tenk_refs_total": refs_total,
        "tenk_inner_ms": elapsed_inner_ms,
        "tenk_wall_ms": ms_10k,
        "tenk_bound_hit": refs_bound_hit,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    fg_bin = Path(args.fg)
    git_bin = Path(args.git_oracle)
    work_root = Path(args.work)
    summary_path = Path(args.summary)
    ndjson_path = Path(args.ndjson)
    if ndjson_path.exists():
        ndjson_path.unlink()

    repo_root = Path(__file__).resolve().parents[3]
    git_sha = git_head_sha(repo_root)
    fg_digest = sha256_file(fg_bin)
    forbidden = (TENANT_ID, REPO_ID, PRINCIPAL_ID, BEARER_TOKEN, "fg_pat_", "fg_setup_")
    logger = NdjsonLogger(ndjson_path, git_sha, fg_digest, forbidden)

    results = {}
    for fmt in ("sha1", "sha256"):
        results[fmt] = run_format_suite(fmt, fg_bin, git_bin, work_root, logger)

    # AC 7 self-audit: verify no secret or repository/tenant ID leaked into NDJSON.
    ndjson_text = ndjson_path.read_text(encoding="utf-8")
    for leak in forbidden:
        if leak in ndjson_text:
            raise AssertionError(f"AC 7 VIOLATION: forbidden token leaked into NDJSON log")

    summary = {
        "bead": "frankengit-doctor-damaged-store-00ziy",
        "git_sha": git_sha,
        "fg_digest": fg_digest,
        "formats": results,
        "records": len(logger.records),
        "passed": True,
    }
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
