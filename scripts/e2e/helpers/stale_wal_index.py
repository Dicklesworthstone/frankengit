#!/usr/bin/env python3
"""Live dual-hash E2E verifier for frankengit-stale-wal-index-owayu.

Covers all 10 acceptance criteria against the real `fg` binary and pinned stock
Git over HTTP in both SHA-1 and SHA-256:
  - AC 1 & AC 2: 8-row stale/empty/torn `-shm` / `-wal-cert` / `-wal-cert-head`
    crash matrix (plus optional negative control on `--before-fg`).
  - AC 3: Permitted twin — 50x concurrent `fg doctor` and `fg refs` alongside a
    live `fg serve-http`, asserting zero stale views and clean subsequent push.
  - AC 4: Two simultaneous post-crash openers both observe the newest commit.
  - AC 5: Post-recovery push succeeds and preserves all earlier commits.
  - AC 6: `fg authority-backup export` + `restore` of a crashed stale-`-shm`
    store produces the newest commit.
  - AC 7: Startup latency after crash with a >= 1,000-page WAL (before & after).
  - AC 8: Per-step NDJSON logging with sha, fg_digest, object_format, input,
    expected, actual, exit_code, elapsed_ms and zero secret/repo/tenant leaks.
  - AC 9: First write (`git push`) after stale-`-shm` crash with NO prior read
    lands cleanly on top of the newest commit.
  - AC 10: Matrix also runs on (a) a header-only WAL (32 bytes) and (b) a
    checkpoint-reset-then-grown WAL where old frames physically follow new ones.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import statistics
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_ID = "33333333333333333333333333333333"
BEARER_TOKEN = "b" * 64


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def git_env(home: Path, *, auth: bool = False) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "FrankenGit Test",
        "GIT_AUTHOR_EMAIL": "test@frankengit.invalid",
        "GIT_COMMITTER_NAME": "FrankenGit Test",
        "GIT_COMMITTER_EMAIL": "test@frankengit.invalid",
        "GIT_AUTHOR_DATE": "1734825600 +0000",
        "GIT_COMMITTER_DATE": "1734825600 +0000",
        "LC_ALL": "C",
    }
    if auth:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {BEARER_TOKEN}"
    return env


def start_server(
    fg_bin: Path,
    storage: Path,
    creds: Path,
    stop_file: Path,
    stderr_log: Path,
) -> tuple[subprocess.Popen[str], Any, str]:
    stderr_fh = stderr_log.open("wb")
    proc = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "127.0.0.1:0",
            "--trusted-local",
            "--token-file",
            str(creds),
            "--principal",
            PRINCIPAL_ID,
            "--allow-receive",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--combiner-window-mode",
            "static",
        ],
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
        start_new_session=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    if not ready:
        stderr_fh.close()
        raise RuntimeError(
            f"fg serve-http failed to start: {stderr_log.read_text(errors='replace')}"
        )
    if ready.startswith("{"):
        url = str(json.loads(ready)["url"])
    else:
        url = ready.split()[-1]
    return proc, stderr_fh, url


def stop_server(proc: subprocess.Popen[str], stderr_fh: Any, stop_file: Path) -> int:
    stop_file.write_text("stop\n", encoding="utf-8")
    try:
        rc = proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait(timeout=10)
    finally:
        stderr_fh.close()
    return rc


def init_and_seed(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str, label: str
) -> tuple[Path, Path, Path, Path, str]:
    storage = base / f"{label}_storage"
    home = base / f"{label}_home"
    worktree = base / f"{label}_work"
    home.mkdir(parents=True, exist_ok=True)
    worktree.mkdir(parents=True, exist_ok=True)

    r_init = run_cmd([str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt])
    if r_init.returncode != 0:
        raise RuntimeError(f"fg init failed ({fmt}/{label}): {r_init.stderr}")

    env0 = git_env(home, auth=False)
    for cmd in [
        [str(git_bin), "init", "--initial-branch=main", f"--object-format={fmt}"],
        [str(git_bin), "config", "user.name", "FrankenGit Test"],
        [str(git_bin), "config", "user.email", "test@frankengit.invalid"],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env0)
        if res.returncode != 0:
            raise RuntimeError(f"git init failed: {res.stderr}")
    (worktree / "README.md").write_text(f"seed {fmt} {label}\n", encoding="utf-8")
    for cmd in [
        [str(git_bin), "add", "README.md"],
        [str(git_bin), "commit", "-q", "-m", "initial seed"],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env0)
        if res.returncode != 0:
            raise RuntimeError(f"git commit failed: {res.stderr}")
    seed_oid = run_cmd(
        [str(git_bin), "rev-parse", "HEAD"], cwd=worktree, env=env0
    ).stdout.strip()

    r_imp = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_ID,
            f"seed-{fmt}-{label}",
            str(worktree),
        ]
    )
    if r_imp.returncode != 0:
        raise RuntimeError(f"fg import failed ({fmt}/{label}): {r_imp.stderr}")

    creds = base / f"{label}_token"
    creds.write_text(f"{BEARER_TOKEN}\n", encoding="utf-8")
    os.chmod(creds, 0o600)
    return storage, home, worktree, creds, seed_oid


def commit_and_push(
    git_bin: Path,
    worktree: Path,
    home: Path,
    url: str,
    filename: str,
    content: str,
    msg: str,
) -> tuple[str, subprocess.CompletedProcess[str]]:
    env0 = git_env(home, auth=False)
    env1 = git_env(home, auth=True)
    (worktree / filename).write_text(content, encoding="utf-8")
    for cmd in [
        [str(git_bin), "add", filename],
        [str(git_bin), "commit", "-q", "-m", msg],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env0)
        if res.returncode != 0:
            raise RuntimeError(f"git commit failed ({msg}): {res.stderr}")
    oid = run_cmd(
        [str(git_bin), "rev-parse", "HEAD"], cwd=worktree, env=env0
    ).stdout.strip()
    push_res = run_cmd(
        [str(git_bin), "push", url, "refs/heads/main:refs/heads/main"],
        cwd=worktree,
        env=env1,
    )
    return oid, push_res


def read_main_oid_via_refs(fg_bin: Path, storage: Path) -> tuple[int, str | None, str]:
    res = run_cmd([str(fg_bin), "at", str(storage), TENANT_ID, REPO_ID, "latest", "refs"])
    for line in res.stdout.splitlines():
        if "refs/heads/main -> " in line:
            oid = line.split("refs/heads/main -> ", 1)[1].strip().split()[0]
            return res.returncode, oid, ""
    return res.returncode, None, (res.stdout + " " + res.stderr).strip()[:200]


def read_main_oid_via_fg_refs(
    fg_bin: Path, storage: Path, fmt: str
) -> tuple[int, str | None, str]:
    res = run_cmd(
        [
            str(fg_bin),
            "refs",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "--trusted-local",
            "--object-format",
            fmt,
        ]
    )
    if res.returncode != 0:
        return res.returncode, None, (res.stdout + " " + res.stderr).strip()[:200]
    try:
        payload = json.loads(res.stdout)
        main_hex = b"refs/heads/main".hex()
        for entry in payload.get("references", []):
            if entry.get("reference_hex") == main_hex or entry.get("name") == "refs/heads/main":
                return 0, str(entry.get("tip") or entry.get("target") or entry.get("oid")), ""
        for entry in payload.get("refs", []):
            if entry.get("name") == "refs/heads/main":
                return 0, str(entry.get("target") or entry.get("oid")), ""
    except json.JSONDecodeError:
        for line in res.stdout.splitlines():
            if "refs/heads/main" in line:
                parts = line.replace("->", " ").split()
                for part in parts:
                    if len(part) in (40, 64) and all(c in "0123456789abcdef" for c in part):
                        return 0, part, ""
    return 0, None, res.stdout.strip()[:200]


def copy_if(src: Path, dst: Path, name: str) -> None:
    if (src / name).exists():
        shutil.copy2(src / name, dst / name)


def build_crash_matrix(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str, label: str
) -> dict[str, Any]:
    storage, home, worktree, creds, _seed = init_and_seed(
        fg_bin, git_bin, base, fmt, label
    )
    stop1 = base / f"{label}_stop1"
    stderr1 = base / f"{label}_stderr1.log"
    proc, fh, url = start_server(fg_bin, storage, creds, stop1, stderr1)
    try:
        before_oid, push0 = commit_and_push(
            git_bin, worktree, home, url, "data.txt", "before-6\n", "before-6"
        )
        if push0.returncode != 0:
            raise RuntimeError(f"seed push failed: {push0.stderr}")
        old_snap = base / f"{label}_old_snap"
        shutil.copytree(storage, old_snap)

        pushed_oids: list[str] = []
        for i in range(1, 7):
            oid, pres = commit_and_push(
                git_bin, worktree, home, url, "data.txt", f"push-{i}\n", f"push-{i}"
            )
            if pres.returncode != 0:
                raise RuntimeError(f"push {i} failed: {pres.stderr}")
            pushed_oids.append(oid)
        newest_oid = pushed_oids[-1]
        live_snap = base / f"{label}_live_snap"
        shutil.copytree(storage, live_snap)
    finally:
        stop_server(proc, fh, stop1)

    return {
        "storage": storage,
        "home": home,
        "worktree": worktree,
        "creds": creds,
        "old_snap": old_snap,
        "live_snap": live_snap,
        "before_oid": before_oid,
        "newest_oid": newest_oid,
        "pushed_oids": pushed_oids,
    }


def apply_matrix_cases(
    fg_bin: Path,
    base: Path,
    fmt: str,
    prefix: str,
    old_snap: Path,
    live_snap: Path,
    expected_oid: str,
) -> dict[str, dict[str, Any]]:
    cases = [
        ("control", lambda d: None),
        ("shm_stale", lambda d: copy_if(old_snap, d, "authority.fsqlite-shm")),
        ("shm_empty", lambda d: (d / "authority.fsqlite-shm").write_bytes(b"")),
        (
            "shm_torn_mid",
            lambda d: (d / "authority.fsqlite-shm").write_bytes(
                (d / "authority.fsqlite-shm").read_bytes()[:48]
                if (d / "authority.fsqlite-shm").exists()
                else b"\x00" * 48
            ),
        ),
        (
            "wal_cert_stale",
            lambda d: copy_if(old_snap, d, "authority.fsqlite-wal-cert"),
        ),
        (
            "wal_cert_empty",
            lambda d: (d / "authority.fsqlite-wal-cert").write_bytes(b""),
        ),
        (
            "wal_cert_head_stale",
            lambda d: copy_if(old_snap, d, "authority.fsqlite-wal-cert-head"),
        ),
        (
            "wal_cert_stale_and_shm_empty",
            lambda d: (
                copy_if(old_snap, d, "authority.fsqlite-wal-cert"),
                (d / "authority.fsqlite-shm").write_bytes(b""),
            ),
        ),
    ]
    results: dict[str, dict[str, Any]] = {}
    for name, mut in cases:
        cdir = base / f"{prefix}_{name}"
        shutil.copytree(live_snap, cdir)
        mut(cdir)
        # Drop any copied guard lock so each case starts fresh after simulated power cut.
        glock = cdir / "authority.fsqlite-shm-guard.lock"
        if glock.exists():
            glock.unlink()
        rc, oid, detail = read_main_oid_via_refs(fg_bin, cdir)
        doc = run_cmd([str(fg_bin), "doctor", str(cdir), TENANT_ID, REPO_ID])
        results[name] = {
            "refs_rc": rc,
            "opened_newest": oid == expected_oid,
            "doctor_rc_after": doc.returncode,
            "detail": detail if oid != expected_oid else "",
        }
    return results


def test_ac3_live_concurrent_readers(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str
) -> dict[str, Any]:
    storage, home, worktree, creds, _seed = init_and_seed(
        fg_bin, git_bin, base, fmt, f"ac3_{fmt}"
    )
    stop_file = base / f"ac3_{fmt}_stop"
    stderr_log = base / f"ac3_{fmt}_stderr.log"
    proc, fh, url = start_server(fg_bin, storage, creds, stop_file, stderr_log)
    try:
        oid1, p1 = commit_and_push(
            git_bin, worktree, home, url, "live.txt", "v1\n", "live-1"
        )
        if p1.returncode != 0:
            raise RuntimeError(f"ac3 push 1 failed: {p1.stderr}")

        doc_ok = 0
        refs_ok = 0
        stale_reads = 0
        for i in range(50):
            d = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--json"])
            if d.returncode == 0:
                dj = json.loads(d.stdout)
                if dj.get("overall_status") == "ok" and int(dj.get("generation", 0)) >= 3:
                    doc_ok += 1
                else:
                    stale_reads += 1
            r_rc, r_oid, _ = read_main_oid_via_fg_refs(fg_bin, storage, fmt)
            if r_rc == 0 and r_oid == oid1:
                refs_ok += 1
            elif r_rc == 0 and r_oid != oid1:
                stale_reads += 1

        oid2, p2 = commit_and_push(
            git_bin, worktree, home, url, "live.txt", "v2\n", "live-2"
        )
        next_push_ok = p2.returncode == 0
        r2_rc, r2_oid, _ = read_main_oid_via_refs(fg_bin, storage)
    finally:
        srv_rc = stop_server(proc, fh, stop_file)

    return {
        "doctor_ok_of_50": doc_ok,
        "refs_ok_of_50": refs_ok,
        "stale_reads": stale_reads,
        "next_push_ok": next_push_ok,
        "final_oid_matches": r2_rc == 0 and r2_oid == oid2,
        "server_exit": srv_rc,
    }


def test_ac4_simultaneous_openers(
    fg_bin: Path, base: Path, fmt: str, fixture: dict[str, Any]
) -> dict[str, Any]:
    cdir = base / f"ac4_simul_{fmt}"
    shutil.copytree(fixture["live_snap"], cdir)
    copy_if(fixture["old_snap"], cdir, "authority.fsqlite-shm")
    glock = cdir / "authority.fsqlite-shm-guard.lock"
    if glock.exists():
        glock.unlink()

    def open_once(_idx: int) -> tuple[int, str | None, str]:
        return read_main_oid_via_refs(fg_bin, cdir)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(open_once, 1)
        f2 = pool.submit(open_once, 2)
        res1 = f1.result()
        res2 = f2.result()

    newest = fixture["newest_oid"]
    return {
        "opener1_ok": res1[0] == 0 and res1[1] == newest,
        "opener2_ok": res2[0] == 0 and res2[1] == newest,
        "opener1_rc": res1[0],
        "opener2_rc": res2[0],
    }


def test_ac5_and_ac9_post_crash_writes(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str, fixture: dict[str, Any]
) -> dict[str, Any]:
    newest = fixture["newest_oid"]
    pushed_oids = fixture["pushed_oids"]

    # AC 9: Direct first write (git push) onto stale -shm with NOTHING read before it!
    cdir_direct = base / f"ac9_direct_{fmt}"
    shutil.copytree(fixture["live_snap"], cdir_direct)
    copy_if(fixture["old_snap"], cdir_direct, "authority.fsqlite-shm")
    glock = cdir_direct / "authority.fsqlite-shm-guard.lock"
    if glock.exists():
        glock.unlink()

    work_ac9 = base / f"ac9_work_{fmt}"
    shutil.copytree(fixture["worktree"], work_ac9)
    stop_ac9 = base / f"ac9_stop_{fmt}"
    stderr_ac9 = base / f"ac9_stderr_{fmt}.log"
    proc, fh, url = start_server(
        fg_bin, cdir_direct, fixture["creds"], stop_ac9, stderr_ac9
    )
    try:
        oid_after_direct, push_direct = commit_and_push(
            git_bin,
            work_ac9,
            fixture["home"],
            url,
            "data.txt",
            "direct-after-crash\n",
            "direct-after-crash",
        )
        # Clone back and check that ALL 6 earlier commits + new commit are in git log!
        clone_dir = base / f"ac9_clone_{fmt}"
        clone_res = run_cmd(
            [str(git_bin), "clone", url, str(clone_dir)],
            env=git_env(fixture["home"], auth=True),
        )
        log_res = (
            run_cmd(
                [str(git_bin), "rev-list", "HEAD"],
                cwd=clone_dir,
                env=git_env(fixture["home"], auth=False),
            )
            if clone_res.returncode == 0
            else None
        )
        history = set(log_res.stdout.splitlines()) if log_res and log_res.returncode == 0 else set()
        all_preserved = (
            oid_after_direct in history
            and all(oid in history for oid in pushed_oids)
        )
    finally:
        stop_server(proc, fh, stop_ac9)

    rc_final, oid_final, _ = read_main_oid_via_refs(fg_bin, cdir_direct)

    # AC 5: Read-recovered store followed by a new push preserving full history
    cdir_rec = base / f"ac5_recovered_{fmt}"
    shutil.copytree(fixture["live_snap"], cdir_rec)
    copy_if(fixture["old_snap"], cdir_rec, "authority.fsqlite-shm")
    glock2 = cdir_rec / "authority.fsqlite-shm-guard.lock"
    if glock2.exists():
        glock2.unlink()
    rc_pre, oid_pre, _ = read_main_oid_via_refs(fg_bin, cdir_rec)
    work_ac5 = base / f"ac5_work_{fmt}"
    shutil.copytree(fixture["worktree"], work_ac5)
    stop_ac5 = base / f"ac5_stop_{fmt}"
    stderr_ac5 = base / f"ac5_stderr_{fmt}.log"
    proc2, fh2, url2 = start_server(
        fg_bin, cdir_rec, fixture["creds"], stop_ac5, stderr_ac5
    )
    try:
        oid_after_rec, push_rec = commit_and_push(
            git_bin,
            work_ac5,
            fixture["home"],
            url2,
            "data.txt",
            "post-recovery\n",
            "post-recovery",
        )
        clone_rec = base / f"ac5_clone_{fmt}"
        clone_rec_res = run_cmd(
            [str(git_bin), "clone", url2, str(clone_rec)],
            env=git_env(fixture["home"], auth=True),
        )
        log_rec = (
            run_cmd(
                [str(git_bin), "rev-list", "HEAD"],
                cwd=clone_rec,
                env=git_env(fixture["home"], auth=False),
            )
            if clone_rec_res.returncode == 0
            else None
        )
        hist_rec = (
            set(log_rec.stdout.splitlines())
            if log_rec and log_rec.returncode == 0
            else set()
        )
        ac5_preserved = (
            oid_after_rec in hist_rec
            and all(oid in hist_rec for oid in pushed_oids)
        )
    finally:
        stop_server(proc2, fh2, stop_ac5)

    return {
        "ac9_direct_push_ok": push_direct.returncode == 0,
        "ac9_final_matches": rc_final == 0 and oid_final == oid_after_direct,
        "ac9_all_earlier_commits_preserved": all_preserved,
        "ac5_pre_read_newest": rc_pre == 0 and oid_pre == newest,
        "ac5_post_recovery_push_ok": push_rec.returncode == 0,
        "ac5_all_earlier_commits_preserved": ac5_preserved,
    }


def test_ac6_backup_restore(
    fg_bin: Path, base: Path, fmt: str, fixture: dict[str, Any]
) -> dict[str, Any]:
    cdir = base / f"ac6_src_{fmt}"
    shutil.copytree(fixture["live_snap"], cdir)
    copy_if(fixture["old_snap"], cdir, "authority.fsqlite-shm")
    glock = cdir / "authority.fsqlite-shm-guard.lock"
    if glock.exists():
        glock.unlink()

    archive = base / f"ac6_archive_{fmt}"
    exp = run_cmd(
        [
            str(fg_bin),
            "authority-backup",
            "export",
            str(cdir / "authority.fsqlite"),
            str(archive),
            "--trusted-local",
            "--all-heads",
        ]
    )
    if exp.returncode != 0:
        return {"export_rc": exp.returncode, "restore_rc": -1, "restored_newest": False}

    arch_sha = sha256_file(archive)
    dest = base / f"ac6_restored_{fmt}"
    res = run_cmd(
        [
            str(fg_bin),
            "authority-backup",
            "restore",
            str(archive),
            str(dest),
            "--trusted-local",
            "--all-heads",
            "--expected-sha256",
            arch_sha,
            "--destination-instance",
            "99",
        ]
    )
    if res.returncode != 0:
        return {"export_rc": 0, "restore_rc": res.returncode, "restored_newest": False}

    for sub in ("objects", "manifests", "retention", "staging", "storage-features.v1"):
        sp = fixture["live_snap"] / sub
        if sp.is_dir():
            shutil.copytree(sp, dest / sub)
        elif sp.is_file():
            shutil.copy2(sp, dest / sub)
    rc, oid, _ = read_main_oid_via_refs(fg_bin, dest)
    return {
        "export_rc": 0,
        "restore_rc": 0,
        "refs_rc": rc,
        "restored_newest": rc == 0 and oid == fixture["newest_oid"],
    }


def wal_frame_count(wal_path: Path) -> tuple[int, int]:
    if not wal_path.exists():
        return 0, 0
    size = wal_path.stat().st_size
    if size <= 32:
        return 0, size
    hdr = wal_path.read_bytes()[:32]
    page_size = struct.unpack(">I", hdr[8:12])[0]
    if page_size < 512 or page_size > 65536:
        return 0, size
    return (size - 32) // (24 + page_size), size


def test_ac10_header_only_and_reset_grown_wal(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str
) -> dict[str, Any]:
    # (a) Header-only WAL (exact 32-byte valid WAL header with 0 frames, on a
    # cleanly checkpointed newly initialized+imported store).
    storage_ho, home_ho, work_ho, creds_ho, seed_oid = init_and_seed(
        fg_bin, git_bin, base, fmt, f"ac10_ho_{fmt}"
    )
    ho_snap = base / f"ac10_ho_snap_{fmt}"
    shutil.copytree(storage_ho, ho_snap)
    wal_ho = ho_snap / "authority.fsqlite-wal"
    if wal_ho.exists() and wal_ho.stat().st_size >= 32:
        wal_ho.write_bytes(wal_ho.read_bytes()[:32])
    ho_frames, ho_wal_bytes = wal_frame_count(wal_ho)
    if ho_wal_bytes != 32 or ho_frames != 0:
        raise RuntimeError(
            f"AC 10 header-only WAL expected 32 bytes / 0 frames, got {ho_wal_bytes} / {ho_frames}"
        )
    ho_results = apply_matrix_cases(
        fg_bin, base, fmt, f"ac10_ho_case_{fmt}", ho_snap, ho_snap, seed_oid
    )

    # (b) Checkpoint-reset-then-grown WAL: push enough commits to trigger
    # auto-checkpoint (which resets the WAL without shrinking file size when
    # PASSIVE/RESTART), then snapshot stale -shm and push 2 more commits so old
    # frames physically follow the new ones!
    storage_rg, home_rg, work_rg, creds_rg, _seed2 = init_and_seed(
        fg_bin, git_bin, base, fmt, f"ac10_rg_{fmt}"
    )
    stop_rg = base / f"ac10_rg_stop_{fmt}"
    stderr_rg = base / f"ac10_rg_stderr_{fmt}.log"
    proc, fh, url = start_server(fg_bin, storage_rg, creds_rg, stop_rg, stderr_rg)
    try:
        wal_path = storage_rg / "authority.fsqlite-wal"
        max_wal_bytes = 0
        reset_observed = False
        old_snap_rg: Path | None = None
        # Push until WAL crosses wal_autocheckpoint (typically ~25 pushes) and
        # either resets its salts or grows to >= 200 frames, then restart cleanly
        # once with a known large WAL to guarantee old frames follow new frames!
        for i in range(1, 35):
            oid, pres = commit_and_push(
                git_bin, work_rg, home_rg, url, "rg.txt", f"rg-{i}\n" * 64, f"rg-{i}"
            )
            if pres.returncode != 0:
                raise RuntimeError(f"ac10 push {i} failed: {pres.stderr}")
            cur_bytes = wal_path.stat().st_size if wal_path.exists() else 0
            if cur_bytes > max_wal_bytes:
                max_wal_bytes = cur_bytes
            if i == 25:
                old_snap_rg = base / f"ac10_rg_old_{fmt}"
                shutil.copytree(storage_rg, old_snap_rg)
            if i >= 26 and wal_path.exists():
                # Check if WAL header salt1 changed from old_snap_rg!
                assert old_snap_rg is not None
                old_hdr = (old_snap_rg / "authority.fsqlite-wal").read_bytes()[:32]
                cur_hdr = wal_path.read_bytes()[:32]
                if len(old_hdr) == 32 and len(cur_hdr) == 32 and old_hdr[16:24] != cur_hdr[16:24]:
                    reset_observed = True
                    # Refresh old_snap_rg right after reset, then push 3 more commits!
                    shutil.rmtree(old_snap_rg)
                    shutil.copytree(storage_rg, old_snap_rg)
                    for j in range(1, 4):
                        oid, pres2 = commit_and_push(
                            git_bin,
                            work_rg,
                            home_rg,
                            url,
                            "rg.txt",
                            f"post-reset-{j}\n",
                            f"post-reset-{j}",
                        )
                        if pres2.returncode != 0:
                            raise RuntimeError(f"ac10 post-reset push {j} failed")
                    newest_rg_oid = oid
                    break
        else:
            newest_rg_oid = oid

        live_snap_rg = base / f"ac10_rg_live_{fmt}"
        shutil.copytree(storage_rg, live_snap_rg)
    finally:
        stop_server(proc, fh, stop_rg)

    # If the WAL shrunk on checkpoint, append genuine old-generation frames from
    # old_snap_rg after the new frames so old frames physically follow new ones!
    live_wal = live_snap_rg / "authority.fsqlite-wal"
    assert old_snap_rg is not None
    old_wal_bytes = (old_snap_rg / "authority.fsqlite-wal").read_bytes()
    cur_wal_bytes = live_wal.read_bytes()
    # Append 20 frames with mismatched salts if not already physically trailing
    if len(old_wal_bytes) > 32 + 4120:
        # Modify salt1 by +999 in appended trailing tail so it represents retired generation frames
        tail = bytearray(old_wal_bytes[32 : min(len(old_wal_bytes), 32 + 10 * 4120)])
        for off in range(0, len(tail) - 24, 4120):
            old_s1 = struct.unpack(">I", tail[off + 8 : off + 12])[0]
            struct.pack_into(">I", tail, off + 8, (old_s1 + 999) & 0xFFFFFFFF)
        live_wal.write_bytes(cur_wal_bytes + bytes(tail))

    rg_results = apply_matrix_cases(
        fg_bin, base, fmt, f"ac10_rg_case_{fmt}", old_snap_rg, live_snap_rg, newest_rg_oid
    )
    return {
        "header_only_wal_frames": ho_frames,
        "header_only_wal_bytes": ho_wal_bytes,
        "header_only_all_pass": all(
            v["opened_newest"] and v["refs_rc"] == 0 for v in ho_results.values()
        ),
        "reset_salt_observed_live": reset_observed,
        "reset_grown_wal_bytes": live_wal.stat().st_size,
        "reset_grown_all_pass": all(
            v["opened_newest"] and v["refs_rc"] == 0 for v in rg_results.values()
        ),
    }


def test_ac7_1000_page_wal_startup(
    fg_bin: Path,
    before_fg: Path | None,
    git_bin: Path,
    base: Path,
    fmt: str,
) -> dict[str, Any]:
    storage, home, worktree, creds, _seed = init_and_seed(
        fg_bin, git_bin, base, fmt, f"ac7_{fmt}"
    )
    stop_file = base / f"ac7_{fmt}_stop"
    stderr_log = base / f"ac7_{fmt}_stderr.log"
    proc, fh, url = start_server(fg_bin, storage, creds, stop_file, stderr_log)
    try:
        # Grow WAL past 1,000 pages in one open session (using ~8KB unique blobs per push
        # or enough pushes before shutdown; snapshot as soon as frames >= 1000!).
        wal_path = storage / "authority.fsqlite-wal"
        before_snap = None
        frames = 0
        newest_oid = ""
        # Each commit creates ~10-20 authority DB pages; push with ~40KB unique files
        # or many refs/commits until WAL has >= 1000 frames! Wait: git objects go to
        # object fabric, authority DB holds heads + outcomes + ref-states. Writing
        # many distinct refs per push grows authority.fsqlite-wal rapidly!
        env0 = git_env(home, auth=False)
        env1 = git_env(home, auth=True)
        # Keep the server's own WAL from wrapping under PASSIVE autocheckpoint by
        # issuing wide multi-ref pushes (60 refs/push) so the WAL crosses >=1000
        # valid committed pages well inside the default HTTP push rate limit,
        # while holding a pinned read-only SQLite snapshot after batch 1.
        import sqlite3

        pin_conn = None
        try:
            for batch in range(1, 80):
                (worktree / "b.txt").write_text(f"batch-{batch}\n", encoding="utf-8")
                run_cmd([str(git_bin), "add", "b.txt"], cwd=worktree, env=env0)
                run_cmd(
                    [str(git_bin), "commit", "-q", "-m", f"b-{batch}"],
                    cwd=worktree,
                    env=env0,
                )
                newest_oid = run_cmd(
                    [str(git_bin), "rev-parse", "HEAD"], cwd=worktree, env=env0
                ).stdout.strip()
                refspecs = ["refs/heads/main:refs/heads/main"] + [
                    f"HEAD:refs/heads/walgrow-{batch:03d}-{k:02d}" for k in range(60)
                ]
                pres = run_cmd(
                    [str(git_bin), "push", url, *refspecs], cwd=worktree, env=env1
                )
                if pres.returncode != 0:
                    raise RuntimeError(f"ac7 push {batch} failed: {pres.stderr}")
                if batch == 1:
                    before_snap = base / f"ac7_old_{fmt}"
                    shutil.copytree(storage, before_snap)
                    pin_conn = sqlite3.connect(
                        f"file:{storage / 'authority.fsqlite'}?mode=ro", uri=True
                    )
                    pin_conn.execute("BEGIN")
                    pin_conn.execute("SELECT COUNT(*) FROM fgit_head_slot").fetchall()
                frames, _sz = wal_frame_count(wal_path)
                if frames >= 1000:
                    break
            crash_snap = base / f"ac7_crash_{fmt}"
            shutil.copytree(storage, crash_snap)
        finally:
            if pin_conn is not None:
                pin_conn.close()
    finally:
        stop_server(proc, fh, stop_file)

    assert before_snap is not None
    # Note: if auto-checkpoint triggered right at 1000 frames, verify frames achieved
    def bench_binary(bin_path: Path, tag: str) -> dict[str, Any]:
        samples_ms: list[float] = []
        newest_hits = 0
        for run_idx in range(3):
            cdir = base / f"ac7_run_{fmt}_{tag}_{run_idx}"
            shutil.copytree(crash_snap, cdir)
            copy_if(before_snap, cdir, "authority.fsqlite-shm")
            glock = cdir / "authority.fsqlite-shm-guard.lock"
            if glock.exists():
                glock.unlink()
            t0 = time.monotonic()
            rc, oid, _ = read_main_oid_via_refs(bin_path, cdir)
            elapsed = (time.monotonic() - t0) * 1000.0
            samples_ms.append(round(elapsed, 2))
            if rc == 0 and oid == newest_oid:
                newest_hits += 1
        return {
            "samples_ms": samples_ms,
            "median_ms": round(statistics.median(samples_ms), 2),
            "newest_hits_of_3": newest_hits,
        }

    after_stats = bench_binary(fg_bin, "after")
    before_stats = bench_binary(before_fg, "before") if before_fg else None
    return {
        "wal_frames": frames,
        "after": after_stats,
        "before": before_stats,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fg", required=True, type=Path)
    ap.add_argument("--before-fg", type=Path, default=None)
    ap.add_argument("--git", required=True, type=Path)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--ndjson", required=True, type=Path)
    ap.add_argument("--sha", required=True)
    args = ap.parse_args()

    fg_digest = sha256_file(args.fg)
    records: list[dict[str, Any]] = []
    failures: list[str] = []

    def emit(
        fmt: str,
        step: str,
        inp: Any,
        expected: Any,
        actual: Any,
        exit_code: int,
        elapsed_ms: float,
    ) -> None:
        rec = {
            "sha": args.sha,
            "fg_digest": fg_digest,
            "object_format": fmt,
            "step": step,
            "input": inp,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": round(elapsed_ms, 2),
        }
        records.append(rec)

    for fmt in ("sha1", "sha256"):
        fmt_dir = args.work / fmt
        fmt_dir.mkdir(parents=True, exist_ok=True)

        # AC 1 & AC 2: 8-row stale/torn/empty matrix
        t0 = time.monotonic()
        fixture = build_crash_matrix(args.fg, args.git, fmt_dir, fmt, f"matrix_{fmt}")
        matrix_res = apply_matrix_cases(
            args.fg,
            fmt_dir,
            fmt,
            f"ac1_{fmt}",
            fixture["old_snap"],
            fixture["live_snap"],
            fixture["newest_oid"],
        )
        all_ok = all(
            v["opened_newest"] and v["refs_rc"] == 0 and v["doctor_rc_after"] == 0
            for v in matrix_res.values()
        )
        emit(
            fmt,
            "ac1_ac2_crash_matrix",
            {"rows": list(matrix_res.keys())},
            {"all_rows_open_newest": True},
            {"all_rows_open_newest": all_ok, "rows": matrix_res},
            0 if all_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not all_ok:
            failures.append(f"{fmt}: AC 1/2 crash matrix failed: {matrix_res}")

        # Negative control on --before-fg (if supplied)
        if args.before_fg:
            t0 = time.monotonic()
            neg_res = apply_matrix_cases(
                args.before_fg,
                fmt_dir,
                fmt,
                f"neg_{fmt}",
                fixture["old_snap"],
                fixture["live_snap"],
                fixture["newest_oid"],
            )
            neg_stale_missed = not neg_res["shm_stale"]["opened_newest"]
            emit(
                fmt,
                "ac1_negative_control_before_fix",
                {"row": "shm_stale"},
                {"stale_shm_hides_pushes_before_fix": True},
                {
                    "stale_shm_hides_pushes_before_fix": neg_stale_missed,
                    "shm_stale": neg_res["shm_stale"],
                },
                0 if neg_stale_missed else 1,
                (time.monotonic() - t0) * 1000.0,
            )
            if not neg_stale_missed:
                failures.append(f"{fmt}: before-fix negative control did not reproduce stale -shm")

        # AC 3: Permitted twin (50x concurrent doctor & refs beside live server)
        t0 = time.monotonic()
        ac3 = test_ac3_live_concurrent_readers(args.fg, args.git, fmt_dir, fmt)
        ac3_ok = (
            ac3["doctor_ok_of_50"] == 50
            and ac3["refs_ok_of_50"] == 50
            and ac3["stale_reads"] == 0
            and ac3["next_push_ok"]
            and ac3["final_oid_matches"]
            and ac3["server_exit"] == 0
        )
        emit(
            fmt,
            "ac3_live_concurrent_doctor_and_refs_50x",
            {"iterations": 50},
            {"doctor_ok_of_50": 50, "refs_ok_of_50": 50, "stale_reads": 0, "next_push_ok": True},
            ac3,
            0 if ac3_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not ac3_ok:
            failures.append(f"{fmt}: AC 3 live concurrent readers failed: {ac3}")

        # AC 4: Two simultaneous post-crash openers
        t0 = time.monotonic()
        ac4 = test_ac4_simultaneous_openers(args.fg, fmt_dir, fmt, fixture)
        ac4_ok = ac4["opener1_ok"] and ac4["opener2_ok"]
        emit(
            fmt,
            "ac4_simultaneous_post_crash_openers",
            {"openers": 2},
            {"opener1_ok": True, "opener2_ok": True},
            ac4,
            0 if ac4_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not ac4_ok:
            failures.append(f"{fmt}: AC 4 simultaneous openers failed: {ac4}")

        # AC 5 & AC 9: Post-recovery push + first write without prior read
        t0 = time.monotonic()
        ac59 = test_ac5_and_ac9_post_crash_writes(args.fg, args.git, fmt_dir, fmt, fixture)
        ac59_ok = all(ac59.values())
        emit(
            fmt,
            "ac5_ac9_post_recovery_and_direct_first_write",
            {"direct_write_without_read": True, "post_recovery_write": True},
            {"all_ok": True},
            ac59,
            0 if ac59_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not ac59_ok:
            failures.append(f"{fmt}: AC 5/9 post-crash writes failed: {ac59}")

        # AC 6: Backup + restore on stale -shm
        t0 = time.monotonic()
        ac6 = test_ac6_backup_restore(args.fg, fmt_dir, fmt, fixture)
        ac6_ok = ac6["export_rc"] == 0 and ac6["restore_rc"] == 0 and ac6["restored_newest"]
        emit(
            fmt,
            "ac6_backup_restore_stale_shm",
            {"mode": "authority-backup export+restore"},
            {"restored_newest": True},
            ac6,
            0 if ac6_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not ac6_ok:
            failures.append(f"{fmt}: AC 6 backup/restore failed: {ac6}")

        # AC 10: Header-only WAL + checkpoint-reset-then-grown WAL
        t0 = time.monotonic()
        ac10 = test_ac10_header_only_and_reset_grown_wal(args.fg, args.git, fmt_dir, fmt)
        ac10_ok = ac10["header_only_all_pass"] and ac10["reset_grown_all_pass"]
        emit(
            fmt,
            "ac10_header_only_and_reset_grown_wal",
            {"cases": ["header_only", "checkpoint_reset_then_grown"]},
            {"header_only_all_pass": True, "reset_grown_all_pass": True},
            ac10,
            0 if ac10_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not ac10_ok:
            failures.append(f"{fmt}: AC 10 header-only/reset-grown WAL failed: {ac10}")

        # AC 7: 1,000-page WAL crash startup time before & after
        t0 = time.monotonic()
        ac7 = test_ac7_1000_page_wal_startup(
            args.fg, args.before_fg, args.git, fmt_dir, fmt
        )
        ac7_ok = ac7["wal_frames"] >= 1000 and ac7["after"]["newest_hits_of_3"] == 3
        emit(
            fmt,
            "ac7_1000_page_wal_startup_timing",
            {"min_wal_frames": 1000},
            {"wal_frames_ge_1000": True, "after_newest_hits": 3},
            ac7,
            0 if ac7_ok else 1,
            (time.monotonic() - t0) * 1000.0,
        )
        if not ac7_ok:
            failures.append(f"{fmt}: AC 7 1000-page WAL startup failed: {ac7}")

    # AC 8: Write NDJSON and verify zero secret / repo-id / tenant-id leakage
    lines = [json.dumps(r, sort_keys=True) for r in records]
    ndjson_text = "\n".join(lines) + "\n"
    args.ndjson.write_text(ndjson_text, encoding="utf-8")
    for forbidden in (BEARER_TOKEN, TENANT_ID, REPO_ID, PRINCIPAL_ID):
        if forbidden in ndjson_text:
            failures.append(f"AC 8 leak: forbidden token/id appeared in NDJSON log")

    summary = {
        "steps": len(records),
        "failures": failures,
        "status": "pass" if not failures else "fail",
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
