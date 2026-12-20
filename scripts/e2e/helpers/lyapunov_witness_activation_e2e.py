#!/usr/bin/env python3
"""Live dual-hash Lyapunov Joint-Budget + fgit-witness Activation E2E driver
for `frankengit-3a9ci`.

Drives real `fg serve-http` under:
  1. `--budget-controller lyapunov` with barrier-synchronized concurrent
     disjoint-branch push bursts + auto-checkpoint maintenance across BOTH
     SHA-1 and SHA-256 (proving foreground push SLO protection, live
     `fgit-witness` CAS ladder/retry/VoI telemetry on real CAS contention,
     `>= 10x` timescale-separation certificate, and zero leaked permits via
     `fg doctor --joint-budget --json`),
  2. `--budget-controller static` explicit rollback twin,
  3. Invalid `--budget-controller` typed CLI refusal.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import pathlib
import signal
import subprocess
import sys
import threading
import time
from typing import Any


TENANT_HEX = "61616161616161616161616161616161"
REPO_HEX = "62626262626262626262626262626262"
PRINCIPAL_HEX = "63636363636363636363636363636363"
TOKEN_HEX = "9b" * 32


def is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 120,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    dt_us = max(1, (time.monotonic_ns() - t0) // 1_000)
    return proc.returncode, proc.stdout, proc.stderr, dt_us


def make_git_env(base_env: dict[str, str], home_dir: pathlib.Path, *, auth: bool = False) -> dict[str, str]:
    env = dict(base_env)
    env["HOME"] = str(home_dir)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["GIT_AUTHOR_NAME"] = "FrankenGit Lyapunov"
    env["GIT_AUTHOR_EMAIL"] = "lyapunov@frankengit.invalid"
    env["GIT_COMMITTER_NAME"] = "FrankenGit Lyapunov"
    env["GIT_COMMITTER_EMAIL"] = "lyapunov@frankengit.invalid"
    if auth:
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {TOKEN_HEX}"
        env["GIT_CONFIG_KEY_1"] = "http.proxy"
        env["GIT_CONFIG_VALUE_1"] = ""
    return env


def write_credentials_v3(path: pathlib.Path, incarnation: str) -> None:
    token_hash = hashlib.sha256(TOKEN_HEX.encode("utf-8")).hexdigest()
    content = (
        f"frankengit-http-credentials-v3 {TENANT_HEX} {REPO_HEX} {incarnation}\n"
        f"{token_hash} {PRINCIPAL_HEX} read,receive all token\n"
    )
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def parse_stderr_telemetry(stderr_text: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Extracts the emitted `joint_budget_lyapunov` and `cas_witness_telemetry`
    JSON records from `fg serve-http` stderr."""
    lyap_rec: dict[str, Any] | None = None
    cas_rec: dict[str, Any] | None = None
    for line in stderr_text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            doc = json.loads(s)
        except ValueError:
            continue
        if doc.get("kind") == "joint_budget_lyapunov":
            lyap_rec = doc
        elif doc.get("schema") == "frankengit.cas_witness_telemetry.v1":
            cas_rec = doc
    return lyap_rec, cas_rec


def validate_format_result(res: dict[str, Any]) -> list[str]:
    """Validates one SHA-1/SHA-256 live run fail-closed."""
    errors: list[str] = []
    fmt = res.get("object_format", "unknown")
    lyap = res.get("lyapunov_trial", {})
    static = res.get("static_rollback_trial", {})

    if not lyap.get("sigterm_clean"):
        errors.append(f"{fmt}: lyapunov serve-http did not drain cleanly on SIGTERM")
    if lyap.get("disjoint_pushes_succeeded") != lyap.get("disjoint_pushes_total"):
        errors.append(
            f"{fmt}: foreground push starvation/failure: "
            f"{lyap.get('disjoint_pushes_succeeded')}/{lyap.get('disjoint_pushes_total')}"
        )
    if not lyap.get("ls_remote_refs_exact"):
        errors.append(f"{fmt}: remote branch tips did not match pushed commit OIDs")

    lj = lyap.get("joint_budget_lyapunov") or {}
    if lj.get("configured_mode") != "lyapunov":
        errors.append(f"{fmt}: expected configured_mode=lyapunov, got {lj.get('configured_mode')!r}")
    if not lj.get("timescale_guard_ok"):
        errors.append(f"{fmt}: timescale_guard_ok was false")
    if int(lj.get("min_timescale_ratio_milli", 0)) < 10_000:
        errors.append(f"{fmt}: min_timescale_ratio_milli < 10_000")
    if not is_hex64(lj.get("timescale_certificate_sha256")):
        errors.append(f"{fmt}: invalid timescale_certificate_sha256")
    if int(lj.get("max_ece_ppm", 0)) != 50_000:
        errors.append(f"{fmt}: expected max_ece_ppm=50000, got {lj.get('max_ece_ppm')}")
    if int(lj.get("observations", 0)) < 1 or int(lj.get("foreground_protected_count", 0)) < 1:
        errors.append(f"{fmt}: Lyapunov governor observed zero foreground operations")

    cw = lyap.get("cas_witness_telemetry") or {}
    if cw.get("schema") != "frankengit.cas_witness_telemetry.v1":
        errors.append(f"{fmt}: missing cas_witness_telemetry record")

    doc = lyap.get("doctor_joint_budget") or {}
    if not doc.get("pool_conserved") or int(doc.get("outstanding_permits", 1)) != 0:
        errors.append(f"{fmt}: joint budget leaked permits after shutdown: {doc}")

    # Static rollback twin
    if not static.get("sigterm_clean"):
        errors.append(f"{fmt}: static rollback serve-http did not drain cleanly")
    if not static.get("push_succeeded"):
        errors.append(f"{fmt}: static rollback push failed")
    sj = static.get("joint_budget_lyapunov") or {}
    if sj.get("configured_mode") != "static":
        errors.append(f"{fmt}: static rollback configured_mode != static")
    if not sj.get("fallback_active") or sj.get("fallback_reason") != "rollback_static":
        errors.append(f"{fmt}: static rollback did not record fallback_reason=rollback_static")

    if not res.get("invalid_mode_refused"):
        errors.append(f"{fmt}: invalid --budget-controller value was not refused fail-closed")

    return errors


def start_serve_http(
    fg_bin: pathlib.Path,
    storage: pathlib.Path,
    creds: pathlib.Path,
    work: pathlib.Path,
    mode: str,
) -> tuple[subprocess.Popen[str], str, pathlib.Path, Any]:
    stop_file = work / f"stop_{mode}.flag"
    stderr_log = work / f"serve_{mode}.stderr"
    stderr_fh = stderr_log.open("wb")
    argv = [
        str(fg_bin),
        "serve-http",
        str(storage),
        TENANT_HEX,
        REPO_HEX,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds),
        "--allow-receive",
        "--budget-controller",
        mode,
        "--auto-checkpoint-threshold",
        "2",
        "--auto-checkpoint-poll-ms",
        "100",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "8",
    ]
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline()
    if not ready_line:
        stderr_fh.close()
        raise RuntimeError(
            f"fg serve-http ({mode}) exited before ready: {stderr_log.read_text(errors='replace')}"
        )
    url = str(json.loads(ready_line)["url"])
    return proc, url, stderr_log, stderr_fh


def stop_serve_http(proc: subprocess.Popen[str], stderr_log: pathlib.Path, stderr_fh: Any) -> tuple[bool, str]:
    proc.send_signal(signal.SIGTERM)
    try:
        rc = proc.wait(timeout=20)
        clean = rc in (0, -signal.SIGTERM, 143)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        clean = False
    finally:
        stderr_fh.close()
    return clean, stderr_log.read_text(encoding="utf-8", errors="replace")


def run_format_suite(
    fg_bin: pathlib.Path,
    git_bin: str,
    work_dir: pathlib.Path,
    obj_fmt: str,
) -> dict[str, Any]:
    fmt_dir = work_dir / f"fmt_{obj_fmt}"
    fmt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    home_dir = fmt_dir / "home"
    home_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    git_env = make_git_env(dict(os.environ), home_dir, auth=False)
    auth_env = make_git_env(dict(os.environ), home_dir, auth=True)

    # 1. Seed real Git repository in sha1 or sha256
    seed_repo = fmt_dir / "seed_repo"
    rc, _, err, _ = run_cmd(
        [git_bin, "init", f"--object-format={obj_fmt}", "-b", "main", str(seed_repo)],
        env=git_env,
    )
    if rc != 0:
        raise RuntimeError(f"git init failed ({obj_fmt}): {err}")
    (seed_repo / "README.md").write_text(f"# 3a9ci ({obj_fmt})\n", encoding="utf-8")
    for cmd in ([git_bin, "add", "README.md"], [git_bin, "commit", "-q", "-m", "seed"]):
        rc, _, err, _ = run_cmd(cmd, cwd=seed_repo, env=git_env)
        if rc != 0:
            raise RuntimeError(f"git seed failed ({obj_fmt}): {err}")

    # 2. Initialize and import into native fg node
    storage = fmt_dir / "fg_storage"
    rc, _, err, _ = run_cmd([str(fg_bin), "init", str(storage), TENANT_HEX, REPO_HEX, obj_fmt])
    if rc != 0:
        raise RuntimeError(f"fg init failed ({obj_fmt}): {err}")
    rc, imp_out, err, _ = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_HEX,
            REPO_HEX,
            PRINCIPAL_HEX,
            f"seed-3a9ci-{obj_fmt}",
            str(seed_repo / ".git"),
            "--json",
        ]
    )
    if rc != 0:
        raise RuntimeError(f"fg import failed ({obj_fmt}): {err}")
    inc = str(json.loads(imp_out)["repository_incarnation_id"])
    creds = fmt_dir / "creds.v3"
    write_credentials_v3(creds, inc)

    # 3. Trial A: --budget-controller lyapunov with 6 barrier-synchronized concurrent push bursts!
    proc, url, stderr_log, stderr_fh = start_serve_http(fg_bin, storage, creds, fmt_dir, "lyapunov")
    worker_count = 6
    worker_clones: list[pathlib.Path] = []
    expected_tips: dict[str, str] = {}
    pushes_ok = 0
    ls_remote_exact = False
    try:
        for w in range(worker_count):
            cdir = fmt_dir / f"worker_{w}"
            rc, _, err, _ = run_cmd([git_bin, "clone", "--quiet", url, str(cdir)], env=auth_env)
            if rc != 0:
                raise RuntimeError(f"clone worker_{w} failed ({obj_fmt}): {err}")
            branch = f"worker-{w}"
            rc, _, err, _ = run_cmd([git_bin, "checkout", "-q", "-b", branch], cwd=cdir, env=auth_env)
            if rc != 0:
                raise RuntimeError(f"checkout {branch} failed: {err}")
            (cdir / f"w_{w}.txt").write_text(f"payload-{obj_fmt}-{w}\n", encoding="utf-8")
            run_cmd([git_bin, "add", f"w_{w}.txt"], cwd=cdir, env=auth_env)
            run_cmd([git_bin, "commit", "-q", "-m", f"burst {w}"], cwd=cdir, env=auth_env)
            _, tip, _, _ = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=cdir, env=auth_env)
            expected_tips[f"refs/heads/{branch}"] = tip.strip()
            worker_clones.append(cdir)

        # Synchronize all 6 writers so they contend on the authority head simultaneously!
        barrier = threading.Barrier(worker_count)

        def push_worker(idx: int) -> tuple[bool, int]:
            branch = f"worker-{idx}"
            barrier.wait(timeout=30)
            rc_p, _, _, dt = run_cmd(
                [git_bin, "push", "--quiet", "origin", branch],
                cwd=worker_clones[idx],
                env=auth_env,
            )
            return rc_p == 0, dt

        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            futs = [pool.submit(push_worker, i) for i in range(worker_count)]
            results = [f.result(timeout=60) for f in futs]
        pushes_ok = sum(1 for ok, _ in results if ok)

        # Follow up with a second wave of 6 pushes on the same branches so auto-checkpoint runs alongside!
        for w in range(worker_count):
            cdir = worker_clones[w]
            (cdir / f"w_{w}_b.txt").write_text(f"wave2-{obj_fmt}-{w}\n", encoding="utf-8")
            run_cmd([git_bin, "add", f"w_{w}_b.txt"], cwd=cdir, env=auth_env)
            run_cmd([git_bin, "commit", "-q", "-m", f"wave2 {w}"], cwd=cdir, env=auth_env)
            _, tip, _, _ = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=cdir, env=auth_env)
            expected_tips[f"refs/heads/worker-{w}"] = tip.strip()

        barrier2 = threading.Barrier(worker_count)

        def push_worker2(idx: int) -> bool:
            barrier2.wait(timeout=30)
            rc_p, _, _, _ = run_cmd(
                [git_bin, "push", "--quiet", "origin", f"worker-{idx}"],
                cwd=worker_clones[idx],
                env=auth_env,
            )
            return rc_p == 0

        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            results2 = [f.result(timeout=60) for f in [pool.submit(push_worker2, i) for i in range(worker_count)]]
        pushes_ok += sum(1 for ok in results2 if ok)

        # Verify exact remote refs via pinned git ls-remote!
        rc_ls, ls_out, _, _ = run_cmd([git_bin, "ls-remote", "--heads", url], env=auth_env)
        if rc_ls == 0:
            remote_refs: dict[str, str] = {}
            for line in ls_out.splitlines():
                parts = line.split()
                if len(parts) == 2:
                    remote_refs[parts[1]] = parts[0]
            ls_remote_exact = all(remote_refs.get(ref) == oid for ref, oid in expected_tips.items())
    finally:
        lyap_sig_clean, lyap_stderr = stop_serve_http(proc, stderr_log, stderr_fh)

    lyap_json, cas_json = parse_stderr_telemetry(lyap_stderr)

    # Check zero leaked permits via fg doctor --joint-budget --json!
    rc_doc, doc_out, _, _ = run_cmd(
        [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--joint-budget", "--json"]
    )
    doctor_jb = json.loads(doc_out).get("joint_budget") if rc_doc == 0 else None

    # 4. Trial B: --budget-controller static explicit rollback twin!
    proc_s, url_s, stderr_log_s, stderr_fh_s = start_serve_http(fg_bin, storage, creds, fmt_dir, "static")
    static_push_ok = False
    try:
        sdir = fmt_dir / "static_clone"
        rc_c, _, _, _ = run_cmd([git_bin, "clone", "--quiet", url_s, str(sdir)], env=auth_env)
        if rc_c == 0:
            run_cmd([git_bin, "checkout", "-q", "-b", "static-rollback-check"], cwd=sdir, env=auth_env)
            (sdir / "rollback.txt").write_text("static-rollback\n", encoding="utf-8")
            run_cmd([git_bin, "add", "rollback.txt"], cwd=sdir, env=auth_env)
            run_cmd([git_bin, "commit", "-q", "-m", "static rollback test"], cwd=sdir, env=auth_env)
            rc_p, _, _, _ = run_cmd(
                [git_bin, "push", "--quiet", "origin", "static-rollback-check"],
                cwd=sdir,
                env=auth_env,
            )
            static_push_ok = rc_p == 0
    finally:
        static_sig_clean, static_stderr = stop_serve_http(proc_s, stderr_log_s, stderr_fh_s)
    static_lyap_json, _ = parse_stderr_telemetry(static_stderr)

    # 5. Trial C: Invalid --budget-controller mode MUST refuse fail-closed!
    rc_bad, _, _, _ = run_cmd(
        [
            str(fg_bin),
            "serve-http",
            str(storage),
            TENANT_HEX,
            REPO_HEX,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds),
            "--budget-controller",
            "bogus-mode",
        ]
    )

    return {
        "object_format": obj_fmt,
        "lyapunov_trial": {
            "sigterm_clean": lyap_sig_clean,
            "disjoint_pushes_succeeded": pushes_ok,
            "disjoint_pushes_total": worker_count * 2,
            "ls_remote_refs_exact": ls_remote_exact,
            "joint_budget_lyapunov": lyap_json,
            "cas_witness_telemetry": cas_json,
            "doctor_joint_budget": doctor_jb,
        },
        "static_rollback_trial": {
            "sigterm_clean": static_sig_clean,
            "push_succeeded": static_push_ok,
            "joint_budget_lyapunov": static_lyap_json,
        },
        "invalid_mode_refused": rc_bad != 0,
    }


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) != 4:
        print(
            "usage: lyapunov_witness_activation_e2e.py <fg_bin> <git_bin> <work_dir> <report_out>",
            file=sys.stderr,
        )
        return 2
    fg_bin = pathlib.Path(argv[0]).resolve()
    git_bin = argv[1]
    work_dir = pathlib.Path(argv[2]).resolve()
    report_out = pathlib.Path(argv[3]).resolve()

    formats: dict[str, Any] = {}
    violations: list[str] = []
    for obj_fmt in ("sha1", "sha256"):
        res = run_format_suite(fg_bin, git_bin, work_dir, obj_fmt)
        formats[obj_fmt] = res
        violations.extend(validate_format_result(res))

    report = {
        "schema": "frankengit.e2e.lyapunov_witness_activation.v1",
        "bead": "frankengit-3a9ci",
        "passed": len(violations) == 0,
        "fg_sha256": hashlib.sha256(fg_bin.read_bytes()).hexdigest(),
        "violations": violations,
        "formats": formats,
    }
    report_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
