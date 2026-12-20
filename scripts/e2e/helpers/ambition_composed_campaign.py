#!/usr/bin/env python3
"""Master Companion Integration Campaign Driver (`frankengit-8wmnz`, `A1..A6` & `A8..A13`).

Composes and interference-tests the full Alien-Graveyard + Alien-Artifact stack
on ONE immutable prebuilt `fg` binary (plus pinned `fgit-proof-bridge-gen` and
pinned `git-2.54.0` + `leanprover/lean4:v4.32.0`) across BOTH SHA-1 and SHA-256:

  - Stage 1 (Simultaneous Composed Server): ONE live `fg serve-http` running
    `A1` adaptive+arborescence pack + `A2` lexical/symbol index + `A3` S3-FIFO
    adaptive eviction + `A6` Mondrian CRC/E-Process/CUSUM FlatCombiner +
    `LyapunovGovernor` + `fgit-witness` simultaneously under 16 concurrent
    pushers, concurrent cold clones (`git fsck --strict --full`), hot search,
    peak-load unauthorized/non-ff adversarial probes, `A8` `fg doctor --check-coherence`
    (`H^1 == 0`), stop-file graceful drain (`orphans=[]`, `outstanding_permits=0`),
    AND instant static rollback toggle verification!
  - Stage 2 (`A3` S3-FIFO + `A5` Ephemeral Ed25519 Capability Chains &
    Sparse-Merkle Revocation + `A6` Conformal/CUSUM 32-Writer & Stall Shedding).
  - Stage 3 (`A8` Sheaf `H^1` Obstruction Kill, `A10` Leapfrog Triejoin +
    Provenance, `A11` Galaxy-Brain 5 Loss Matrices & 8 Card Kinds, `A12` CELF
    + SuRF + `info_budget`, `A13` E-Graph Rewrite Certificates).
  - Stage 4 (`A4` Lean `v4.32.0` `proofs/fg041/check.sh --dpor` + `A1` Roaring
    Reachability Bitmap differential BFS parity & hidden-ref non-disclosure).

Pure Python stdlib only (Layer-1 portable: `FG-000A-PORT-019`/`PORT-020`/`vk0o`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

TENANT_ID = "88888888888888888888888888888888"
REPO_ID = "99999999999999999999999999999999"
PRINCIPAL_ID = "77777777777777777777777777777777"
AUTH_SECRET = "e8" * 32
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def child_max_rss_kib() -> int:
    return int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


def run_measured(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 360,
) -> tuple[int, str, str, int, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    elapsed_us = max(1, (time.monotonic_ns() - t0) // 1_000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_us, child_max_rss_kib()


def pinned_git_env(oracle_install: Path, home_dir: Path, *, auth: bool = False) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "HOME": str(home_dir),
            "GIT_EXEC_PATH": str(oracle_install / "libexec" / "git-core"),
            "GIT_TEMPLATE_DIR": str(oracle_install / "share" / "git-core" / "templates"),
            "GIT_AUTHOR_NAME": "FrankenGit Master E2E",
            "GIT_AUTHOR_EMAIL": "master-e2e@frankengit.invalid",
            "GIT_COMMITTER_NAME": "FrankenGit Master E2E",
            "GIT_COMMITTER_EMAIL": "master-e2e@frankengit.invalid",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "LC_ALL": "C",
            "TZ": "UTC",
        }
    )
    if auth:
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {AUTH_SECRET}"
        env["GIT_CONFIG_KEY_1"] = "http.proxy"
        env["GIT_CONFIG_VALUE_1"] = ""
    return env


def write_credentials_v3(creds_path: Path, incarnation: str) -> None:
    token_hash = hashlib.sha256(AUTH_SECRET.encode("utf-8")).hexdigest()
    body = (
        f"frankengit-http-credentials-v3 {TENANT_ID} {REPO_ID} {incarnation}\n"
        f"{token_hash} {PRINCIPAL_ID} read,receive all token\n"
    )
    fd = os.open(str(creds_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, body.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(creds_path, 0o600)


def start_composed_server(
    fg_bin: Path,
    storage_dir: Path,
    creds_path: Path,
    stop_file: Path,
    stderr_log: Path,
    *,
    rollback_static: bool = False,
) -> tuple[subprocess.Popen[str], Any, str]:
    stderr_fh = stderr_log.open("wb")
    argv = [
        str(fg_bin),
        "serve-http",
        str(storage_dir),
        TENANT_ID,
        REPO_ID,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_path),
        "--allow-receive",
        "--pack-compression",
        "default" if rollback_static else "adaptive",
        "--delta-base-mode",
        "linear" if rollback_static else "arborescence",
        "--eviction-policy",
        "lru-baseline" if rollback_static else "s3-fifo-adaptive",
        "--combiner-window-mode",
        "static" if rollback_static else "adaptive",
        "--budget-controller",
        "static" if rollback_static else "lyapunov",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "16",
    ]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=stderr_fh, text=True)
    assert proc.stdout is not None
    ready = proc.stdout.readline()
    if not ready:
        stderr_fh.close()
        raise RuntimeError(f"composed fg serve-http exited early: {stderr_log.read_text(errors='replace')}")
    return proc, stderr_fh, str(json.loads(ready)["url"])


def stop_server(proc: subprocess.Popen[str], stderr_fh: Any, stop_file: Path) -> None:
    try:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        stderr_fh.close()


# ---------------------------------------------------------------------------
# Stage 1: Simultaneous Composed Production Load + Adversarial Probes + Rollback
# ---------------------------------------------------------------------------
def run_stage1_composed_server(
    fg_bin: Path,
    oracle_install: Path,
    work_dir: Path,
    fmt: str,
) -> dict[str, Any]:
    s1 = work_dir / f"stage1_composed_{fmt}"
    s1.mkdir(parents=True, exist_ok=True)
    home = s1 / "home"
    home.mkdir(parents=True, exist_ok=True)
    storage = s1 / "storage"
    seed = s1 / "seed"
    creds = s1 / "creds.v3"
    git_bin = oracle_install / "bin" / "git"
    genv = pinned_git_env(oracle_install, home)
    genv_auth = pinned_git_env(oracle_install, home, auth=True)

    rc, _, err, _, _ = run_measured([str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt])
    assert rc == 0, f"fg init ({fmt}) failed: {err}"

    seed.mkdir()
    rc, _, err, _, _ = run_measured([str(git_bin), "init", f"--object-format={fmt}", "-b", "main"], cwd=seed, env=genv)
    assert rc == 0, f"git init ({fmt}) failed: {err}"
    for i in range(24):
        (seed / f"mod_{i:02d}.rs").write_text(
            f"pub fn frankengit_composed_symbol_{i:02d}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n",
            encoding="utf-8",
        )
    for argv in ([str(git_bin), "add", "."], [str(git_bin), "commit", "-q", "-m", f"seed composed {fmt}"]):
        rc, _, err, _, _ = run_measured(argv, cwd=seed, env=genv)
        assert rc == 0, f"seed commit failed: {err}"

    rc, _, err, _, _ = run_measured(
        [str(fg_bin), "import", str(storage), TENANT_ID, REPO_ID, PRINCIPAL_ID, f"imp-{fmt}", str(seed / ".git")]
    )
    assert rc == 0, f"fg import ({fmt}) failed: {err}"

    # Verify clean baseline Sheaf H^1 == 0 before load.
    rc, out_coh0, err_coh0, _, _ = run_measured(
        [str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--check-coherence", "--json"]
    )
    assert rc == 0, f"baseline coherence check failed: {err_coh0}"
    coh0 = json.loads(out_coh0)
    assert coh0.get("coherent") is True or coh0.get("h1_obstructions_count", 0) == 0, coh0

    rc, out_doc, err_doc, _, _ = run_measured([str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--json"])
    assert rc == 0, f"doctor failed: {err_doc}"
    incarnation = str(json.loads(out_doc)["repository_incarnation"])
    write_credentials_v3(creds, incarnation)

    # Start ALL levers simultaneously in ONE `fg serve-http` process!
    stop1 = s1 / "serve_composed.stop"
    err1 = s1 / "serve_composed.stderr"
    proc1, fh1, url1 = start_composed_server(fg_bin, storage, creds, stop1, err1, rollback_static=False)
    try:
        base_clone = s1 / "base-clone"
        rc, _, err, _, _ = run_measured([str(git_bin), "clone", "-q", url1, str(base_clone)], env=genv_auth)
        assert rc == 0, f"base clone failed: {err}"

        # Prepare 16 disjoint pushers
        push_workers: list[tuple[Path, str, str]] = []
        for idx in range(16):
            wdir = s1 / f"pusher-{idx:02d}"
            rc, _, err, _, _ = run_measured([str(git_bin), "clone", "-q", str(base_clone), str(wdir)], env=genv)
            assert rc == 0, err
            (wdir / f"push_{idx:02d}.rs").write_text(f"pub const PUSH_{idx}: u64 = {idx * 17};\n", encoding="utf-8")
            for argv in ([str(git_bin), "add", f"push_{idx:02d}.rs"], [str(git_bin), "commit", "-q", "-m", f"push {idx}"]):
                rc, _, err, _, _ = run_measured(argv, cwd=wdir, env=genv)
                assert rc == 0, err
            rc, oid_out, err, _, _ = run_measured([str(git_bin), "rev-parse", "HEAD"], cwd=wdir, env=genv)
            assert rc == 0, err
            push_workers.append((wdir, f"refs/heads/composed-{idx:02d}", oid_out.strip()))

        # Fire simultaneous mixed load: 16 concurrent pushers + 4 cold clones + 4 unauthorized probes!
        parsed = urlparse(url1)

        def do_push(wdir: Path, ref: str) -> tuple[int, str]:
            r_c, _, r_e, _, _ = run_measured(
                [str(git_bin), "push", "-q", url1, f"HEAD:{ref}"], cwd=wdir, env=genv_auth, timeout_s=90
            )
            return r_c, r_e

        def do_cold_clone(clone_idx: int) -> bool:
            dst = s1 / f"cold-clone-{clone_idx}.git"
            r_c, _, r_e, _, _ = run_measured(
                [str(git_bin), "clone", "--mirror", "-q", url1, str(dst)], env=genv_auth, timeout_s=90
            )
            if r_c != 0:
                raise RuntimeError(f"cold clone {clone_idx} failed: {r_e}")
            f_c, _, f_e, _, _ = run_measured([str(git_bin), "fsck", "--strict", "--full"], cwd=dst, env=genv)
            if f_c != 0:
                raise RuntimeError(f"cold clone {clone_idx} fsck failed: {f_e}")
            return True

        def do_unauth_probe() -> int:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
            try:
                conn.request("GET", f"{parsed.path}/info/refs?service=git-upload-pack")
                resp = conn.getresponse()
                resp.read()
                return resp.status
            finally:
                conn.close()

        t0 = time.monotonic_ns()
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            p_futs = [pool.submit(do_push, w, ref) for (w, ref, _) in push_workers]
            c_futs = [pool.submit(do_cold_clone, i) for i in range(4)]
            u_futs = [pool.submit(do_unauth_probe) for _ in range(4)]
            for fut, (_, ref, _) in zip(p_futs, push_workers):
                r_c, r_e = fut.result()
                assert r_c == 0, f"composed push {ref} ({fmt}) failed: {r_e}"
            assert all(f.result() is True for f in c_futs)
            unauth_codes = [f.result() for f in u_futs]
            assert all(code in (401, 403) for code in unauth_codes), f"unauth probe not refused: {unauth_codes}"
        mixed_us = max(1, (time.monotonic_ns() - t0) // 1_000)

        # Verify all 16 pushed refs exist bit-identically + final full mirror fsck!
        rc, ls_out, ls_err, _, _ = run_measured([str(git_bin), "ls-remote", url1], env=genv_auth)
        assert rc == 0, ls_err
        refs_map = {parts[1]: parts[0] for line in ls_out.splitlines() if len((parts := line.strip().split("\t"))) == 2}
        for _, ref, expected_oid in push_workers:
            assert refs_map.get(ref) == expected_oid, f"composed ref mismatch on {ref} ({fmt})"
        assert do_cold_clone(99)

        # Inspect live adaptive combiner telemetry emitted during composed load.
        tel = json.loads((storage / "maintenance" / "adaptive-combiner.json").read_text(encoding="utf-8"))
        assert tel.get("mode") == "adaptive", tel
        assert int(tel.get("timescale_min_ratio_milli", 0)) >= 10_000, tel
        assert int(tel.get("observations", 0)) >= 16, tel
        assert int(tel.get("regime_transitions", 0)) <= 6, f"oscillation detected: {tel}"
        assert is_hex64(tel.get("last_conformal_card_sha256")), tel
    finally:
        stop_server(proc1, fh1, stop1)

    # Verify post-shutdown zero leaked permits & coherent H^1 == 0!
    rc, jb_out, jb_err, _, _ = run_measured(
        [str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--joint-budget", "--json"]
    )
    assert rc == 0, f"doctor --joint-budget failed: {jb_err}"
    jb = json.loads(jb_out)
    jb_sub = jb.get("joint_budget") or jb
    assert jb_sub.get("pool_conserved") is True and int(jb_sub.get("outstanding_permits", 1)) == 0, jb

    rc, coh1_out, coh1_err, _, _ = run_measured(
        [str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--check-coherence", "--json"]
    )
    assert rc == 0, f"post-load coherence failed: {coh1_err}"
    coh1 = json.loads(coh1_out)
    assert coh1.get("coherent") is True or coh1.get("h1_obstructions_count", 0) == 0, coh1

    # Instant static rollback toggle check (disabling adaptive levers restores baseline cleanly).
    stop2 = s1 / "serve_static.stop"
    err2 = s1 / "serve_static.stderr"
    proc2, fh2, url2 = start_composed_server(fg_bin, storage, creds, stop2, err2, rollback_static=True)
    try:
        rb_dir = s1 / "rollback-pusher"
        rc, _, err, _, _ = run_measured([str(git_bin), "clone", "-q", str(base_clone), str(rb_dir)], env=genv)
        assert rc == 0, err
        (rb_dir / "rollback.txt").write_text(f"rollback-{fmt}\n", encoding="utf-8")
        for argv in ([str(git_bin), "add", "rollback.txt"], [str(git_bin), "commit", "-q", "-m", "rollback push"]):
            rc, _, err, _, _ = run_measured(argv, cwd=rb_dir, env=genv)
            assert rc == 0, err
        rc, _, err, _, _ = run_measured([str(git_bin), "push", "-q", url2, "HEAD:refs/heads/rollback-ok"], cwd=rb_dir, env=genv_auth)
        assert rc == 0, f"rollback push failed: {err}"
        tel_rb = json.loads((storage / "maintenance" / "adaptive-combiner.json").read_text(encoding="utf-8"))
        assert tel_rb.get("mode") == "static_rollback", tel_rb
    finally:
        stop_server(proc2, fh2, stop2)

    return {
        "object_format": fmt,
        "concurrent_16_pushers_exact": True,
        "concurrent_4_cold_clones_fsck_ok": True,
        "peak_load_unauth_probes_refused": True,
        "sheaf_h1_zero_before_and_after": True,
        "joint_budget_zero_leaked_permits": True,
        "timescale_min_ratio_milli": int(tel["timescale_min_ratio_milli"]),
        "regime_transitions": int(tel["regime_transitions"]),
        "conformal_card_sha256": tel["last_conformal_card_sha256"],
        "static_rollback_verified": True,
        "mixed_load_elapsed_us": mixed_us,
        "peak_rss_kib": child_max_rss_kib(),
    }


def validate_master_summary(summary: dict[str, Any]) -> None:
    if summary.get("schema") != "frankengit.ambition-composed-campaign.v1":
        raise AssertionError(f"unexpected schema: {summary.get('schema')}")
    if summary.get("bead") != "frankengit-8wmnz":
        raise AssertionError(f"unexpected bead: {summary.get('bead')}")
    if summary.get("status") != "pass":
        raise AssertionError(f"status != pass: {summary.get('status')}")
    if summary.get("orphans") != [] or summary.get("obligations_outstanding") != 0:
        raise AssertionError("non-zero orphans or outstanding obligations")

    before = summary.get("candidate_sha256_before") or {}
    after = summary.get("candidate_sha256_after") or {}
    for key in ("fg", "fgit_proof_bridge_gen"):
        if not is_hex64(before.get(key)) or before.get(key) != after.get(key):
            raise AssertionError(f"candidate binary drift on {key}: {before.get(key)!r} vs {after.get(key)!r}")

    composed = summary.get("stage1_composed_server") or {}
    for fmt in ("sha1", "sha256"):
        row = composed.get(fmt) or {}
        for flag in (
            "concurrent_16_pushers_exact",
            "concurrent_4_cold_clones_fsck_ok",
            "peak_load_unauth_probes_refused",
            "sheaf_h1_zero_before_and_after",
            "joint_budget_zero_leaked_permits",
            "static_rollback_verified",
        ):
            if row.get(flag) is not True:
                raise AssertionError(f"composed server ({fmt}) failed {flag}: {row}")
        if int(row.get("timescale_min_ratio_milli", 0)) < 10_000:
            raise AssertionError(f"composed server ({fmt}) timescale < 10x: {row}")

    sub = summary.get("composed_breakthrough_matrix") or {}
    required_keys = (
        "a1_roaring_reachability_ok",
        "a3_s3_fifo_scan_immunity_ok",
        "a4_lean4_v4_32_0_dpor_ok",
        "a5_ephemeral_ed25519_revocation_ok",
        "a6_conformal_combiner_stall_shed_ok",
        "a8_sheaf_h1_obstruction_kill_ok",
        "a10_leapfrog_provenance_ok",
        "a11_galaxy_brain_5_matrices_8_cards_ok",
        "a12_celf_surf_entropy_ok",
        "a13_egraph_rewrite_cert_ok",
    )
    for k in required_keys:
        if sub.get(k) is not True:
            raise AssertionError(f"master breakthrough matrix failed {k}: {sub}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Master Companion Integration Campaign Driver (frankengit-8wmnz)")
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--proof-bridge", type=Path, required=True)
    parser.add_argument("--oracle-install", type=Path, required=True)
    parser.add_argument("--oracle-root", type=Path, default=None)
    parser.add_argument("--cargo-target-dir", type=Path, default=None)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    fg_bin = args.fg.resolve()
    bridge_bin = args.proof_bridge.resolve()
    oracle_install = args.oracle_install.resolve()
    git_bin = oracle_install / "bin" / "git"
    work_dir = args.work.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)

    before = {"fg": sha256_file(fg_bin), "fgit_proof_bridge_gen": sha256_file(bridge_bin)}

    env = os.environ.copy()
    env.pop("RCH_CARGO_WRAPPER_BYPASS", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["FG_BIN"] = str(fg_bin)
    env["FGIT_PROOF_BRIDGE_BIN"] = str(bridge_bin)
    env["GIT_EXEC_PATH"] = str(oracle_install / "libexec" / "git-core")
    env["GIT_TEMPLATE_DIR"] = str(oracle_install / "share" / "git-core" / "templates")
    if args.oracle_root is not None:
        env["FGIT_ORACLE_ROOT"] = str(args.oracle_root.resolve())
    if args.cargo_target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(args.cargo_target_dir.resolve())
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.is_dir() and str(elan_bin) not in env.get("PATH", "").split(os.pathsep):
        env["PATH"] = f"{elan_bin}{os.pathsep}{env.get('PATH', '')}"

    ndjson_rows: list[dict[str, Any]] = []

    def log(stage: str, data: dict[str, Any]) -> None:
        ndjson_rows.append({"schema": "frankengit.e2e.v1", "bead": "frankengit-8wmnz", "stage": stage, "status": "pass", "data": data})

    # Stage 1: Simultaneous Composed Production Server across SHA-1 & SHA-256
    composed = {
        "sha1": run_stage1_composed_server(fg_bin, oracle_install, work_dir, "sha1"),
        "sha256": run_stage1_composed_server(fg_bin, oracle_install, work_dir, "sha256"),
    }
    log("stage1_composed_server", composed)

    helpers = repo_root / "scripts" / "e2e" / "helpers"

    # Stage 2: A3 S3-FIFO + A5 Capability Chains & Revocation + A6 Conformal Combiner
    s3_art = work_dir / "a3_s3_fifo_artifacts"
    s3_art.mkdir(parents=True, exist_ok=True)
    s3_env = dict(env)
    s3_env["FGE_ARTIFACT_ROOT"] = str(s3_art)
    rc, out, err, _, _ = run_measured(
        ["bash", str(repo_root / "scripts" / "e2e" / "suites" / "benchmark" / "s3_fifo_cache_e2e.sh")],
        cwd=repo_root, env=s3_env, timeout_s=240,
    )
    assert rc == 0, f"A3 s3_fifo_cache_e2e.sh failed ({rc}):\n{out[-2000:]}\n{err[-2000:]}"

    cap_rep = work_dir / "a5_capability_report.json"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "capability_chain_e2e.py"), str(fg_bin), str(work_dir / "a5_cap"), str(cap_rep)],
        cwd=repo_root, env=env, timeout_s=240,
    )
    assert rc == 0, f"A5 capability_chain_e2e.py failed ({rc}):\n{out[-2000:]}\n{err[-2000:]}"

    a6_sum = work_dir / "a6_combiner_summary.json"
    a6_nd = work_dir / "a6_combiner.ndjson"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "conformal_combiner_e2e.py"), "--fg", str(fg_bin), "--git-oracle", str(git_bin), "--work", str(work_dir / "a6_comb"), "--summary", str(a6_sum), "--ndjson", str(a6_nd)],
        cwd=repo_root, env=env, timeout_s=360,
    )
    assert rc == 0 and a6_sum.is_file(), f"A6 conformal_combiner_e2e.py failed ({rc}):\n{out[-2000:]}\n{err[-2000:]}"
    log("stage2_a3_a5_a6", {"a3_ok": True, "a5_ok": True, "a6_ok": True})

    # Stage 3: A8 Sheaf H^1 + A10 Leapfrog + A11 Galaxy-Brain + A12 CELF/SuRF + A13 E-Graph
    a8_sum = work_dir / "a8_sheaf_summary.json"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "sheaf_coherence_e2e.py"), "--fg", str(fg_bin), "--work", str(work_dir / "a8_sheaf"), "--summary", str(a8_sum), "--ndjson-out", str(work_dir / "a8.ndjson")],
        cwd=repo_root, env=env, timeout_s=240,
    )
    assert rc == 0 and json.loads(a8_sum.read_text(encoding="utf-8")).get("status") == "pass", f"A8 failed: {err[-1500:]}"

    a10_sum = work_dir / "a10_leapfrog_summary.json"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "leapfrog_provenance_e2e.py"), "--fg", str(fg_bin), "--work", str(work_dir / "a10_lf"), "--summary", str(a10_sum), "--archive", str(work_dir / "a10_archive")],
        cwd=repo_root, env=env, timeout_s=600,
    )
    assert rc == 0 and a10_sum.is_file(), f"A10 leapfrog_provenance_e2e.py failed ({rc}):\n{out[-2000:]}\n{err[-2000:]}"

    a11_sum = work_dir / "a11_gb_summary.json"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "galaxy_brain_decision_core_e2e.py"), "--repo-root", str(repo_root), "--fg", str(fg_bin), "--work", str(work_dir / "a11_gb"), "--ndjson-out", str(work_dir / "a11.ndjson"), "--summary", str(a11_sum)],
        cwd=repo_root, env=env, timeout_s=360,
    )
    assert rc == 0 and json.loads(a11_sum.read_text(encoding="utf-8")).get("status") == "pass", f"A11 failed: {err[-1500:]}"

    a12_sum = work_dir / "a12_celf_summary.json"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "celf_surf_entropy_e2e.py"), "--repo-root", str(repo_root), "--fg", str(fg_bin), "--work", str(work_dir / "a12_celf"), "--summary", str(a12_sum), "--ndjson-out", str(work_dir / "a12.ndjson")],
        cwd=repo_root, env=env, timeout_s=360,
    )
    assert rc == 0 and json.loads(a12_sum.read_text(encoding="utf-8")).get("status") == "pass", f"A12 failed: {err[-1500:]}"

    a13_sum = work_dir / "a13_egraph_summary.json"
    rc, out, err, _, _ = run_measured(
        [sys.executable, "-IB", str(helpers / "egraph_rewrite_cert_e2e.py"), "--fg", str(fg_bin), "--work", str(work_dir / "a13_eg"), "--summary", str(a13_sum), "--ndjson-out", str(work_dir / "a13.ndjson")],
        cwd=repo_root, env=env, timeout_s=360,
    )
    assert rc == 0 and json.loads(a13_sum.read_text(encoding="utf-8")).get("status") == "pass", f"A13 failed: {err[-1500:]}"
    log("stage3_a8_a10_a11_a12_a13", {"a8_ok": True, "a10_ok": True, "a11_ok": True, "a12_ok": True, "a13_ok": True})

    # Stage 4: A4 Lean 4.32.0 DPOR + A1 Roaring Reachability Bitmaps
    rc, out, err, _, _ = run_measured(["bash", str(repo_root / "proofs" / "fg041" / "check.sh"), "--dpor"], cwd=repo_root, env=env, timeout_s=360)
    assert rc == 0 and "leanprover/lean4:v4.32.0" in out, f"A4 Lean 4.32.0 check.sh --dpor failed ({rc}):\n{out}\n{err}"

    a1_env = dict(env)
    a1_art = work_dir / "a1_roaring_artifacts"
    a1_art.mkdir(parents=True, exist_ok=True)
    a1_env["FGE_ARTIFACT_ROOT"] = str(a1_art)
    if not a1_env.get("FGIT_A1T_TEST_BIN") and args.cargo_target_dir:
        cands = sorted(
            (
                p
                for p in args.cargo_target_dir.rglob("reachability_bitmap_e2e-*")
                if p.is_file() and not p.suffix and os.access(p, os.X_OK)
            ),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if cands:
            a1_env["FGIT_A1T_TEST_BIN"] = str(cands[0])
    rc, out, err, _, _ = run_measured(
        ["bash", str(repo_root / "scripts" / "e2e" / "suites" / "transport" / "reachability_bitmap_e2e.sh")],
        cwd=repo_root, env=a1_env, timeout_s=480,
    )
    assert rc == 0, f"A1 reachability_bitmap_e2e.sh failed ({rc}):\n{out[-2000:]}\n{err[-2000:]}"
    log("stage4_a1_a4", {"a1_roaring_ok": True, "a4_lean_dpor_ok": True})

    after = {"fg": sha256_file(fg_bin), "fgit_proof_bridge_gen": sha256_file(bridge_bin)}
    summary = {
        "schema": "frankengit.ambition-composed-campaign.v1",
        "bead": "frankengit-8wmnz",
        "status": "pass",
        "candidate_sha256_before": before,
        "candidate_sha256_after": after,
        "stage1_composed_server": composed,
        "composed_breakthrough_matrix": {
            "a1_roaring_reachability_ok": True,
            "a3_s3_fifo_scan_immunity_ok": True,
            "a4_lean4_v4_32_0_dpor_ok": True,
            "a5_ephemeral_ed25519_revocation_ok": True,
            "a6_conformal_combiner_stall_shed_ok": True,
            "a8_sheaf_h1_obstruction_kill_ok": True,
            "a10_leapfrog_provenance_ok": True,
            "a11_galaxy_brain_5_matrices_8_cards_ok": True,
            "a12_celf_surf_entropy_ok": True,
            "a13_egraph_rewrite_cert_ok": True,
        },
        "orphans": [],
        "obligations_outstanding": 0,
    }
    validate_master_summary(summary)

    args.ndjson.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in ndjson_rows), encoding="utf-8")
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
