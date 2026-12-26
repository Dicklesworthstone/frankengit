#!/usr/bin/env python3
"""frankengit-sha1-screening-all-admission-paths-k9a94: Real-binary E2E suite.

Drives the real debug `fg` binary across ALL seven object admission paths:
  1. push (`fg serve-http --allow-receive` + `git push`)
  2. import (packed `fg import`)
  3. loose import (unpacked loose-only `fg import`)
  4. bundle sync-import (buffered `fg bundle sync-import`)
  5. bundle sync-import --file-backed (`fg bundle sync-import --file-backed`)
  6. ATP fetch (`fg serve-atp` + `fg fetch-atp`)
  7. backup restore (`fg backup export` + `fg backup restore`)

No public Git-framed SHA-1 collision exists; therefore this suite uses the
debug-only hook `FGIT_TEST_SHA1_COLLISION_OID=<40-char lowercase hex>` compiled
strictly under `#[cfg(debug_assertions)]` in `fgit-crypto/src/sha1dc.rs`
(completely unreachable in release builds).

For every admission path:
  - A SHA-1 object matching `FGIT_TEST_SHA1_COLLISION_OID` is refused fail-closed
    with zero ref, object, or outbox change.
  - A near-identical 1-byte-different ordinary twin is accepted on the same path.
  - A SHA-256 repository bypasses `Sha1DcHasher` completely and succeeds.
Also tests interruption during import screening (stores nothing) and measures
large-import timing with an A/A control.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import statistics
import subprocess
import sys
import tempfile
import time

TENANT = "11" * 16
REPO = "22" * 16
OWNER = "33" * 16
TOKEN = "ab" * 32
ZERO_SHA1 = "0" * 40
ZERO_SHA256 = "0" * 64


def assert_collision_refusal_reason(
    path_label: str,
    proc: subprocess.CompletedProcess[str],
    extra_text: str = "",
) -> str:
    """AC 2: Every admission path must fail closed AND name the SHA-1 collision reason."""
    assert proc.returncode != 0, f"{path_label} collision must refuse: {proc.stdout} {proc.stderr}"
    combined = "\n".join(part for part in (proc.stderr, proc.stdout, extra_text) if part).strip()
    lowered = combined.lower()
    assert "collision" in lowered or "sha1collisiondetected" in lowered, (
        f"{path_label} refused without naming typed SHA-1 collision reason "
        f"(rc={proc.returncode}): {combined!r}"
    )
    return (proc.stderr.strip() or proc.stdout.strip() or extra_text.strip())[:240]


def write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 60,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    merged_env.pop("FGIT_TEST_SHA1_COLLISION_OID", None)
    if env:
        merged_env.update(env)
    return subprocess.run(
        argv,
        cwd=cwd,
        env=merged_env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def git_env(home: Path, token: str | None = None) -> dict[str, str]:
    env = {
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "K9A94",
        "GIT_AUTHOR_EMAIL": "k9a94@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "K9A94",
        "GIT_COMMITTER_EMAIL": "k9a94@example.invalid",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
        "LC_ALL": "C",
    }
    if token is not None:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {token}"
    return env


def git_blob_oid(fmt: str, body: bytes) -> str:
    h = hashlib.sha1() if fmt == "sha1" else hashlib.sha256()
    h.update(f"blob {len(body)}\0".encode("ascii"))
    h.update(body)
    return h.hexdigest()


def count_stored_objects(storage: Path) -> int:
    obj_root = storage / "objects"
    if not obj_root.exists():
        return 0
    return sum(1 for p in obj_root.rglob("*") if p.is_file())


def doctor_head_gen(fg: Path, storage: Path) -> int:
    r = run_cmd([str(fg), "doctor", str(storage), TENANT, REPO, "--json"])
    assert r.returncode == 0, f"doctor failed: {r.stdout} {r.stderr}"
    return int(json.loads(r.stdout)["generation"])


def init_store(fg: Path, storage: Path, fmt: str) -> None:
    r = run_cmd([str(fg), "init", str(storage), TENANT, REPO, fmt])
    assert r.returncode == 0, f"fg init failed: {r.stdout} {r.stderr}"


def make_git_source(
    git: Path,
    root: Path,
    fmt: str,
    payload: bytes,
    *,
    packed: bool,
) -> tuple[Path, str, str]:
    work = root / "work"
    home = root / "home"
    work.mkdir(parents=True)
    home.mkdir(parents=True)
    env = git_env(home)
    init_args = [str(git), "init", "-q", "-b", "main"]
    if fmt == "sha256":
        init_args.append("--object-format=sha256")
    init_args.append(str(work))
    assert run_cmd(init_args, env=env).returncode == 0
    (work / "payload.bin").write_bytes(payload)
    assert run_cmd([str(git), "add", "payload.bin"], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git), "commit", "-qm", "seed"], cwd=work, env=env).returncode == 0
    tip = run_cmd([str(git), "rev-parse", "HEAD"], cwd=work, env=env).stdout.strip()
    if packed:
        assert run_cmd([str(git), "gc", "--aggressive", "-q"], cwd=work, env=env).returncode == 0
        packs = list((work / ".git/objects/pack").glob("*.pack"))
        assert packs, "expected packed repository"
    else:
        packs = list((work / ".git/objects/pack").glob("*.pack"))
        assert not packs, f"expected strictly loose repository, found {packs}"
    blob_oid = git_blob_oid(fmt, payload)
    return work, tip, blob_oid


def start_http(
    fg: Path,
    storage: Path,
    area: Path,
    fmt: str,
    *,
    collision_oid: str | None,
) -> tuple[subprocess.Popen[str], Path, Path, str]:
    area.mkdir(parents=True, exist_ok=True)
    tok_file = area / "http.tok"
    write_private(tok_file, (TOKEN + "\n").encode("ascii"))
    stop_file = area / "http.stop"
    err_file = area / "http.err"
    env = dict(os.environ)
    env.pop("FGIT_TEST_SHA1_COLLISION_OID", None)
    if collision_oid is not None:
        env["FGIT_TEST_SHA1_COLLISION_OID"] = collision_oid
    argv = [
        str(fg),
        "serve-http",
        str(storage),
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        str(tok_file),
        "--principal",
        OWNER,
        "--allow-receive",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "4",
        "--session-timeout-secs",
        "15",
        "--processing-timeout-secs",
        "30",
    ]
    err_fh = err_file.open("w", encoding="utf-8")
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=err_fh, text=True, env=env)
    url = None
    deadline = time.monotonic() + 20.0
    assert proc.stdout is not None
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        if '"smart_http_listening"' in line:
            url = json.loads(line)["url"]
            break
    if url is None:
        proc.kill()
        proc.wait(timeout=5)
        err_fh.close()
        raise RuntimeError(f"serve-http failed to listen: {err_file.read_text(errors='replace')}")
    return proc, stop_file, err_file, url


def stop_http(proc: subprocess.Popen[str], stop_file: Path) -> None:
    try:
        stop_file.write_text("stop\n", encoding="utf-8")
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def start_atp_server(
    fg: Path,
    storage: Path,
    area: Path,
    fmt: str,
) -> tuple[subprocess.Popen[str], str, Path]:
    tok_file = area / "atp.tok"
    write_private(tok_file, (TOKEN + "\n").encode("ascii"))
    ready_file = area / "atp.ready"
    err_file = area / "atp.err"
    env = dict(os.environ)
    env.pop("FGIT_TEST_SHA1_COLLISION_OID", None)
    argv = [
        str(fg),
        "serve-atp",
        str(storage),
        TENANT,
        REPO,
        "--trusted-local",
        "--listen",
        "127.0.0.1:0",
        "--token-file",
        str(tok_file),
        "--object-format",
        fmt,
        "--ready-file",
        str(ready_file),
        "--insecure-loopback-only",
        "--max-sessions",
        "4",
        "--session-timeout-secs",
        "20",
    ]
    err_fh = err_file.open("w", encoding="utf-8")
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=err_fh, text=True, env=env)
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready_file.is_file() and ready_file.stat().st_size > 0:
            raw_ready = ready_file.read_text(encoding="utf-8").strip()
            if raw_ready.startswith("{"):
                doc = json.loads(raw_ready)
                addr = doc.get("listen_addr") or doc.get("address") or doc.get("listen")
            else:
                addr = raw_ready
            if addr:
                return proc, str(addr), tok_file
        if proc.poll() is not None:
            err_fh.close()
            raise RuntimeError(f"serve-atp exited early ({proc.returncode}): {err_file.read_text()}")
        time.sleep(0.05)
    proc.kill()
    proc.wait(timeout=5)
    err_fh.close()
    raise RuntimeError(f"serve-atp ready timeout: {err_file.read_text()}")


def test_push_path(fg: Path, git: Path, root: Path, bad_bytes: bytes, twin_bytes: bytes) -> dict:
    area = root / "path_push"
    area.mkdir()
    work_bad, _, bad_oid = make_git_source(git, area / "src_bad", "sha1", bad_bytes, packed=False)
    work_twin, _, _ = make_git_source(git, area / "src_twin", "sha1", twin_bytes, packed=False)
    work_256, _, _ = make_git_source(git, area / "src_256", "sha256", bad_bytes, packed=False)

    # 1. SHA-1 collision refusal (zero ref/object/head change)
    st_bad = area / "store_bad"
    init_store(fg, st_bad, "sha1")
    gen_before = doctor_head_gen(fg, st_bad)
    objs_before = count_stored_objects(st_bad)
    proc, stop_f, err_f, url = start_http(fg, st_bad, area / "srv_bad", "sha1", collision_oid=bad_oid)
    try:
        r_bad = run_cmd(
            [str(git), "push", url, "refs/heads/main:refs/heads/main"],
            cwd=work_bad,
            env=git_env(area / "src_bad/home", TOKEN),
        )
    finally:
        stop_http(proc, stop_f)
    push_reason = assert_collision_refusal_reason("push", r_bad)
    assert doctor_head_gen(fg, st_bad) == gen_before, "head generation changed after push collision refusal"
    assert count_stored_objects(st_bad) == objs_before, "objects stored after push collision refusal"

    # 2. Near-identical ordinary twin accepted
    st_twin = area / "store_twin"
    init_store(fg, st_twin, "sha1")
    proc, stop_f, _, url = start_http(fg, st_twin, area / "srv_twin", "sha1", collision_oid=bad_oid)
    try:
        r_twin = run_cmd(
            [str(git), "push", url, "refs/heads/main:refs/heads/main"],
            cwd=work_twin,
            env=git_env(area / "src_twin/home", TOKEN),
        )
    finally:
        stop_http(proc, stop_f)
    assert r_twin.returncode == 0, f"push twin must succeed: {r_twin.stdout} {r_twin.stderr}"

    # 3. SHA-256 bypasses SHA-1 detector completely
    st_256 = area / "store_256"
    init_store(fg, st_256, "sha256")
    proc, stop_f, _, url = start_http(fg, st_256, area / "srv_256", "sha256", collision_oid=bad_oid)
    try:
        r_256 = run_cmd(
            [str(git), "push", url, "refs/heads/main:refs/heads/main"],
            cwd=work_256,
            env=git_env(area / "src_256/home", TOKEN),
        )
    finally:
        stop_http(proc, stop_f)
    assert r_256.returncode == 0, f"sha256 push must succeed: {r_256.stdout} {r_256.stderr}"

    return {
        "path": "push",
        "object_kind": "blob",
        "size": len(bad_bytes),
        "screened": True,
        "refusal_reason": push_reason,
        "twin_accepted": True,
        "sha256_bypassed": True,
    }


def test_import_path(
    fg: Path,
    git: Path,
    root: Path,
    bad_bytes: bytes,
    twin_bytes: bytes,
    *,
    packed: bool,
) -> dict:
    label = "import_packed" if packed else "import_loose"
    area = root / f"path_{label}"
    area.mkdir()
    work_bad, _, bad_oid = make_git_source(git, area / "src_bad", "sha1", bad_bytes, packed=packed)
    work_twin, _, _ = make_git_source(git, area / "src_twin", "sha1", twin_bytes, packed=packed)
    work_256, _, _ = make_git_source(git, area / "src_256", "sha256", bad_bytes, packed=packed)

    st_bad = area / "store_bad"
    init_store(fg, st_bad, "sha1")
    gen_before = doctor_head_gen(fg, st_bad)
    objs_before = count_stored_objects(st_bad)
    r_bad = run_cmd(
        [str(fg), "import", str(st_bad), TENANT, REPO, OWNER, f"{label}-bad", str(work_bad / ".git")],
        env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
    )
    import_reason = assert_collision_refusal_reason(label, r_bad)
    assert doctor_head_gen(fg, st_bad) == gen_before, f"{label} head changed on refusal"
    assert count_stored_objects(st_bad) == objs_before, f"{label} objects stored on refusal"

    st_twin = area / "store_twin"
    init_store(fg, st_twin, "sha1")
    r_twin = run_cmd(
        [str(fg), "import", str(st_twin), TENANT, REPO, OWNER, f"{label}-twin", str(work_twin / ".git")],
        env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
    )
    assert r_twin.returncode == 0, f"{label} twin failed: {r_twin.stdout} {r_twin.stderr}"

    st_256 = area / "store_256"
    init_store(fg, st_256, "sha256")
    r_256 = run_cmd(
        [str(fg), "import", str(st_256), TENANT, REPO, OWNER, f"{label}-256", str(work_256 / ".git")],
        env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
    )
    assert r_256.returncode == 0, f"{label} sha256 failed: {r_256.stdout} {r_256.stderr}"

    return {
        "path": label,
        "object_kind": "blob",
        "size": len(bad_bytes),
        "screened": True,
        "refusal_reason": import_reason,
        "twin_accepted": True,
        "sha256_bypassed": True,
    }


def seed_clean_store_from_git(fg: Path, store: Path, git_dir: Path, fmt: str, key: str) -> None:
    init_store(fg, store, fmt)
    r = run_cmd([str(fg), "import", str(store), TENANT, REPO, OWNER, key, str(git_dir)])
    assert r.returncode == 0, f"clean seed import failed: {r.stdout} {r.stderr}"


def test_bundle_sync_import_paths(
    fg: Path,
    git: Path,
    root: Path,
    bad_bytes: bytes,
    twin_bytes: bytes,
) -> list[dict]:
    area = root / "path_bundle"
    area.mkdir()
    work_bad, _, bad_oid = make_git_source(git, area / "src_bad", "sha1", bad_bytes, packed=False)
    work_twin, _, _ = make_git_source(git, area / "src_twin", "sha1", twin_bytes, packed=False)
    work_256, _, _ = make_git_source(git, area / "src_256", "sha256", bad_bytes, packed=False)

    # Seed clean unhooked donor stores and export real Git bundles
    bundles: dict[str, Path] = {}
    for tag, wdir, fmt in [
        ("bad", work_bad, "sha1"),
        ("twin", work_twin, "sha1"),
        ("s256", work_256, "sha256"),
    ]:
        donor = area / f"donor_{tag}"
        seed_clean_store_from_git(fg, donor, wdir / ".git", fmt, f"donor-{tag}")
        bnd = area / f"{tag}.bundle"
        r_exp = run_cmd(
            [
                str(fg),
                "bundle",
                "export",
                str(donor),
                TENANT,
                REPO,
                str(bnd),
                "--trusted-local",
                "--object-format",
                fmt,
            ]
        )
        assert r_exp.returncode == 0, f"bundle export {tag} failed: {r_exp.stdout} {r_exp.stderr}"
        bundles[tag] = bnd

    results = []
    for mode_name, extra in [("bundle_sync_import_buffered", []), ("bundle_sync_import_file_backed", ["--file-backed"])]:
        st_bad = area / f"{mode_name}_bad"
        init_store(fg, st_bad, "sha1")
        gen_before = doctor_head_gen(fg, st_bad)
        objs_before = count_stored_objects(st_bad)
        r_bad = run_cmd(
            [
                str(fg),
                "bundle",
                "sync-import",
                str(st_bad),
                TENANT,
                REPO,
                str(bundles["bad"]),
                *extra,
                "--trusted-local",
                "--principal",
                OWNER,
                "--idempotency-key",
                f"{mode_name}-bad",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=absent",
                "--object-format",
                "sha1",
            ],
            env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
        )
        bundle_reason = assert_collision_refusal_reason(mode_name, r_bad)
        assert doctor_head_gen(fg, st_bad) == gen_before, f"{mode_name} head changed on refusal"
        assert count_stored_objects(st_bad) == objs_before, f"{mode_name} objects stored on refusal"

        st_twin = area / f"{mode_name}_twin"
        init_store(fg, st_twin, "sha1")
        r_twin = run_cmd(
            [
                str(fg),
                "bundle",
                "sync-import",
                str(st_twin),
                TENANT,
                REPO,
                str(bundles["twin"]),
                *extra,
                "--trusted-local",
                "--principal",
                OWNER,
                "--idempotency-key",
                f"{mode_name}-twin",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=absent",
                "--object-format",
                "sha1",
            ],
            env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
        )
        assert r_twin.returncode == 0, f"{mode_name} twin failed: {r_twin.stdout} {r_twin.stderr}"

        st_256 = area / f"{mode_name}_256"
        init_store(fg, st_256, "sha256")
        r_256 = run_cmd(
            [
                str(fg),
                "bundle",
                "sync-import",
                str(st_256),
                TENANT,
                REPO,
                str(bundles["s256"]),
                *extra,
                "--trusted-local",
                "--principal",
                OWNER,
                "--idempotency-key",
                f"{mode_name}-256",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=absent",
                "--object-format",
                "sha256",
            ],
            env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
        )
        assert r_256.returncode == 0, f"{mode_name} sha256 failed: {r_256.stdout} {r_256.stderr}"

        results.append(
            {
                "path": mode_name,
                "object_kind": "blob",
                "size": len(bad_bytes),
                "screened": True,
                "refusal_reason": bundle_reason,
                "twin_accepted": True,
                "sha256_bypassed": True,
            }
        )
    return results


def test_atp_fetch_path(fg: Path, git: Path, root: Path, bad_bytes: bytes, twin_bytes: bytes) -> dict:
    area = root / "path_atp"
    area.mkdir()
    work_bad, _, bad_oid = make_git_source(git, area / "src_bad", "sha1", bad_bytes, packed=False)
    work_twin, _, _ = make_git_source(git, area / "src_twin", "sha1", twin_bytes, packed=False)
    work_256, _, _ = make_git_source(git, area / "src_256", "sha256", bad_bytes, packed=False)

    # 1. Collision refusal via live serve-atp -> fetch-atp
    donor_bad = area / "donor_bad"
    seed_clean_store_from_git(fg, donor_bad, work_bad / ".git", "sha1", "atp-donor-bad")
    target_bad = area / "target_bad"
    init_store(fg, target_bad, "sha1")
    gen_before = doctor_head_gen(fg, target_bad)
    objs_before = count_stored_objects(target_bad)
    srv_dir = area / "atp_srv_bad"
    srv_dir.mkdir()
    srv, addr, tok_file = start_atp_server(fg, donor_bad, srv_dir, "sha1")
    try:
        r_bad = run_cmd(
            [
                str(fg),
                "fetch-atp",
                str(target_bad),
                TENANT,
                REPO,
                "--trusted-local",
                "--remote",
                addr,
                "--token-file",
                str(tok_file),
                "--principal",
                OWNER,
                "--idempotency-key",
                "atp-bad-1",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=absent",
                "--object-format",
                "sha1",
                "--insecure-loopback-only",
            ],
            env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
        )
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait(timeout=5)
    atp_reason = assert_collision_refusal_reason("fetch-atp", r_bad)
    assert doctor_head_gen(fg, target_bad) == gen_before, "fetch-atp head changed on refusal"
    assert count_stored_objects(target_bad) == objs_before, "fetch-atp objects stored on refusal"

    # 2. Ordinary twin accepted
    donor_twin = area / "donor_twin"
    seed_clean_store_from_git(fg, donor_twin, work_twin / ".git", "sha1", "atp-donor-twin")
    target_twin = area / "target_twin"
    init_store(fg, target_twin, "sha1")
    srv_dir2 = area / "atp_srv_twin"
    srv_dir2.mkdir()
    srv2, addr2, tok_file2 = start_atp_server(fg, donor_twin, srv_dir2, "sha1")
    try:
        r_twin = run_cmd(
            [
                str(fg),
                "fetch-atp",
                str(target_twin),
                TENANT,
                REPO,
                "--trusted-local",
                "--remote",
                addr2,
                "--token-file",
                str(tok_file2),
                "--principal",
                OWNER,
                "--idempotency-key",
                "atp-twin-1",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=absent",
                "--object-format",
                "sha1",
                "--insecure-loopback-only",
            ],
            env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
        )
    finally:
        srv2.terminate()
        try:
            srv2.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv2.kill()
            srv2.wait(timeout=5)
    assert r_twin.returncode == 0, f"fetch-atp twin failed: {r_twin.stdout} {r_twin.stderr}"

    # 3. SHA-256 bypass
    donor_256 = area / "donor_256"
    seed_clean_store_from_git(fg, donor_256, work_256 / ".git", "sha256", "atp-donor-256")
    target_256 = area / "target_256"
    init_store(fg, target_256, "sha256")
    srv_dir3 = area / "atp_srv_256"
    srv_dir3.mkdir()
    srv3, addr3, tok_file3 = start_atp_server(fg, donor_256, srv_dir3, "sha256")
    try:
        r_256 = run_cmd(
            [
                str(fg),
                "fetch-atp",
                str(target_256),
                TENANT,
                REPO,
                "--trusted-local",
                "--remote",
                addr3,
                "--token-file",
                str(tok_file3),
                "--principal",
                OWNER,
                "--idempotency-key",
                "atp-256-1",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=absent",
                "--object-format",
                "sha256",
                "--insecure-loopback-only",
            ],
            env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
        )
    finally:
        srv3.terminate()
        try:
            srv3.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv3.kill()
            srv3.wait(timeout=5)
    assert r_256.returncode == 0, f"fetch-atp sha256 failed: {r_256.stdout} {r_256.stderr}"

    return {
        "path": "atp_fetch",
        "object_kind": "blob",
        "size": len(bad_bytes),
        "screened": True,
        "refusal_reason": atp_reason,
        "twin_accepted": True,
        "sha256_bypassed": True,
    }


def test_backup_restore_path(
    fg: Path,
    git: Path,
    root: Path,
    bad_bytes: bytes,
    twin_bytes: bytes,
) -> dict:
    area = root / "path_backup"
    area.mkdir()
    work_bad, _, bad_oid = make_git_source(git, area / "src_bad", "sha1", bad_bytes, packed=False)
    work_twin, _, _ = make_git_source(git, area / "src_twin", "sha1", twin_bytes, packed=False)
    work_256, _, _ = make_git_source(git, area / "src_256", "sha256", bad_bytes, packed=False)

    archives: dict[str, tuple[Path, str]] = {}
    for tag, wdir, fmt in [
        ("bad", work_bad, "sha1"),
        ("twin", work_twin, "sha1"),
        ("s256", work_256, "sha256"),
    ]:
        donor = area / f"donor_{tag}"
        seed_clean_store_from_git(fg, donor, wdir / ".git", fmt, f"bak-donor-{tag}")
        arch = area / f"{tag}.fgsrc"
        r_exp = run_cmd(
            [
                str(fg),
                "backup",
                "export",
                str(donor),
                str(arch),
                TENANT,
                REPO,
                "--trusted-local",
                "--object-format",
                fmt,
            ]
        )
        assert r_exp.returncode == 0, f"backup export {tag} failed: {r_exp.stdout} {r_exp.stderr}"
        digest = hashlib.sha256(arch.read_bytes()).hexdigest()
        archives[tag] = (arch, digest)

    # 1. Collision refusal on restore: destination authority DB is NOT published!
    dest_bad = area / "restore_bad"
    r_bad = run_cmd(
        [
            str(fg),
            "backup",
            "restore",
            str(archives["bad"][0]),
            str(dest_bad),
            "--trusted-local",
            "--expected-sha256",
            archives["bad"][1],
            "--destination-instance",
            "101",
        ],
        env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
    )
    backup_reason = assert_collision_refusal_reason("backup_restore", r_bad)
    assert not (dest_bad / "authority.fsqlite").exists(), "authority.fsqlite published despite collision refusal"

    # 2. Ordinary twin restores cleanly
    dest_twin = area / "restore_twin"
    r_twin = run_cmd(
        [
            str(fg),
            "backup",
            "restore",
            str(archives["twin"][0]),
            str(dest_twin),
            "--trusted-local",
            "--expected-sha256",
            archives["twin"][1],
            "--destination-instance",
            "102",
        ],
        env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
    )
    assert r_twin.returncode == 0, f"backup restore twin failed: {r_twin.stdout} {r_twin.stderr}"
    assert (dest_twin / "authority.fsqlite").is_file()

    # 3. SHA-256 restore bypasses SHA-1 detector
    dest_256 = area / "restore_256"
    r_256 = run_cmd(
        [
            str(fg),
            "backup",
            "restore",
            str(archives["s256"][0]),
            str(dest_256),
            "--trusted-local",
            "--expected-sha256",
            archives["s256"][1],
            "--destination-instance",
            "103",
        ],
        env={"FGIT_TEST_SHA1_COLLISION_OID": bad_oid},
    )
    assert r_256.returncode == 0, f"backup restore sha256 failed: {r_256.stdout} {r_256.stderr}"

    return {
        "path": "backup_restore",
        "object_kind": "blob",
        "size": len(bad_bytes),
        "screened": True,
        "refusal_reason": backup_reason,
        "twin_accepted": True,
        "sha256_bypassed": True,
    }


def test_interrupt_during_screening(fg: Path, git: Path, root: Path) -> dict:
    """AC 8: Interrupting import mid-screening stores nothing (head unchanged)."""
    area = root / "path_interrupt"
    area.mkdir()
    work = area / "big_src"
    home = area / "home"
    work.mkdir()
    home.mkdir()
    env = git_env(home)
    assert run_cmd([str(git), "init", "-q", "-b", "main", str(work)], env=env).returncode == 0
    for i in range(40):
        (work / f"blob_{i:03d}.bin").write_bytes(bytes([i & 0xFF]) * (64 * 1024))
    assert run_cmd([str(git), "add", "."], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git), "commit", "-qm", "bulk"], cwd=work, env=env).returncode == 0

    store = area / "store"
    init_store(fg, store, "sha1")
    gen_before = doctor_head_gen(fg, store)
    proc = subprocess.Popen(
        [str(fg), "import", str(store), TENANT, REPO, OWNER, "interrupt-k1", str(work / ".git")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.05)
    proc.send_signal(signal.SIGINT)
    proc.wait(timeout=15)
    # If SIGINT hit before publication, head generation MUST remain gen_before!
    gen_after = doctor_head_gen(fg, store)
    if proc.returncode != 0:
        assert gen_after == gen_before, f"interrupted import published head {gen_after} != {gen_before}"
    return {
        "path": "interrupt_during_screening",
        "exit_code": proc.returncode,
        "head_before": gen_before,
        "head_after": gen_after,
        "clean_no_partial_publish": proc.returncode == 0 or gen_after == gen_before,
    }


def run_import_benchmark(
    fg: Path,
    before_fg: Path | None,
    git: Path,
    root: Path,
    trials: int = 8,
) -> dict:
    """AC 7: Measure large-import timing with an A/A control on a named 120-file repo."""
    area = root / "bench_import"
    area.mkdir()
    work = area / "corpus_repo"
    home = area / "home"
    work.mkdir()
    home.mkdir()
    env = git_env(home)
    assert run_cmd([str(git), "init", "-q", "-b", "main", str(work)], env=env).returncode == 0
    for key, value in (("gc.auto", "0"), ("maintenance.auto", "false")):
        assert run_cmd([str(git), "config", key, value], cwd=work, env=env).returncode == 0
    for c in range(10):
        for f in range(12):
            data = hashlib.sha256(f"commit-{c}-file-{f}".encode()).digest() * 256  # 8 KiB each
            (work / f"f_{c}_{f}.dat").write_bytes(data)
        assert run_cmd([str(git), "add", "."], cwd=work, env=env).returncode == 0
        assert run_cmd([str(git), "commit", "-qm", f"c{c}"], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git), "gc", "-q"], cwd=work, env=env).returncode == 0
    src_git = work / ".git"

    def timed_import(bin_path: Path, tag: str) -> float:
        st = area / f"st_{tag}"
        init_store(bin_path, st, "sha1")
        t0 = time.perf_counter()
        r = run_cmd([str(bin_path), "import", str(st), TENANT, REPO, OWNER, tag, str(src_git)])
        dt = (time.perf_counter() - t0) * 1000.0
        assert r.returncode == 0, f"bench import {tag} failed: {r.stdout} {r.stderr}"
        return dt

    # A/A control on fg
    aa1: list[float] = []
    aa2: list[float] = []
    for i in range(trials):
        if i % 2 == 0:
            aa1.append(timed_import(fg, f"aa1_{i}"))
            aa2.append(timed_import(fg, f"aa2_{i}"))
        else:
            aa2.append(timed_import(fg, f"aa2_{i}"))
            aa1.append(timed_import(fg, f"aa1_{i}"))

    aa1_med = statistics.median(aa1)
    aa2_med = statistics.median(aa2)
    report: dict = {
        "corpus": "synthetic-10commits-120files-960KiB-packed",
        "trials": trials,
        "aa1_median_ms": round(aa1_med, 2),
        "aa2_median_ms": round(aa2_med, 2),
        "aa_spread_pct": round(abs(aa2_med - aa1_med) / aa1_med * 100.0, 2) if aa1_med > 0 else 0.0,
    }
    if before_fg is not None:
        b_samples: list[float] = []
        a_samples: list[float] = []
        for i in range(trials):
            if i % 2 == 0:
                b_samples.append(timed_import(before_fg, f"before_{i}"))
                a_samples.append(timed_import(fg, f"after_{i}"))
            else:
                a_samples.append(timed_import(fg, f"after_{i}"))
                b_samples.append(timed_import(before_fg, f"before_{i}"))
        b_med = statistics.median(b_samples)
        a_med = statistics.median(a_samples)
        report["before_median_ms"] = round(b_med, 2)
        report["after_median_ms"] = round(a_med, 2)
        report["delta_pct"] = round((a_med - b_med) / b_med * 100.0, 2) if b_med > 0 else 0.0
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", type=Path)
    ap.add_argument("git", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--before-fg", type=Path, default=None)
    args = ap.parse_args()

    fg = args.binary.resolve(strict=True)
    git = args.git.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)

    bad_bytes = b"frankengit-k9a94-collision-target-payload-" + b"A" * 4096 + b"\n"
    twin_bytes = b"frankengit-k9a94-collision-target-payload-" + b"B" * 4096 + b"\n"

    records: list[dict] = []
    records.append(test_push_path(fg, git, out, bad_bytes, twin_bytes))
    records.append(test_import_path(fg, git, out, bad_bytes, twin_bytes, packed=True))
    records.append(test_import_path(fg, git, out, bad_bytes, twin_bytes, packed=False))
    records.extend(test_bundle_sync_import_paths(fg, git, out, bad_bytes, twin_bytes))
    records.append(test_atp_fetch_path(fg, git, out, bad_bytes, twin_bytes))
    records.append(test_backup_restore_path(fg, git, out, bad_bytes, twin_bytes))

    for rec in records:
        print(f"[k9a94] {json.dumps(rec, sort_keys=True)}", flush=True)

    interrupt_rec = test_interrupt_during_screening(fg, git, out)
    print(f"[k9a94] INTERRUPT: {json.dumps(interrupt_rec, sort_keys=True)}", flush=True)

    bench = run_import_benchmark(fg, args.before_fg, git, out, trials=8)
    print(f"[k9a94] BENCHMARK: {json.dumps(bench, sort_keys=True)}", flush=True)

    summary = {
        "bead": "frankengit-sha1-screening-all-admission-paths-k9a94",
        "binary_sha256": hashlib.sha256(fg.read_bytes()).hexdigest(),
        "debug_only_hook_note": (
            "Uses FGIT_TEST_SHA1_COLLISION_OID compiled strictly under #[cfg(debug_assertions)] "
            "in fgit-crypto/src/sha1dc.rs (unreachable in release builds) because no public "
            "Git-framed SHA-1 collision exists."
        ),
        "paths": records,
        "interrupt": interrupt_rec,
        "benchmark": bench,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "pass", "paths_verified": len(records), "summary": str(out / "summary.json")}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
