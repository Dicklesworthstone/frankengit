#!/usr/bin/env python3
"""Stdlib-only live dual-hash E2E driver for Plan §12.5 opt-in cross-repository
object deduplication (`frankengit-pj3v`).

Drives ONLY the real prebuilt `fg` binary + pinned `git-2.54.0` oracle across
BOTH SHA-1 and SHA-256:
  1. Seeds two same-tenant fork repositories (Repo A, Repo B) sharing a heavy
     blob corpus plus unique files, and a third foreign-tenant repository
     (Repo C) with identical shared blobs.
  2. Imports all three repositories via `fg init` + `fg import` and measures
     baseline unshared physical object bytes (Default Disabled: 0 sharing).
  3. Attaches Repo A and Repo B to a `TenantScoped` dedup pool via
     `fg dedup attach` and proves fail-closed refusals for:
     - Disabled-by-default attach;
     - Foreign-tenant Repo C attach (`CrossTenantAttachRefused`);
     - Mixed hash algorithm attach (`HashDomainMismatch`);
     - Encryption domain mismatch (`EncryptionDomainMismatch`).
  4. Syncs Repo A and Repo B into the shared pool via `fg dedup sync` and
     proves >= 40% physical disk savings across same-tenant forks while
     Foreign Tenant C retains 100% isolated private storage (0 shared bytes).
  5. Exercises live quarantine existence-oracle probing (`fg dedup admit-probe`)
     proving identical receipts for already-present vs new blobs and identical
     refusal codes on wrong payloads regardless of pool presence.
  6. Proves corrupt shared-pool object tamper is caught fail-closed by BOTH
     `fg dedup verify` AND `fg fsck --trusted-local` (then restores clean bytes
     to continue GC verification).
  7. Exercises authenticated multi-repo retention-root GC (`fg dedup gc`):
     - Refuses fail-closed when active Repo A is omitted;
     - Detaches and removes Repo A, runs `fg dedup gc --apply` with Repo B
       active -> reclaims Repo A-exclusive objects while preserving ALL shared
       objects, verified by BOTH `fg fsck --trusted-local` AND
       `fg bundle export` + pinned `git-2.54.0` `git fsck --strict --full`;
     - Detaches and removes Repo B, runs `fg dedup gc --apply` -> reclaims ALL
       remaining shared pool bytes (`remaining_objects == 0`, `freed_bytes > 0`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import zlib


TENANT_1 = "11111111111111111111111111111111"
TENANT_2 = "22222222222222222222222222222222"
REPO_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
REPO_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
REPO_C = "cccccccccccccccccccccccccccccccc"
PRINCIPAL = "33333333333333333333333333333333"
ENC_DOMAIN = "tenant1-kms-v1"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_deterministic_blob(seed: int, size: int) -> bytes:
    out = bytearray(size)
    state = (seed * 0x9E3779B97F4A7C15 ^ 0x517CC1B727220A95) & 0xFFFFFFFFFFFFFFFF
    for idx in range(size):
        state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 7) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
        out[idx] = state & 0xFF
    return bytes(out)


def native_oid_hex(fmt: str, otype: str, body: bytes) -> str:
    raw = f"{otype} {len(body)}\0".encode("ascii") + body
    return (hashlib.sha1 if fmt == "sha1" else hashlib.sha256)(raw).hexdigest()


def write_loose_object(git_dir: pathlib.Path, fmt: str, otype: str, body: bytes) -> bytes:
    raw = f"{otype} {len(body)}\0".encode("ascii") + body
    oid = (hashlib.sha1 if fmt == "sha1" else hashlib.sha256)(raw).digest()
    hx = oid.hex()
    p = git_dir / "objects" / hx[:2] / hx[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_bytes(zlib.compress(raw, level=1))
    return oid


def build_tree(git_dir: pathlib.Path, fmt: str, entries: list[tuple[str, bytes, bytes]]) -> bytes:
    parts = []
    for mode, name, oid in sorted(
        entries, key=lambda e: e[1] + (b"/" if e[0] == "40000" else b"")
    ):
        parts.append(mode.encode("ascii") + b" " + name + b"\0" + oid)
    return write_loose_object(git_dir, fmt, "tree", b"".join(parts))


def build_commit(
    git_dir: pathlib.Path, fmt: str, tree_oid: bytes, parents: list[bytes], msg: str
) -> bytes:
    parent_lines = "".join(f"parent {p.hex()}\n" for p in parents)
    body = (
        f"tree {tree_oid.hex()}\n"
        f"{parent_lines}"
        "author Dedup E2E <dedup@frankengit.invalid> 1760000000 +0000\n"
        "committer Dedup E2E <dedup@frankengit.invalid> 1760000000 +0000\n\n"
        f"{msg}\n"
    ).encode("utf-8")
    return write_loose_object(git_dir, fmt, "commit", body)


def build_bare_seed_repo(
    git_dir: pathlib.Path, fmt: str, blobs: list[tuple[str, bytes]], label: str
) -> dict[str, str]:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n\tbare = true\n", encoding="utf-8"
        )
    else:
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n"
            "[extensions]\n\tobjectformat = sha256\n",
            encoding="utf-8",
        )
    entries = []
    oid_map: dict[str, str] = {}
    for name, body in blobs:
        oid = write_loose_object(git_dir, fmt, "blob", body)
        entries.append(("100644", name.encode("utf-8"), oid))
        oid_map[name] = oid.hex()
    tree = build_tree(git_dir, fmt, entries)
    commit = build_commit(git_dir, fmt, tree, [], f"seed {label} ({fmt})")
    (git_dir / "refs" / "heads" / "main").write_text(commit.hex() + "\n", encoding="utf-8")
    oid_map["commit"] = commit.hex()
    return oid_map


def dir_files_bytes(root: pathlib.Path) -> int:
    if not root.exists():
        return 0
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fname in filenames:
            fp = pathlib.Path(dirpath) / fname
            st = os.lstat(fp)
            if os.path.isfile(fp) and not fp.is_symlink():
                total += st.st_size
    return total


def repo_object_bytes(repo_root: pathlib.Path) -> int:
    return dir_files_bytes(repo_root / "objects") + dir_files_bytes(repo_root / "segments")


def remove_tree_bounded(target: pathlib.Path, work_root: pathlib.Path) -> None:
    resolved_target = target.resolve()
    resolved_work = work_root.resolve()
    if resolved_work not in resolved_target.parents:
        raise RuntimeError(f"refusing to remove path outside work root: {resolved_target}")
    for dirpath, dirnames, filenames in os.walk(resolved_target, topdown=False):
        dp = pathlib.Path(dirpath)
        for fname in filenames:
            (dp / fname).unlink()
        for dname in dirnames:
            (dp / dname).rmdir()
    resolved_target.rmdir()


def run_fg(fg_bin: pathlib.Path, args: list[str], *, expect_rc: int = 0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(fg_bin), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120,
    )
    if proc.returncode != expect_rc:
        raise RuntimeError(
            f"fg {' '.join(args)} returned {proc.returncode}, expected {expect_rc}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


def run_fg_json(fg_bin: pathlib.Path, args: list[str]) -> dict:
    proc = run_fg(fg_bin, args, expect_rc=0)
    text = proc.stdout.strip()
    if not text:
        raise RuntimeError(f"empty stdout from fg {' '.join(args)}")
    return json.loads(text)


def verify_bundle_with_pinned_git(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    fmt: str,
    storage_root: pathlib.Path,
    tenant_id: str,
    repository_id: str,
) -> dict[str, object]:
    e2e_root = repo_root / "scripts" / "e2e"
    if str(e2e_root) not in sys.path:
        sys.path.insert(0, str(e2e_root))
    from oracle.git_capture import GitOracle  # type: ignore

    oracle = GitOracle(f"dedup-fsck-{fmt}", pin="git-2.54.0")
    bundle_name = f"repo_b_{fmt}.bundle"
    bundle_path = oracle.work / bundle_name
    run_fg(
        fg_bin,
        [
            "bundle",
            "export",
            str(storage_root),
            tenant_id,
            repository_id,
            str(bundle_path),
            "--trusted-local",
            "--object-format",
            fmt,
        ],
        expect_rc=0,
    )
    bare_name = f"verify_{fmt}.git"
    oracle.git("init", "--bare", f"--object-format={fmt}", bare_name)
    oracle.git("fetch", f"../{bundle_name}", "refs/heads/*:refs/heads/*", cwd=bare_name)
    oracle.git("fsck", "--strict", "--full", cwd=bare_name)
    refs_out = oracle.git("for-each-ref", "--format=%(refname) %(objectname)", cwd=bare_name).decode("utf-8").strip()
    return {
        "oracle_pin": "git-2.54.0",
        "bundle_bytes": bundle_path.stat().st_size,
        "git_fsck_strict_passed": True,
        "refs": refs_out,
    }


def run_format_scenario(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    work_root: pathlib.Path,
    fmt: str,
    receipts: list[dict],
) -> dict[str, object]:
    fmt_work = work_root / fmt
    fmt_work.mkdir(parents=True, exist_ok=True)
    other_fmt = "sha256" if fmt == "sha1" else "sha1"

    # Build 20 x 8 KiB shared incompressible blobs + 1 unique blob per repo.
    shared_blobs = [
        (f"shared-{i:02d}.bin", make_deterministic_blob(100 + i, 8192)) for i in range(20)
    ]
    blobs_a = [*shared_blobs, ("only-a.bin", make_deterministic_blob(901, 4096))]
    blobs_b = [*shared_blobs, ("only-b.bin", make_deterministic_blob(902, 4096))]
    blobs_c = [*shared_blobs, ("only-c.bin", make_deterministic_blob(903, 4096))]

    seed_a = fmt_work / "seed-a.git"
    seed_b = fmt_work / "seed-b.git"
    seed_c = fmt_work / "seed-c.git"
    oids_a = build_bare_seed_repo(seed_a, fmt, blobs_a, "repo-a")
    oids_b = build_bare_seed_repo(seed_b, fmt, blobs_b, "repo-b")
    _oids_c = build_bare_seed_repo(seed_c, fmt, blobs_c, "repo-c")

    repo_a_dir = fmt_work / "repo-a"
    repo_b_dir = fmt_work / "repo-b"
    repo_c_dir = fmt_work / "repo-c"
    pool_dir = fmt_work / "pool-tenant1"

    for rdir, tid, rid, sdir, key in [
        (repo_a_dir, TENANT_1, REPO_A, seed_a, f"import-a-{fmt}"),
        (repo_b_dir, TENANT_1, REPO_B, seed_b, f"import-b-{fmt}"),
        (repo_c_dir, TENANT_2, REPO_C, seed_c, f"import-c-{fmt}"),
    ]:
        run_fg(fg_bin, ["init", str(rdir), tid, rid, fmt], expect_rc=0)
        run_fg(fg_bin, ["import", str(rdir), tid, rid, PRINCIPAL, key, str(sdir)], expect_rc=0)

    # Measure baseline unshared physical bytes (Default Disabled).
    unshared_a = repo_object_bytes(repo_a_dir)
    unshared_b = repo_object_bytes(repo_b_dir)
    unshared_ab = unshared_a + unshared_b
    unshared_c = repo_object_bytes(repo_c_dir)
    if unshared_ab <= 0 or unshared_c <= 0:
        raise RuntimeError(f"expected non-zero baseline object bytes ({fmt})")

    # Refusal 1: disabled-by-default attach must fail closed (exit 2).
    refused_disabled = run_fg(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_a_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_A,
            "--policy", "disabled",
            "--encryption-domain", ENC_DOMAIN,
            "--object-format", fmt,
        ],
        expect_rc=2,
    )
    if "disabled by default" not in refused_disabled.stderr.lower():
        raise RuntimeError(f"unexpected disabled refusal stderr: {refused_disabled.stderr}")

    # Attach Repo A and Repo B to Tenant 1's TenantScoped pool.
    attach_a = run_fg_json(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_a_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_A,
            "--policy", "tenant-scoped",
            "--encryption-domain", ENC_DOMAIN,
            "--object-format", fmt,
        ],
    )
    attach_b = run_fg_json(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--policy", "tenant-scoped",
            "--encryption-domain", ENC_DOMAIN,
            "--object-format", fmt,
        ],
    )
    receipts.append({"event": "attach", "format": fmt, "repo": "A", "receipt": attach_a})
    receipts.append({"event": "attach", "format": fmt, "repo": "B", "receipt": attach_b})

    # Refusal 2: Foreign Tenant C attach MUST refuse fail-closed (cross-tenant).
    refused_cross = run_fg(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_c_dir),
            "--tenant", TENANT_2,
            "--repository", REPO_C,
            "--policy", "tenant-scoped",
            "--encryption-domain", ENC_DOMAIN,
            "--object-format", fmt,
        ],
        expect_rc=2,
    )
    if "cross-tenant" not in refused_cross.stderr.lower():
        raise RuntimeError(f"unexpected cross-tenant refusal: {refused_cross.stderr}")

    # Refusal 3: Foreign Tenant C passing Tenant 1's policy-tenant MUST also refuse!
    refused_cross_spoof = run_fg(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_c_dir),
            "--tenant", TENANT_2,
            "--repository", REPO_C,
            "--policy", "tenant-scoped",
            "--policy-tenant", TENANT_1,
            "--encryption-domain", ENC_DOMAIN,
            "--object-format", fmt,
        ],
        expect_rc=2,
    )
    if "cross-tenant" not in refused_cross_spoof.stderr.lower():
        raise RuntimeError(f"unexpected spoofed cross-tenant refusal: {refused_cross_spoof.stderr}")

    # Refusal 4: Mixed SHA-1 / SHA-256 hash domain attach MUST refuse fail-closed!
    repo_wrong_fmt_dir = fmt_work / "repo-wrong-fmt"
    repo_wrong_fmt_id = "dddddddddddddddddddddddddddddddd"
    run_fg(fg_bin, ["init", str(repo_wrong_fmt_dir), TENANT_1, repo_wrong_fmt_id, other_fmt], expect_rc=0)
    refused_hash = run_fg(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_wrong_fmt_dir),
            "--tenant", TENANT_1,
            "--repository", repo_wrong_fmt_id,
            "--policy", "tenant-scoped",
            "--encryption-domain", ENC_DOMAIN,
            "--object-format", other_fmt,
        ],
        expect_rc=2,
    )
    if "hash domain mismatch" not in refused_hash.stderr.lower():
        raise RuntimeError(f"unexpected hash mismatch refusal: {refused_hash.stderr}")

    # Refusal 5: Encryption domain mismatch MUST refuse fail-closed!
    refused_enc = run_fg(
        fg_bin,
        [
            "dedup", "attach", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--policy", "tenant-scoped",
            "--encryption-domain", "other-kms-v2",
            "--object-format", fmt,
        ],
        expect_rc=2,
    )
    if "encryption domain mismatch" not in refused_enc.stderr.lower():
        raise RuntimeError(f"unexpected enc mismatch refusal: {refused_enc.stderr}")

    # Sync Repo A and Repo B into the shared pool.
    sync_a = run_fg_json(
        fg_bin,
        [
            "dedup", "sync", str(pool_dir),
            "--storage-root", str(repo_a_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_A,
            "--object-format", fmt,
        ],
    )
    sync_b = run_fg_json(
        fg_bin,
        [
            "dedup", "sync", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--object-format", fmt,
        ],
    )
    receipts.append({"event": "sync", "format": fmt, "repo": "A", "receipt": sync_a})
    receipts.append({"event": "sync", "format": fmt, "repo": "B", "receipt": sync_b})

    # Verify real physical disk savings >= 40% across Repo A + Repo B and 0 sharing for Foreign Repo C!
    after_a = repo_object_bytes(repo_a_dir)
    after_b = repo_object_bytes(repo_b_dir)
    pool_obj_bytes = dir_files_bytes(pool_dir / "objects")
    shared_ab = after_a + after_b + pool_obj_bytes
    saved_bytes = max(0, unshared_ab - shared_ab)
    savings_bps = (saved_bytes * 10000) // unshared_ab
    if savings_bps < 4000:
        raise RuntimeError(
            f"expected >= 40.00% disk savings ({fmt}), got {savings_bps/100:.2f}% "
            f"(unshared={unshared_ab}, shared={shared_ab}, after_a={after_a}, after_b={after_b}, pool={pool_obj_bytes})"
        )
    after_c = repo_object_bytes(repo_c_dir)
    if after_c != unshared_c:
        raise RuntimeError(f"foreign tenant C bytes changed: {unshared_c} -> {after_c}")

    # Existence-oracle probe: valid existing vs valid new returns indistinguishable receipt schema/fields,
    # and wrong payload claiming existing OID vs absent OID returns identical NativeIdentityMismatch error!
    shared0_payload = shared_blobs[0][1]
    shared0_oid = oids_a["shared-00.bin"]
    shared0_file = fmt_work / "probe_shared0.bin"
    shared0_file.write_bytes(shared0_payload)
    wrong_file = fmt_work / "probe_wrong.bin"
    wrong_file.write_bytes(b"adversarial-probe-mismatch-bytes")
    absent_oid = native_oid_hex(fmt, "blob", b"never-stored-in-pool-absent-payload")

    probe_a = run_fg_json(
        fg_bin,
        [
            "dedup", "admit-probe", str(pool_dir),
            "--storage-root", str(repo_a_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_A,
            "--kind", "blob",
            "--payload-file", str(shared0_file),
            "--declared-oid", shared0_oid,
            "--object-format", fmt,
        ],
    )
    probe_b = run_fg_json(
        fg_bin,
        [
            "dedup", "admit-probe", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--kind", "blob",
            "--payload-file", str(shared0_file),
            "--declared-oid", shared0_oid,
            "--object-format", fmt,
        ],
    )
    if probe_a != probe_b:
        raise RuntimeError(f"existence oracle leaked via admit receipt: {probe_a} != {probe_b}")

    err_probe_present = run_fg(
        fg_bin,
        [
            "dedup", "admit-probe", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--kind", "blob",
            "--payload-file", str(wrong_file),
            "--declared-oid", shared0_oid,
            "--object-format", fmt,
        ],
        expect_rc=2,
    )
    err_probe_absent = run_fg(
        fg_bin,
        [
            "dedup", "admit-probe", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--kind", "blob",
            "--payload-file", str(wrong_file),
            "--declared-oid", absent_oid,
            "--object-format", fmt,
        ],
        expect_rc=2,
    )
    if err_probe_present.stderr.strip() != err_probe_absent.stderr.strip():
        raise RuntimeError(
            "existence oracle leaked via error text: "
            f"present={err_probe_present.stderr!r} vs absent={err_probe_absent.stderr!r}"
        )

    # Verify both Repo A and Repo B pass `fg fsck --trusted-local` cleanly from shared pool!
    run_fg(fg_bin, ["fsck", str(repo_a_dir), TENANT_1, REPO_A, "--trusted-local", "--object-format", fmt], expect_rc=0)
    run_fg(fg_bin, ["fsck", str(repo_b_dir), TENANT_1, REPO_B, "--trusted-local", "--object-format", fmt], expect_rc=0)
    verify_ok = run_fg_json(fg_bin, ["dedup", "verify", str(pool_dir)])
    if verify_ok["active_members"] != 2 or verify_ok["verified_objects"] < 20:
        raise RuntimeError(f"unexpected dedup verify output: {verify_ok}")

    # Corrupt one pooled object byte and verify BOTH `fg dedup verify` and `fg fsck` fail closed!
    alg_hex = "0001" if fmt == "sha1" else "0002"
    pool_ns_hex = attach_a["pool_namespace_hex"]
    target_obj_path = pool_dir / "objects" / pool_ns_hex / alg_hex / shared0_oid
    orig_bytes = target_obj_path.read_bytes()
    tampered = bytearray(orig_bytes)
    tampered[-1] ^= 0xFF
    target_obj_path.write_bytes(bytes(tampered))
    try:
        corrupt_verify = run_fg(fg_bin, ["dedup", "verify", str(pool_dir)], expect_rc=2)
        if "corrupt" not in corrupt_verify.stderr.lower():
            raise RuntimeError(f"expected corrupt error on dedup verify: {corrupt_verify.stderr}")
        run_fg(
            fg_bin,
            ["fsck", str(repo_b_dir), TENANT_1, REPO_B, "--trusted-local", "--object-format", fmt],
            expect_rc=2,
        )
    finally:
        target_obj_path.write_bytes(orig_bytes)

    # Multi-repo authenticated GC:
    # 1. Omitting active Repo A MUST refuse fail-closed (exit 2).
    gc_missing = run_fg(
        fg_bin,
        [
            "dedup", "gc", str(pool_dir),
            "--member", f"{repo_b_dir}:{TENANT_1}:{REPO_B}:{fmt}",
            "--apply",
        ],
        expect_rc=2,
    )
    if "missing authenticated retention roots" not in gc_missing.stderr.lower():
        raise RuntimeError(f"expected missing retention root refusal: {gc_missing.stderr}")

    # 2. Detach & delete Repo A -> GC with Repo B active -> preserves all Repo B shared objects!
    detach_a = run_fg_json(
        fg_bin,
        [
            "dedup", "detach", str(pool_dir),
            "--storage-root", str(repo_a_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_A,
            "--object-format", fmt,
        ],
    )
    if not detach_a["detached"]:
        raise RuntimeError(f"expected Repo A detached=true: {detach_a}")
    remove_tree_bounded(repo_a_dir, work_root)

    gc_after_a = run_fg_json(
        fg_bin,
        [
            "dedup", "gc", str(pool_dir),
            "--member", f"{repo_b_dir}:{TENANT_1}:{REPO_B}:{fmt}",
            "--apply",
        ],
    )
    receipts.append({"event": "gc_after_repo_a_delete", "format": fmt, "receipt": gc_after_a})
    if gc_after_a["active_members"] != 1 or gc_after_a["deleted_objects"] < 1 or gc_after_a["retained_objects"] < 21:
        raise RuntimeError(f"unexpected gc_after_a report: {gc_after_a}")

    # Verify Repo B passes BOTH `fg fsck --trusted-local` AND pinned `git-2.54.0` `git fsck --strict --full`!
    run_fg(fg_bin, ["fsck", str(repo_b_dir), TENANT_1, REPO_B, "--trusted-local", "--object-format", fmt], expect_rc=0)
    git_oracle_verify = verify_bundle_with_pinned_git(
        repo_root, fg_bin, fmt, repo_b_dir, TENANT_1, REPO_B
    )
    if oids_b["commit"] not in str(git_oracle_verify["refs"]):
        raise RuntimeError(f"pinned git oracle missing Repo B head commit: {git_oracle_verify}")

    # 3. Detach & delete Repo B -> GC reclaims ALL remaining shared pool bytes!
    detach_b = run_fg_json(
        fg_bin,
        [
            "dedup", "detach", str(pool_dir),
            "--storage-root", str(repo_b_dir),
            "--tenant", TENANT_1,
            "--repository", REPO_B,
            "--object-format", fmt,
        ],
    )
    if not detach_b["detached"]:
        raise RuntimeError(f"expected Repo B detached=true: {detach_b}")
    remove_tree_bounded(repo_b_dir, work_root)

    gc_after_b = run_fg_json(fg_bin, ["dedup", "gc", str(pool_dir), "--apply"])
    receipts.append({"event": "gc_after_repo_b_delete", "format": fmt, "receipt": gc_after_b})
    if (
        gc_after_b["active_members"] != 0
        or gc_after_b["remaining_objects"] != 0
        or gc_after_b["remaining_bytes"] != 0
        or gc_after_b["freed_bytes"] <= 0
    ):
        raise RuntimeError(f"expected full pool reclamation after Repo B delete: {gc_after_b}")

    status_final = run_fg_json(fg_bin, ["dedup", "status", str(pool_dir)])
    if status_final["physical_objects"] != 0 or status_final["physical_bytes"] != 0:
        raise RuntimeError(f"expected empty pool after Repo B GC: {status_final}")

    staging_leftover = list((pool_dir / "staging").iterdir())
    if staging_leftover:
        raise RuntimeError(f"unexpected staging residue: {staging_leftover}")

    return {
        "format": fmt,
        "unshared_ab_bytes": unshared_ab,
        "shared_ab_bytes": shared_ab,
        "savings_bps": savings_bps,
        "foreign_tenant_c_shared_bytes": 0,
        "refusals_verified": {
            "disabled_by_default": True,
            "cross_tenant_attach": True,
            "cross_tenant_spoof": True,
            "hash_domain_mismatch": True,
            "encryption_domain_mismatch": True,
            "corrupt_pool_object": True,
            "missing_member_retention_roots": True,
        },
        "existence_oracle_indistinguishable": True,
        "gc_after_repo_a_deleted_objects": gc_after_a["deleted_objects"],
        "gc_after_repo_a_retained_objects": gc_after_a["retained_objects"],
        "repo_b_git_oracle": git_oracle_verify,
        "gc_after_repo_b_freed_bytes": gc_after_b["freed_bytes"],
        "final_pool_objects": status_final["physical_objects"],
        "staging_leftover_count": len(staging_leftover),
    }


def validate_summary(summary: dict) -> None:
    if summary.get("schema_version") != 1:
        raise ValueError("invalid schema_version")
    if summary.get("bead") != "frankengit-pj3v":
        raise ValueError("invalid bead")
    if summary.get("fg_sha256_before") != summary.get("fg_sha256_after"):
        raise ValueError("binary drift detected during run")
    if summary.get("orphans") != []:
        raise ValueError("non-empty orphans list")
    if summary.get("obligations_outstanding") != 0:
        raise ValueError("outstanding obligations detected")
    formats = summary.get("formats", {})
    for fmt in ("sha1", "sha256"):
        if fmt not in formats:
            raise ValueError(f"missing format {fmt}")
        entry = formats[fmt]
        if entry["savings_bps"] < 4000:
            raise ValueError(f"{fmt} savings_bps {entry['savings_bps']} < 4000")
        if entry["foreign_tenant_c_shared_bytes"] != 0:
            raise ValueError(f"{fmt} leaked bytes across tenants")
        if not entry["existence_oracle_indistinguishable"]:
            raise ValueError(f"{fmt} existence oracle check failed")
        if not all(entry["refusals_verified"].values()):
            raise ValueError(f"{fmt} missing refusal check")
        if not entry["repo_b_git_oracle"]["git_fsck_strict_passed"]:
            raise ValueError(f"{fmt} git fsck --strict parity failed")
        if entry["final_pool_objects"] != 0 or entry["gc_after_repo_b_freed_bytes"] <= 0:
            raise ValueError(f"{fmt} pool GC failed to reclaim bytes")
        if entry["staging_leftover_count"] != 0:
            raise ValueError(f"{fmt} leaked staging files")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    fg_bin = pathlib.Path(args.fg).resolve()
    work_root = pathlib.Path(args.work).resolve()
    work_root.mkdir(parents=True, exist_ok=True)

    fg_sha_before = sha256_file(fg_bin)
    receipts: list[dict] = []
    formats_out: dict[str, object] = {}

    for fmt in ("sha1", "sha256"):
        formats_out[fmt] = run_format_scenario(repo_root, fg_bin, work_root, fmt, receipts)

    fg_sha_after = sha256_file(fg_bin)
    summary = {
        "schema_version": 1,
        "bead": "frankengit-pj3v",
        "fg_bin": str(fg_bin),
        "fg_sha256_before": fg_sha_before,
        "fg_sha256_after": fg_sha_after,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": formats_out,
    }
    validate_summary(summary)

    summary_path = pathlib.Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ndjson_path = pathlib.Path(args.ndjson)
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    with ndjson_path.open("w", encoding="utf-8") as fh:
        for row in receipts:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
