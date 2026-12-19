#!/usr/bin/env bash
# frankengit-738g:
# Live real-binary E2E verification for DUR-002-STRIPED-V2 systematic (k=6, m=2)
# multi-domain RaptorQ striping and 4 MiB Merkle-bound ChunkedRaptorQManifest
# protection/repair of >4.125 MiB large blobs (10 MiB blob + normal files)
# across BOTH SHA-1 and SHA-256:
#   1. Same-device dual-shard placement refuses fail-closed without explicit
#      --allow-logical-domain-test-only (and surfaces non_claim when opted in).
#   2. Protects 10 MiB blob + normal objects across 8 failure domains under
#      (k=6, m=2) at strictly <1.5x (<1500 permille) total persisted storage
#      including shard headers, MACs, and replicated ChunkedRaptorQManifests.
#   3. Wipes primary objects/ AND 2 full failure domains simultaneously; proves
#      dry-run detects missing objects (exit 3) without mutating disk, and live
#      `fg repair run --profile striped-v2 --apply` restores all objects
#      byte-identically AND heals the 2 wiped domains.
#   4. Verifies `fg fsck`, byte-identical `fg bundle export`, and sandboxed
#      pinned Git 2.54.0 oracle clone + `git fsck --strict --full` parity.
#
# Harness portability (FG-000A-PORT-019): uses pinned scripts/e2e/oracle/ only,
# zero raw host git, zero jq/awk/perl, zero RCH_CARGO_WRAPPER_BYPASS=1.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init fg-738g-raptorq-striped-large-blob
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-738g
fge_context evidence_class e2e_binary_raptorq_striped_large_blob
fge_context crates 'fgit-raptorq,fgit-repair,fgit-node,fgit-cli'
fge_context non_claim 'Simulates 8 logical failure-domain roots on local filesystems via explicit --allow-logical-domain-test-only (non_claim=logical_domain_test_only) after first proving same-device placement refuses fail-closed by default; physical multi-disk/cloud hardware independence requires distinct physical mounts/regions.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
is_regular_executable() {
  test -f "$1" && test -x "$1"
}
fge_assert_cmd 'FG-738G-E2E-001' 'FG_BIN names a prebuilt regular executable fg binary' \
  is_regular_executable "${FG_BIN}"
if [[ ! -f "${FG_BIN}" || ! -x "${FG_BIN}" ]]; then
  fge_die 'FG_BIN must name a prebuilt regular executable fg binary'
fi
fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"

work="$(fge_tempdir raptorq-striped-large-blob-e2e)"
summary="$(fge_artifact_path "evidence/raptorq-striped-large-blob-summary.ndjson")"
mkdir -p "$(dirname "${summary}")"
driver="${work}/driver.py"

cat >"${driver}" <<'PYEOF'
#!/usr/bin/env python3
"""Real-binary E2E driver for frankengit-738g (DUR-002-STRIPED-V2 + 10 MiB blob)."""

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import zlib
from pathlib import Path
from oracle.git_capture import GitOracle

TENANT = "11" * 16
REPOSITORY = "22" * 16
ACTOR = "33" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_fg(
    fg_bin: str,
    args: list[str],
    expected_code: int | tuple[int, ...],
    label: str,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [fg_bin, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    allowed = (expected_code,) if isinstance(expected_code, int) else expected_code
    if proc.returncode not in allowed:
        raise RuntimeError(
            f"{label}: expected exit {allowed}, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def json_doc(proc: subprocess.CompletedProcess) -> dict:
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    require(len(lines) >= 1, f"expected JSON line, got empty stdout; stderr={proc.stderr}")
    return json.loads(lines[-1])


def write_loose_object(git_dir: Path, alg: str, kind: str, payload: bytes) -> bytes:
    header = f"{kind} {len(payload)}\0".encode("ascii")
    framed = header + payload
    digest = hashlib.sha1(framed).digest() if alg == "sha1" else hashlib.sha256(framed).digest()
    hex_oid = digest.hex()
    obj_path = git_dir / "objects" / hex_oid[:2] / hex_oid[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(zlib.compress(framed, level=1))
    return digest


def build_large_blob_git_repo(git_dir: Path, alg: str, seed: int) -> dict[str, str]:
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    if alg == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    (git_dir / "config").write_text(cfg, encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    # Deterministic 10 MiB pseudo-random blob (incompressible, > 4.125 MiB ceiling)
    # generated fast in Python via SHA-256 counter blocks.
    ten_mib = 10 * 1024 * 1024
    blocks: list[bytes] = []
    block_size = 64 * 1024
    base_seed = f"fg-738g-{alg}-{seed}".encode("ascii")
    h_chunk = bytearray()
    for i in range(ten_mib // block_size):
        # Expand 32-byte digest cleanly into a non-trivial 64 KiB block.
        d = hashlib.sha256(base_seed + i.to_bytes(4, "little")).digest()
        row = bytes((d[j & 31] ^ ((i + j) & 0xFF)) for j in range(1024))
        blocks.append(row * (block_size // 1024))
    large_blob = b"".join(blocks)
    require(len(large_blob) == ten_mib, f"expected 10 MiB blob, got {len(large_blob)}")

    entries: list[tuple[str, bytes]] = []
    entries.append(("large_10mib.bin", write_loose_object(git_dir, alg, "blob", large_blob)))
    for i in range(4):
        small = (f"striped-v2-normal-file-{alg}-{i}\n" * 16).encode("utf-8")
        entries.append((f"normal_{i:02d}.txt", write_loose_object(git_dir, alg, "blob", small)))
    med = bytes(((i * 37) ^ (i >> 5)) & 0xFF for i in range(128 * 1024))
    entries.append(("medium_128k.bin", write_loose_object(git_dir, alg, "blob", med)))
    entries.sort(key=lambda item: item[0])

    tree = bytearray()
    for name, raw_oid in entries:
        tree.extend(f"100644 {name}\0".encode("ascii"))
        tree.extend(raw_oid)
    tree_oid = write_loose_object(git_dir, alg, "tree", bytes(tree))
    commit = (
        f"tree {tree_oid.hex()}\n"
        "author Striped <striped@example.invalid> 1700000000 +0000\n"
        "committer Striped <striped@example.invalid> 1700000000 +0000\n\n"
        f"frankengit-738g 10 MiB striped e2e ({alg})\n"
    ).encode("utf-8")
    commit_oid = write_loose_object(git_dir, alg, "commit", commit)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return {
        "large_blob_oid": dict(entries)["large_10mib.bin"].hex(),
        "large_blob_sha256": hashlib.sha256(large_blob).hexdigest(),
        "commit_oid": commit_oid.hex(),
    }


def unlink_all_files(root: Path) -> int:
    count = 0
    if not root.exists():
        return 0
    for p in sorted(root.rglob("*")):
        if p.is_file():
            os.unlink(p)
            count += 1
    return count


def dir_size_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def run_format(fg_bin: str, alg: str, seed: int) -> dict:
    oracle = GitOracle(f"striped-v2-{alg}")
    with tempfile.TemporaryDirectory(prefix=f"fg-738g-{alg}-") as td:
        root = Path(td)
        git_src = root / "src.git"
        storage = root / "primary"
        key_file = root / "operator.key"
        domains = [root / f"domain-{i:02d}" for i in range(8)]
        domain_flags: list[str] = []
        for d in domains:
            domain_flags.extend(["--domain-store", str(d)])
        before_bundle = root / "before.bundle"
        after_bundle = root / "after.bundle"

        meta = build_large_blob_git_repo(git_src, alg, seed)

        run_fg(fg_bin, ["init", str(storage), TENANT, REPOSITORY, alg], 0, "fg init")
        run_fg(
            fg_bin,
            ["import", str(storage), TENANT, REPOSITORY, ACTOR, "738g-seed", str(git_src)],
            0,
            "fg import",
        )
        run_fg(
            fg_bin,
            [
                "bundle",
                "export",
                str(storage),
                TENANT,
                REPOSITORY,
                str(before_bundle),
                "--trusted-local",
                "--object-format",
                alg,
            ],
            0,
            "fg bundle export (before)",
        )
        before_bundle_sha = hashlib.sha256(before_bundle.read_bytes()).hexdigest()

        # 1) Keygen 0600 private key ring.
        kg = json_doc(run_fg(fg_bin, ["repair", "keygen", str(key_file)], 0, "keygen"))
        require(kg["active_epoch"] == 1, f"expected active_epoch=1: {kg}")
        require(stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600, "key file must be 0600")

        # 2) Same-device placement MUST fail closed without --allow-logical-domain-test-only!
        run_fg(
            fg_bin,
            [
                "repair",
                "protect",
                str(storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                alg,
                "--profile",
                "striped-v2",
                "--stripe-k",
                "6",
                "--stripe-m",
                "2",
                "--key-file",
                str(key_file),
                *domain_flags,
            ],
            2,
            "same-device refusal without --allow-logical-domain-test-only",
        )

        # 3) Protect with explicit --allow-logical-domain-test-only and verify <1.5x storage!
        protect = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair",
                    "protect",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--profile",
                    "striped-v2",
                    "--stripe-k",
                    "6",
                    "--stripe-m",
                    "2",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "fg repair protect --profile striped-v2",
            )
        )
        require(protect["schema"] == "frankengit.cli.repair_protect_striped.v1", f"schema mismatch: {protect}")
        require(protect["durable_class"] == "DUR-002-STRIPED-V2", f"class mismatch: {protect}")
        require(protect["coding_profile"] == "striped_km_v2", f"profile mismatch: {protect}")
        require(protect["non_claim"] == "logical_domain_test_only", f"missing non_claim: {protect}")
        require(protect["chunked_large_objects_protected"] == 1, f"10 MiB blob not chunked: {protect}")
        require(protect["objects_protected"] == protect["objects_in_closure"], f"skipped objects: {protect}")
        require(
            protect["total_storage_amplification_per_mille"] < 1500,
            f"amplification must be < 1500 permille (<1.5x): {protect}",
        )
        measured_disk_bytes = sum(dir_size_bytes(d) for d in domains)
        require(
            measured_disk_bytes == protect["total_striped_stored_bytes"],
            f"disk bytes {measured_disk_bytes} != reported {protect['total_striped_stored_bytes']}",
        )

        # 4) Wipe ALL primary objects/, segments/, and manifests/ AND 2 full failure domains!
        wiped_primary = (
            unlink_all_files(storage / "objects")
            + unlink_all_files(storage / "segments")
            + unlink_all_files(storage / "manifests")
        )
        require(wiped_primary >= 2, f"expected primary object/segment files wiped, got {wiped_primary}")
        shutil.rmtree(domains[0])
        shutil.rmtree(domains[7])

        # 5) Dry-run detects damage (exit 3) without mutating primary!
        dry = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair",
                    "run",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--profile",
                    "striped-v2",
                    "--stripe-k",
                    "6",
                    "--stripe-m",
                    "2",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                3,
                "fg repair run --profile striped-v2 (dry-run)",
            )
        )
        require(dry["objects_missing_or_corrupt"] == protect["objects_protected"], f"dry-run mismatch: {dry}")
        require(dry["dry_run_repairable_objects"] == protect["objects_protected"], f"dry-run repairable: {dry}")
        require(dry["objects_repaired"] == 0, f"dry-run must not repair: {dry}")
        require(dry["surviving_domains_min"] == 6, f"expected 6 surviving domains: {dry}")

        # 6) Live repair restores ALL primary objects (including 10 MiB blob) AND heals wiped domains!
        repaired = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair",
                    "run",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--profile",
                    "striped-v2",
                    "--stripe-k",
                    "6",
                    "--stripe-m",
                    "2",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    "--apply",
                    *domain_flags,
                ],
                0,
                "fg repair run --profile striped-v2 --apply",
            )
        )
        require(repaired["objects_repaired"] == protect["objects_protected"], f"repaired mismatch: {repaired}")
        require(repaired["chunked_large_objects_repaired"] == 1, f"large blob not repaired: {repaired}")
        require(repaired["domain_shards_healed"] > 0, f"expected wiped domains healed: {repaired}")
        require(repaired["repairs_refused"] == 0, f"unexpected refusal: {repaired}")

        # 7) Post-repair fg fsck + byte-identical fg bundle export + pinned Git clone & fsck!
        fsck = json_doc(
            run_fg(
                fg_bin,
                [
                    "fsck",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                ],
                0,
                "fg fsck (post-repair)",
            )
        )
        require(fsck.get("ok") is True or fsck.get("status") == "ok" or fsck.get("corrupt_objects", 0) == 0, f"fsck: {fsck}")

        run_fg(
            fg_bin,
            [
                "bundle",
                "export",
                str(storage),
                TENANT,
                REPOSITORY,
                str(after_bundle),
                "--trusted-local",
                "--object-format",
                alg,
            ],
            0,
            "fg bundle export (after)",
        )
        after_bundle_sha = hashlib.sha256(after_bundle.read_bytes()).hexdigest()
        require(
            before_bundle_sha == after_bundle_sha,
            f"repaired bundle diverged: before={before_bundle_sha} after={after_bundle_sha}",
        )

        # Pinned Git 2.54.0 oracle clone + strict fsck + 10 MiB blob byte-for-byte hash check!
        (oracle.work / "after.bundle").write_bytes(after_bundle.read_bytes())
        oracle.git("clone", "--branch", "main", "after.bundle", "cloned")
        oracle.git("fsck", "--strict", "--full", cwd="cloned")
        restored_blob = (oracle.work / "cloned" / "large_10mib.bin").read_bytes()
        restored_sha = hashlib.sha256(restored_blob).hexdigest()
        require(
            restored_sha == meta["large_blob_sha256"],
            f"pinned git checkout 10 MiB blob sha mismatch: {restored_sha} != {meta['large_blob_sha256']}",
        )

        # Follow-up clean scrub confirms all 8 domains are restored.
        clean = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair",
                    "run",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--profile",
                    "striped-v2",
                    "--stripe-k",
                    "6",
                    "--stripe-m",
                    "2",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "fg repair run --profile striped-v2 (post-heal clean)",
            )
        )
        require(clean["objects_missing_or_corrupt"] == 0, f"expected clean scrub: {clean}")
        require(clean["surviving_domains_min"] == 8, f"expected 8 healthy domains: {clean}")

        return {
            "object_format": alg,
            "durable_class": protect["durable_class"],
            "coding_profile": protect["coding_profile"],
            "non_claim": protect["non_claim"],
            "raw_object_bytes": protect["raw_object_bytes"],
            "total_striped_stored_bytes": protect["total_striped_stored_bytes"],
            "total_storage_amplification_per_mille": protect["total_storage_amplification_per_mille"],
            "chunked_large_objects_protected": protect["chunked_large_objects_protected"],
            "objects_repaired": repaired["objects_repaired"],
            "domain_shards_healed": repaired["domain_shards_healed"],
            "bundle_sha256": after_bundle_sha,
            "large_blob_sha256": restored_sha,
            "oracle_git_fsck_strict": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    results = [
        run_format(args.fg_bin, "sha1", 1),
        run_format(args.fg_bin, "sha256", 2),
    ]
    with open(args.summary, "w", encoding="utf-8") as fh:
        for row in results:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    print(json.dumps({"ok": True, "formats": results}, sort_keys=True))


if __name__ == "__main__":
    main()
PYEOF

fge_phase action
run_driver() {
  PYTHONPATH="${REPOSITORY_ROOT}/scripts/e2e:${PYTHONPATH:-}" \
    python3 "${driver}" --fg-bin "${FG_BIN}" --summary "${summary}"
}
fge_assert_cmd 'FG-738G-E2E-002' 'DUR-002-STRIPED-V2 (6,2) + 10 MiB blob E2E across SHA-1 & SHA-256' \
  run_driver

fge_phase teardown
fge_note summary "Verified DUR-002-STRIPED-V2 (k=6,m=2) <1.5x total storage, 10 MiB chunked blob recovery after 2-domain + primary wipe, fg fsck, fg bundle export, and pinned Git 2.54.0 oracle clone + fsck --strict across SHA-1 & SHA-256."
