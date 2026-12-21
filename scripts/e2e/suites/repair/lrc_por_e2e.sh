#!/usr/bin/env bash
# frankengit-1vgmt:
# Live real-binary E2E verification for Hierarchical Local Reconstruction Codes
# (DUR-002-LRC-V3: lrc-8-2-2, <= 1.55x total storage, 50% single-shard repair
# bandwidth cut) + Zero-Download Challenge-Response Proofs of Retrievability
# (PoR §11.10, < 32 KiB proof wire budget) + `fg doctor --audit-durability`
# GalaxyBrainCard receipts + `--erasure-profile striped-raptorq` rollback across
# BOTH SHA-1 and SHA-256 on mixed + 10 MiB repositories.
#
# Harness portability (FG-000A-PORT-019): uses pinned scripts/e2e/oracle/ only,
# zero raw host git, zero jq/awk/perl, zero RCH_CARGO_WRAPPER_BYPASS=1.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init fg-1vgmt-lrc-por
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-1vgmt
fge_context evidence_class e2e_binary_lrc_por_durability
fge_context crates 'fgit-raptorq,fgit-repair,fgit-node,fgit-cli'
fge_context non_claim 'Simulates 12 logical failure-domain roots on local filesystems via explicit --allow-logical-domain-test-only (non_claim=logical_domain_test_only) after first proving same-device placement refuses fail-closed by default; physical multi-disk/cloud hardware independence requires distinct physical mounts/regions.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
is_regular_executable() {
  test -f "$1" && test -x "$1"
}
fge_assert_cmd 'FG-1VGMT-E2E-001' 'FG_BIN names a prebuilt regular executable fg binary' \
  is_regular_executable "${FG_BIN}"
if [[ ! -f "${FG_BIN}" || ! -x "${FG_BIN}" ]]; then
  fge_die 'FG_BIN must name a prebuilt regular executable fg binary'
fi
fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"

work="$(fge_tempdir lrc-por-e2e)"
summary="$(fge_artifact_path "evidence/lrc-por-summary.ndjson")"
mkdir -p "$(dirname "${summary}")"
driver="${work}/driver.py"

cat >"${driver}" <<'PYEOF'
#!/usr/bin/env python3
"""Real-binary E2E driver for frankengit-1vgmt (DUR-002-LRC-V3 + PoR §11.10)."""

import argparse
import hashlib
import json
import os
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


def build_mixed_10mib_repo(git_dir: Path, alg: str, seed: int) -> dict[str, str]:
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    if alg == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    (git_dir / "config").write_text(cfg, encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    ten_mib = 10 * 1024 * 1024
    blocks: list[bytes] = []
    block_size = 64 * 1024
    base_seed = f"fg-1vgmt-{alg}-{seed}".encode("ascii")
    for i in range(ten_mib // block_size):
        d = hashlib.sha256(base_seed + i.to_bytes(4, "little")).digest()
        row = bytes((d[j & 31] ^ ((i + j) & 0xFF)) for j in range(1024))
        blocks.append(row * (block_size // 1024))
    large_blob = b"".join(blocks)
    require(len(large_blob) == ten_mib, f"expected 10 MiB blob, got {len(large_blob)}")

    entries: list[tuple[str, bytes]] = []
    entries.append(("large_10mib.bin", write_loose_object(git_dir, alg, "blob", large_blob)))
    for i in range(3):
        small = (f"lrc-v3-normal-file-{alg}-{i}\n" * 16).encode("utf-8")
        entries.append((f"normal_{i:02d}.txt", write_loose_object(git_dir, alg, "blob", small)))
    med = bytes(((i * 41) ^ (i >> 4)) & 0xFF for i in range(128 * 1024))
    entries.append(("medium_128k.bin", write_loose_object(git_dir, alg, "blob", med)))
    entries.sort(key=lambda item: item[0])

    tree = bytearray()
    for name, raw_oid in entries:
        tree.extend(f"100644 {name}\0".encode("ascii"))
        tree.extend(raw_oid)
    tree_oid = write_loose_object(git_dir, alg, "tree", bytes(tree))
    commit = (
        f"tree {tree_oid.hex()}\n"
        "author LrcTest <lrc@example.invalid> 1700000000 +0000\n"
        "committer LrcTest <lrc@example.invalid> 1700000000 +0000\n\n"
        f"frankengit-1vgmt 10 MiB lrc-8-2-2 e2e ({alg})\n"
    ).encode("utf-8")
    commit_oid = write_loose_object(git_dir, alg, "commit", commit)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return {
        "large_blob_oid": dict(entries)["large_10mib.bin"].hex(),
        "medium_oid": dict(entries)["medium_128k.bin"].hex(),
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


def corrupt_shard_silently(domain_root: Path) -> int:
    """Flip 1 byte in every 4 KiB sub-block of every shard in domain_root
    without changing file lengths (simulating silent storage bit-rot)."""
    touched = 0
    shards_dir = domain_root / "lrc_v3" / "shards"
    for sp in sorted(shards_dir.glob("*.fgls")):
        data = bytearray(sp.read_bytes())
        for off in range(64, len(data), 4096):
            data[off] ^= 0x80
        if len(data) > 0 and len(data) <= 64:
            data[0] ^= 0x80
        sp.write_bytes(bytes(data))
        touched += 1
    return touched


def run_format(fg_bin: str, alg: str, seed: int) -> dict:
    oracle = GitOracle(f"lrc-por-{alg}")
    with tempfile.TemporaryDirectory(prefix=f"fg-1vgmt-{alg}-") as td:
        root = Path(td)
        git_src = root / "src.git"
        storage = root / "primary"
        key_file = root / "operator.key"
        domains = [root / f"lrc-domain-{i:02d}" for i in range(12)]
        domain_flags: list[str] = []
        for d in domains:
            domain_flags.extend(["--domain-store", str(d)])
        rollback_domains = [root / f"rb-domain-{i:02d}" for i in range(8)]
        rollback_flags: list[str] = []
        for d in rollback_domains:
            rollback_flags.extend(["--domain-store", str(d)])
        before_bundle = root / "before.bundle"
        after_bundle = root / "after.bundle"

        meta = build_mixed_10mib_repo(git_src, alg, seed)

        run_fg(fg_bin, ["init", str(storage), TENANT, REPOSITORY, alg], 0, "fg init")
        run_fg(
            fg_bin,
            ["import", str(storage), TENANT, REPOSITORY, ACTOR, "1vgmt-seed", str(git_src)],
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

        # 2) Fail-closed checks: unknown erasure-profile & same-device co-location.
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
                "--erasure-profile",
                "lrc-bogus-99",
                "--key-file",
                str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            2,
            "unknown --erasure-profile refusal",
        )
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
                "--erasure-profile",
                "lrc-8-2-2",
                "--key-file",
                str(key_file),
                *domain_flags,
            ],
            2,
            "same-device refusal without --allow-logical-domain-test-only",
        )

        # 3) Protect under DUR-002-LRC-V3 (lrc-8-2-2) across 12 failure domains.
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
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "fg repair protect --erasure-profile lrc-8-2-2",
            )
        )
        require(protect["durable_class"] == "DUR-002-LRC-V3", f"wrong class: {protect}")
        require(protect["coding_profile"] == "lrc-8-2-2", f"wrong profile: {protect}")
        require(protect["lrc_k"] == 8 and protect["lrc_l"] == 2 and protect["lrc_g"] == 2, f"wrong geometry: {protect}")
        require(protect["domain_count"] == 12, f"wrong domain_count: {protect}")
        require(protect["non_claim"] == "logical_domain_test_only", f"missing non_claim: {protect}")
        require(protect["chunked_large_objects_protected"] >= 1, f"10 MiB blob not chunked: {protect}")

        measured_disk_bytes = sum(dir_size_bytes(d) for d in domains)
        raw_bytes = int(protect["raw_object_bytes"])
        require(measured_disk_bytes == int(protect["total_lrc_stored_bytes"]),
                f"disk bytes {measured_disk_bytes} != reported {protect['total_lrc_stored_bytes']}")
        amp_permille = (measured_disk_bytes * 1000) // raw_bytes
        require(
            amp_permille <= 1550,
            f"LRC (8,2,2) total storage amplification {amp_permille} permille exceeds 1550 (<= 1.55x) budget!",
        )

        # 4) Wipe 1 single failure domain (domain-02, group 0) -> prove 50% repair-read reduction!
        wiped_one = unlink_all_files(domains[2])
        require(wiped_one > 0, "expected shards wiped from domain-02")

        dry_one = json_doc(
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
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                3,
                "dry-run single-shard LRC repair",
            )
        )
        require(dry_one["dry_run_repairable_objects"] > 0, f"expected dry-run repairable: {dry_one}")
        require(dry_one["domain_shards_healed"] == 0, f"dry-run must not write: {dry_one}")
        require(dir_size_bytes(domains[2]) == 0, "dry-run must leave wiped domain untouched")

        healed_one = json_doc(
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
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--apply",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "live single-shard local LRC repair",
            )
        )
        require(healed_one["domain_shards_healed"] == wiped_one, f"expected all {wiped_one} healed: {healed_one}")
        require(healed_one["local_xor_repairs"] >= wiped_one, f"expected local XOR repairs: {healed_one}")
        require(healed_one["global_raptorq_decodes"] == 0, f"single-shard repair must NOT invoke global RaptorQ: {healed_one}")
        require(
            healed_one["bandwidth_reduction_per_mille"] >= 490,
            f"expected ~50% (500 permille) repair bandwidth cut, got {healed_one['bandwidth_reduction_per_mille']}: {healed_one}",
        )

        repair_args = [
            "repair", "run", str(storage), TENANT, REPOSITORY, "--trusted-local",
            "--object-format", alg, "--erasure-profile", "lrc-8-2-2",
            "--key-file", str(key_file), "--allow-logical-domain-test-only", *domain_flags,
        ]
        # A missing global parity file in the final chunk can be regenerated
        # from the primary checked by repair. No local XOR group covers it.
        large_paths = [
            domain / "lrc_v3" / "shards" / f"{meta['large_blob_oid']}.c0002.d{i:02}.fgls"
            for i, domain in enumerate(domains)
        ]
        last_chunk = [path.read_bytes() for path in large_paths]
        large_paths[10].unlink()
        parity = json_doc(run_fg(fg_bin, [*repair_args, "--apply"], 0, "global parity repair"))
        require([path.read_bytes() for path in large_paths] == last_chunk,
                f"global parity differed from the original: {parity}")
        require(parity["domain_shards_healed"] == 1 and parity["objects_repaired"] == 0 and
                parity["local_xor_repairs"] == 0 and parity["global_raptorq_decodes"] == 0 and
                parity["repair_shards_read"] == parity["repair_bytes_read"] == 0 and
                parity["global_equivalent_bytes"] == sum(map(len, last_chunk[:8])),
                f"global parity should reuse the verified primary: {parity}")

        # Two losses in one group still require a real global decode.
        # Only the damaged chunk contributes to the peer read budget.
        for i in (0, 1):
            large_paths[i].unlink()
        paired = json_doc(run_fg(fg_bin, [*repair_args, "--apply"], 0, "last chunk double loss"))
        require([path.read_bytes() for path in large_paths] == last_chunk,
                f"last chunk did not round trip: {paired}")
        require(paired["domain_shards_healed"] == 2 and paired["global_raptorq_decodes"] == 1 and
                paired["repair_shards_read"] == 10 and
                paired["repair_bytes_read"] == sum(map(len, last_chunk[2:])) and
                paired["global_equivalent_bytes"] == sum(map(len, last_chunk[:8])),
                f"same-group loss must read only the damaged chunk: {paired}")

        # The size scan can only see the first loss. A failed XOR attempt
        # must carry the second loss into the global repair write set.
        mixed_paths = [
            domain / "lrc_v3" / "shards" / f"{meta['medium_oid']}.c0000.d{i:02}.fgls"
            for i, domain in enumerate(domains)
        ]
        originals = [path.read_bytes() for path in mixed_paths]
        mixed_paths[0].unlink()
        damaged = bytearray(originals[1])
        damaged[len(damaged) // 2] ^= 0x80
        mixed_paths[1].write_bytes(damaged)
        dry_mixed = json_doc(run_fg(fg_bin, repair_args, 3, "mixed loss preview"))
        require(dry_mixed["dry_run_repairable_objects"] == 1, f"wrong preview: {dry_mixed}")
        require(not mixed_paths[0].exists() and mixed_paths[1].read_bytes() == damaged,
                "mixed loss preview changed custody")
        mixed = json_doc(run_fg(fg_bin, [*repair_args, "--apply"], 0, "mixed loss repair"))
        require([path.read_bytes() for path in mixed_paths] == originals,
                f"mixed loss left incorrect shard bytes: {mixed}")
        require(mixed["domain_shards_healed"] == 2 and mixed["surviving_domains_min"] == 10,
                f"wrong mixed loss census: {mixed}")
        require(mixed["global_raptorq_decodes"] == 1 and mixed["local_xor_repairs"] == 0,
                f"wrong mixed loss decoder: {mixed}")
        require(mixed["repair_shards_read"] == 11 and
                mixed["repair_bytes_read"] == sum(map(len, originals[1:])),
                f"mixed loss must read each available shard once, including the bad peer: {mixed}")
        retry = json_doc(run_fg(fg_bin, [*repair_args, "--apply"], 0, "mixed loss retry"))
        require(retry["domain_shards_healed"] == 0 and retry["repair_bytes_read"] == 0,
                f"healthy retry performed repairs: {retry}")

        # 5) Zero-nonce PoR refusal (fail closed).
        run_fg(
            fg_bin,
            [
                "repair",
                "audit-por",
                str(storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                alg,
                "--erasure-profile",
                "lrc-8-2-2",
                "--nonce-hex",
                "00" * 32,
                "--key-file",
                str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            2,
            "zero-nonce PoR refusal",
        )

        # 6) Silently corrupt 1 shard (domain-05, group 1) without changing file size!
        corrupted_count = corrupt_shard_silently(domains[5])
        require(corrupted_count > 0, "expected shards silently corrupted in domain-05")

        nonce_detect = hashlib.sha256(f"por-detect-{alg}-{seed}".encode("ascii")).hexdigest()
        por_detect = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair",
                    "audit-por",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--nonce-hex",
                    nonce_detect,
                    "--challenges",
                    "64",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                3,
                "fg repair audit-por dry-run detection of silent bit-rot",
            )
        )
        require(por_detect["shards_failed"] == corrupted_count, f"expected {corrupted_count} failed shards: {por_detect}")
        require(por_detect["failed_domains"] == [5], f"expected failed_domains=[5]: {por_detect}")
        require(por_detect["base_nonce_hex"] == nonce_detect, "explicit audit nonce was replaced")
        require(
            int(por_detect["max_proof_wire_bytes"]) < 32768,
            f"PoR proof wire size {por_detect['max_proof_wire_bytes']} must be < 32768 bytes",
        )
        require(por_detect["shards_healed"] == 0, f"dry-run PoR must not heal: {por_detect}")

        # Heal via `fg repair audit-por --heal` using fresh nonce (local XOR 50% BW cut!).
        nonce_heal = hashlib.sha256(f"por-heal-{alg}-{seed}".encode("ascii")).hexdigest()
        por_heal = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair",
                    "audit-por",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--nonce-hex",
                    nonce_heal,
                    "--challenges",
                    "64",
                    "--heal",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "fg repair audit-por --heal",
            )
        )
        require(por_heal["shards_healed"] == corrupted_count, f"expected {corrupted_count} healed: {por_heal}")
        require(por_heal["healed_domains"] == [5], f"expected healed_domains=[5]: {por_heal}")
        require(por_heal["local_xor_repairs"] >= corrupted_count, f"expected local XOR heal: {por_heal}")
        require(por_heal["global_raptorq_decodes"] == 0, f"single corrupt domain must use local XOR: {por_heal}")
        require(int(por_heal["max_proof_wire_bytes"]) < 32768, f"proof exceeded 32 KiB: {por_heal}")
        require(por_heal["bandwidth_reduction_per_mille"] >= 490, f"expected ~50% BW cut: {por_heal}")

        # Verify `fg doctor --audit-durability --json` emits healthy receipt + SHA-256 GalaxyBrainCard!
        nonce_doctor = hashlib.sha256(f"doctor-durability-{alg}-{seed}".encode("ascii")).hexdigest()
        doc_audit = json_doc(
            run_fg(
                fg_bin,
                [
                    "doctor",
                    "--audit-durability",
                    str(storage),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    alg,
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--nonce-hex",
                    nonce_doctor,
                    "--challenges",
                    "64",
                    "--json",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "fg doctor --audit-durability --json",
            )
        )
        require(doc_audit["schema"] == "frankengit.cli.doctor.audit_durability.v1", f"wrong schema: {doc_audit}")
        require(doc_audit["shards_failed"] == 0, f"expected 0 failed shards after heal: {doc_audit}")
        require(doc_audit["shards_verified"] == doc_audit["shards_audited"], f"expected 100% verified: {doc_audit}")
        require(int(doc_audit["max_proof_wire_bytes"]) < 32768, f"doctor proof exceeded 32 KiB: {doc_audit}")
        card = doc_audit["galaxy_brain_card"]
        require(card["card_kind"] == "info_budget", f"unexpected card_kind: {card}")
        require(card["id"].startswith("gb-info-"), f"unexpected card id: {card}")
        require(len(card["card_sha256"]) == 64, f"expected 64-hex card_sha256: {card}")
        # Exercise OS-supplied nonces on the normal operator path too.
        audit_args = ["audit-por", *repair_args[2:], "--challenges", "1"]
        automatic = [
            json_doc(run_fg(fg_bin, ["repair", *audit_args], 0, "automatic audit nonce"))
            for _ in range(2)
        ]
        nonces = {bytes.fromhex(row["base_nonce_hex"]) for row in automatic}
        require(len(nonces) == 2 and all(len(n) == 32 and any(n) for n in nonces),
                "automatic audit nonces must be distinct nonzero 32-byte values")
        require(all(row["challenge_count"] == 1 and row["shards_failed"] == 0 and
                    row["shards_verified"] == doc_audit["shards_audited"] for row in automatic),
                "one-challenge audit did not cover the healthy repository")

        # 7) Wipe primary objects/ AND 2 SAME-GROUP domains (domain-00 & domain-01 in group 0) simultaneously!
        #    Proves seamless global RFC 6330 RaptorQ fallback + primary restoration + pinned Git oracle fsck!
        wiped_primary = unlink_all_files(storage / "objects")
        wiped_d0_shards = unlink_all_files(domains[0] / "lrc_v3" / "shards")
        wiped_d0_manifests = unlink_all_files(domains[0] / "lrc_v3" / "manifests")
        wiped_d1_shards = unlink_all_files(domains[1] / "lrc_v3" / "shards")
        require(
            wiped_primary > 0 and wiped_d0_shards > 0 and wiped_d0_manifests > 0 and wiped_d1_shards > 0,
            "expected primary + 2 same-group domains (including domain-00 manifests) wiped",
        )

        global_rec = json_doc(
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
                    "--erasure-profile",
                    "lrc-8-2-2",
                    "--apply",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *domain_flags,
                ],
                0,
                "fg repair run global RaptorQ recovery after 2 same-group + primary wipe",
            )
        )
        require(global_rec["objects_repaired"] >= 5, f"expected primary objects repaired: {global_rec}")
        require(global_rec["chunked_large_objects_repaired"] >= 1, f"expected 10 MiB blob repaired: {global_rec}")
        require(global_rec["global_raptorq_decodes"] >= 1, f"2 same-group loss must trigger global RaptorQ decode: {global_rec}")
        require(
            global_rec["domain_shards_healed"] == wiped_d0_shards + wiped_d1_shards,
            f"expected all {wiped_d0_shards + wiped_d1_shards} wiped domain shards healed: {global_rec}",
        )
        restored_d0_manifests = len(list((domains[0] / "lrc_v3" / "manifests").glob("*.fglc")))
        require(
            restored_d0_manifests == wiped_d0_manifests,
            f"expected all {wiped_d0_manifests} wiped domain-00 manifests restored, got {restored_d0_manifests}",
        )

        # 8) Verify `fg fsck`, byte-identical `fg bundle export`, and pinned Git 2.54.0 oracle clone + fsck --strict!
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
            "fg fsck post-recovery",
        )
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

        (oracle.work / "after.bundle").write_bytes(after_bundle.read_bytes())
        oracle.git("clone", "--branch", "main", "after.bundle", "cloned")
        oracle.git("fsck", "--strict", "--full", cwd="cloned")
        restored_blob = (oracle.work / "cloned" / "large_10mib.bin").read_bytes()
        restored_sha = hashlib.sha256(restored_blob).hexdigest()
        require(
            restored_sha == meta["large_blob_sha256"],
            f"pinned git checkout 10 MiB blob sha mismatch: {restored_sha} != {meta['large_blob_sha256']}",
        )

        # 9) Explicit rollback profile `--erasure-profile striped-raptorq` works cleanly!
        rollback = json_doc(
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
                    "--erasure-profile",
                    "striped-raptorq",
                    "--key-file",
                    str(key_file),
                    "--allow-logical-domain-test-only",
                    *rollback_flags,
                ],
                0,
                "rollback --erasure-profile striped-raptorq",
            )
        )
        require(rollback["durable_class"] == "DUR-002-STRIPED-V2", f"rollback wrong class: {rollback}")
        require(rollback["erasure_profile_rollback"] == "striped-raptorq", f"rollback marker missing: {rollback}")

        return {
            "object_format": alg,
            "durable_class": protect["durable_class"],
            "coding_profile": protect["coding_profile"],
            "non_claim": protect["non_claim"],
            "raw_object_bytes": raw_bytes,
            "total_lrc_stored_bytes": measured_disk_bytes,
            "total_storage_amplification_per_mille": amp_permille,
            "single_shard_bandwidth_reduction_per_mille": healed_one["bandwidth_reduction_per_mille"],
            "mixed_loss_shards_healed": mixed["domain_shards_healed"],
            "mixed_loss_shards_read": mixed["repair_shards_read"],
            "global_parity_shards_read": parity["repair_shards_read"],
            "paired_last_chunk_shards_read": paired["repair_shards_read"],
            "por_detect_max_proof_wire_bytes": por_detect["max_proof_wire_bytes"],
            "por_heal_bandwidth_reduction_per_mille": por_heal["bandwidth_reduction_per_mille"],
            "doctor_card_id": card["id"],
            "doctor_card_sha256": card["card_sha256"],
            "global_raptorq_decodes_after_2_same_group_wipe": global_rec["global_raptorq_decodes"],
            "bundle_sha256": after_bundle_sha,
            "large_blob_sha256": restored_sha,
            "oracle_git_fsck_strict": True,
            "rollback_striped_raptorq_ok": True,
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
driver_exit=0
fge_run lrc-repair env PYTHONPATH="${REPOSITORY_ROOT}/scripts/e2e:${PYTHONPATH:-}" \
  python3 "${driver}" --fg-bin "${FG_BIN}" --summary "${summary}" || driver_exit=$?
fge_assert_exit 'FG-1VGMT-E2E-002' 0 "$driver_exit" \
  'DUR-002-LRC-V3 (8,2,2) + PoR <32 KiB + 50% BW cut + mixed loss and global RaptorQ recovery across SHA-1 & SHA-256'
[[ "$driver_exit" == 0 ]] || exit "$driver_exit"
fge_artifact "${summary}" lrc-por-summary

fge_phase teardown
fge_note summary "The LRC driver writes per-format measurements after both formats finish. Check FG-1VGMT-E2E-002 for the result."
