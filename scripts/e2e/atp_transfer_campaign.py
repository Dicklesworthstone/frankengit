#!/usr/bin/env python3
"""Real-binary E2E campaign for ATP-Git transfer (frankengit-root-doctrine-x2mv.4.22).

Drives the compiled `fg` binary across SHA-1 and SHA-256 repositories and verifies:
1. Exact-inventory incremental ATP transfer matches standard bundle sync byte-for-byte
   (same branches and same complete exported Git object set).
2. Probabilistic Bloom inventory (--bloom-bits 8) triggers exit 4 (repair_required),
   leaves destination refs untouched, and converges identically after atp-repair + atp-import --repair.
3. Section 33 statistical fallback (--fallback-trigger regime-alarm) disables adaptive delta/compression,
   emits full closure, and converges identically.
4. Tampered wire bytes refuse (exit 2), stale expected-old lease refuses canonically (exit 3),
   and exact idempotent retry returns the identical transaction decision (exit 0).
5. Wire bytes and wall time are measured for both standard and ATP transfers with an A/A control.
"""

import argparse
import json
import time
from pathlib import Path
import tempfile

from pull_request_smoke import TENANT, REPOSITORY, PRINCIPAL, fixture, document, require
from full_bundle_smoke import invoke, decode_export


def run_format(binary: str, algorithm: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"fg-atp-e2e-{algorithm}-") as directory:
        root = Path(directory)
        raw_source = root / "raw"
        source = root / "source"
        std_target = root / "std-target"
        atp_target = root / "atp-target"
        bloom_target = root / "bloom-target"
        fallback_target = root / "fallback-target"

        f = fixture(raw_source, algorithm)
        invoke(binary, ["init", source, TENANT, REPOSITORY, algorithm])
        invoke(binary, ["import", source, TENANT, REPOSITORY, PRINCIPAL, "source-seed", raw_source])

        # Rewind raw_source refs to base commit so targets start with shared base history.
        for ref in ("main", "topic"):
            (raw_source / "refs/heads" / ref).write_text(f["base"] + "\n", encoding="ascii")

        def seed_base(path: Path) -> None:
            invoke(binary, ["init", path, TENANT, REPOSITORY, algorithm])
            invoke(binary, ["import", path, TENANT, REPOSITORY, PRINCIPAL, "base-seed", raw_source])

        def list_refs(path: Path) -> dict:
            return document(
                invoke(
                    binary,
                    [
                        "branch",
                        "list",
                        path,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                    ],
                )
            )

        def export_full_objects(path: Path, name: str) -> tuple[dict, dict]:
            bundle_path = root / f"{name}.bundle"
            document(
                invoke(
                    binary,
                    [
                        "bundle",
                        "export",
                        path,
                        TENANT,
                        REPOSITORY,
                        bundle_path,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                    ],
                )
            )
            return decode_export(bundle_path.read_bytes(), algorithm)

        def bargs(op: str, path: Path, artifact: Path, *extra: str) -> list:
            return [
                "bundle",
                op,
                path,
                TENANT,
                REPOSITORY,
                artifact,
                "--trusted-local",
                "--object-format",
                algorithm,
                *extra,
            ]

        seed_base(std_target)
        seed_base(atp_target)
        seed_base(bloom_target)
        invoke(binary, ["init", fallback_target, TENANT, REPOSITORY, algorithm])

        # A/A control on standard sync-export bytes.
        std_aa_a = root / "std-aa-a.bundle"
        std_aa_b = root / "std-aa-b.bundle"
        sync_cmd_a = bargs(
            "sync-export",
            source,
            std_aa_a,
            "--ref",
            "refs/heads/main",
            "--ref",
            "refs/heads/topic",
            "--prerequisite",
            f["base"],
        )
        sync_cmd_b = bargs(
            "sync-export",
            source,
            std_aa_b,
            "--ref",
            "refs/heads/main",
            "--ref",
            "refs/heads/topic",
            "--prerequisite",
            f["base"],
        )
        t0 = time.monotonic_ns()
        document(invoke(binary, sync_cmd_a))
        document(
            invoke(
                binary,
                bargs(
                    "sync-import",
                    std_target,
                    std_aa_a,
                    "--principal",
                    PRINCIPAL,
                    "--key-stdin",
                    "--allow-ref-updates",
                    "--expect",
                    "refs/heads/main=" + f["base"],
                    "--expect",
                    "refs/heads/topic=" + f["base"],
                ),
                data=b"std-sync-key",
            )
        )
        std_wall_us = (time.monotonic_ns() - t0) // 1000
        document(invoke(binary, sync_cmd_b))
        std_bytes_a = std_aa_a.stat().st_size
        std_bytes_b = std_aa_b.stat().st_size
        require(std_bytes_a == std_bytes_b, "A/A control standard bundle wire bytes must match")

        # 1. Exact-inventory ATP incremental transfer.
        atp_inv = root / "atp.inv"
        atp_pkg = root / "atp.pkg"
        t1 = time.monotonic_ns()
        inv_doc = document(invoke(binary, bargs("atp-inventory", atp_target, atp_inv)))
        require(inv_doc["schema"] == "frankengit.cli.atp_inventory.v1", "inventory schema")
        exp_doc = document(
            invoke(
                binary,
                bargs(
                    "atp-export",
                    source,
                    atp_pkg,
                    "--inventory",
                    str(atp_inv),
                    "--ref",
                    "refs/heads/main",
                    "--ref",
                    "refs/heads/topic",
                ),
            )
        )
        require(exp_doc["plan_kind"] == "object_delta", f"expected object_delta, got {exp_doc}")
        require(exp_doc["controller_fallback"] == "none", "adaptive candidate selected")
        require(
            exp_doc["payload_count"] < exp_doc["manifest_object_count"],
            "ATP exact inventory must omit base objects",
        )
        imp_args = bargs(
            "atp-import",
            atp_target,
            atp_pkg,
            "--principal",
            PRINCIPAL,
            "--key-stdin",
            "--allow-ref-updates",
            "--expect",
            "refs/heads/main=" + f["base"],
            "--expect",
            "refs/heads/topic=" + f["base"],
        )
        imp_doc = document(invoke(binary, imp_args, data=b"atp-exact-key\n"))
        atp_wall_us = (time.monotonic_ns() - t1) // 1000
        require(imp_doc["command_committed"] is True and imp_doc["repair_required"] is False, "atp committed")
        require(imp_doc["reused_objects"] > 0, "atp reused verified base objects")
        require(imp_doc["node_closed"] is True, "atp node closed cleanly")

        # Idempotent exact replay must return identical tx_id and decision_sequence.
        replay_doc = document(invoke(binary, imp_args, data=b"atp-exact-key\n"))
        require(
            replay_doc["tx_id"] == imp_doc["tx_id"]
            and replay_doc["decision_sequence"] == imp_doc["decision_sequence"],
            "exact idempotent replay must match terminal decision",
        )

        # Stale lease with fresh key must refuse canonically with exit 3.
        stale_doc = document(invoke(binary, imp_args, code=3, data=b"atp-stale-key"))
        require(stale_doc["command_committed"] is False, "stale lease must refuse canonically")

        # Tampered package must refuse with exit 2.
        tampered_pkg = root / "atp-tampered.pkg"
        raw_pkg = bytearray(atp_pkg.read_bytes())
        raw_pkg[16] ^= 0xFF
        tampered_pkg.write_bytes(bytes(raw_pkg))
        invoke(
            binary,
            bargs(
                "atp-import",
                bloom_target,
                tampered_pkg,
                "--principal",
                PRINCIPAL,
                "--key-stdin",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=" + f["base"],
                "--expect",
                "refs/heads/topic=" + f["base"],
            ),
            code=2,
            data=b"tampered-key",
        )

        # Differential parity check: std_target vs atp_target.
        std_refs = list_refs(std_target)["branches"]
        atp_refs = list_refs(atp_target)["branches"]
        require(std_refs == atp_refs, "exact ATP refs must equal standard incremental bundle refs")
        std_adv, std_objs = export_full_objects(std_target, "std-check")
        atp_adv, atp_objs = export_full_objects(atp_target, "atp-check")
        require(std_adv == atp_adv and std_objs == atp_objs, "exact ATP object closure must equal standard bundle")

        # 2. Probabilistic Bloom false-positive -> exit 4 repair_required -> atp-repair -> commit.
        bloom_before = list_refs(bloom_target)["branches"]
        bloom_inv = root / "bloom.inv"
        bloom_pkg = root / "bloom.pkg"
        document(
            invoke(
                binary,
                bargs("atp-inventory", bloom_target, bloom_inv, "--bloom-bits", "8"),
            )
        )
        document(
            invoke(
                binary,
                bargs(
                    "atp-export",
                    source,
                    bloom_pkg,
                    "--inventory",
                    str(bloom_inv),
                    "--ref",
                    "refs/heads/main",
                    "--ref",
                    "refs/heads/topic",
                ),
            )
        )
        bloom_imp_args = bargs(
            "atp-import",
            bloom_target,
            bloom_pkg,
            "--principal",
            PRINCIPAL,
            "--key-stdin",
            "--allow-ref-updates",
            "--expect",
            "refs/heads/main=" + f["base"],
            "--expect",
            "refs/heads/topic=" + f["base"],
        )
        repair_doc = document(invoke(binary, bloom_imp_args, code=4, data=b"bloom-key"))
        require(repair_doc["repair_required"] is True and repair_doc["missing_count"] > 0, "bloom repair needed")
        require(
            list_refs(bloom_target)["branches"] == bloom_before,
            "repair_required must leave destination refs unchanged",
        )

        repair_file = root / "bloom.repair"
        oid_flags: list[str] = []
        for oid in repair_doc["missing_oids"]:
            oid_flags.extend(["--oid", oid])
        document(invoke(binary, bargs("atp-repair", source, repair_file, *oid_flags)))
        repaired_imp = document(
            invoke(
                binary,
                [*bloom_imp_args, "--repair", str(repair_file)],
                data=b"bloom-key",
            )
        )
        require(repaired_imp["command_committed"] is True, "repaired bloom import must commit")
        bloom_adv, bloom_objs = export_full_objects(bloom_target, "bloom-check")
        require(bloom_adv == std_adv and bloom_objs == std_objs, "bloom + repair must match standard bundle")

        # 3. Section 33 fallback (--fallback-trigger regime-alarm) -> full closure parity.
        fb_pkg = root / "fallback.pkg"
        fb_exp = document(
            invoke(
                binary,
                bargs(
                    "atp-export",
                    source,
                    fb_pkg,
                    "--inventory",
                    str(atp_inv),
                    "--fallback-trigger",
                    "regime-alarm",
                ),
            )
        )
        require(fb_exp["controller_fallback"] == "RegimeAlarm", "fallback trigger recorded")
        require(
            fb_exp["payload_count"] == fb_exp["manifest_object_count"]
            and fb_exp["compressed_payload_count"] == 0,
            "fallback sends full uncompressed closure",
        )
        fb_imp = document(
            invoke(
                binary,
                bargs(
                    "atp-import",
                    fallback_target,
                    fb_pkg,
                    "--principal",
                    PRINCIPAL,
                    "--key-stdin",
                    "--allow-ref-updates",
                    "--expect",
                    "refs/heads/main=absent",
                    "--expect",
                    "refs/heads/topic=absent",
                ),
                data=b"fallback-key",
            )
        )
        require(fb_imp["command_committed"] is True, "fallback package must commit")
        fb_adv, fb_objs = export_full_objects(fallback_target, "fallback-check")
        require(fb_adv == std_adv and fb_objs == std_objs, "fallback transfer must match standard bundle")

        return {
            "parity_exact": True,
            "parity_bloom_repair": True,
            "parity_fallback": True,
            "aa_equal": std_bytes_a == std_bytes_b,
            "std_inc_bytes": std_bytes_a,
            "atp_inv_bytes": atp_inv.stat().st_size,
            "atp_pkg_bytes": atp_pkg.stat().st_size,
            "atp_total_bytes": atp_inv.stat().st_size + atp_pkg.stat().st_size,
            "std_wall_us": std_wall_us,
            "atp_wall_us": atp_wall_us,
            "bloom_missing_count": repair_doc["missing_count"],
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    summary = {
        "sha1": run_format(args.fg, "sha1"),
        "sha256": run_format(args.fg, "sha256"),
    }
    Path(args.summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
