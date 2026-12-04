#!/usr/bin/env python3
"""Real-binary E2E campaign for storage maintenance (frankengit-root-doctrine-x2mv.4.10).

Drives the compiled `fg` binary across SHA-1 and SHA-256 persisted repositories:
1. Authenticated GC/retention (`fg gc` dry-run then `--apply`) reclaims planted
   unreferenced physical objects, abandoned `staging/` residue, and superseded
   `received-packs/` + `derived-index-generations/` caches while retaining every
   live authority-reachable object.
2. RaptorQ microsegment protection (`fg repair protect`) persists DUR-016
   (`microsegment_v1`) parity bundles and records measured storage amplification.
3. Planted on-disk object bit-flip and physical object deletion are detected by
   `fg scrub` (exit 3), reported without mutation by dry-run `fg repair run`
   (exit 3), refused under a mismatched `--expected-head` (exit 2), repaired
   under `--apply --drop-source-symbols 2` (exit 0), and verified clean by a
   post-repair `fg scrub` (exit 0, 0 findings).
4. Equivalence-checked compaction (`fg compact` dry-run and `--apply`) produces
   a deterministic `generation_id` with `logical_equivalence_verified == true`.
5. Exporting a full bundle after GC + repair + compaction matches the baseline
   pre-maintenance bundle's refs and decoded Git objects identically.
"""

import argparse
import fcntl
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from full_bundle_smoke import decode_export, invoke
from pull_request_smoke import PRINCIPAL, REPOSITORY, TENANT, document, fixture, require


def run_raw(binary: str, args: list) -> subprocess.CompletedProcess:
    return subprocess.run(
        [binary, *[str(a) for a in args]],
        capture_output=True,
        text=True,
        check=False,
    )


def find_canonical_object_files(storage: Path) -> list[Path]:
    objects_root = storage / "objects"
    found = sorted(
        p for p in objects_root.rglob("*") if p.is_file() and not p.name.endswith(".tmp")
    )
    require(len(found) >= 2, f"expected >=2 canonical object files under {objects_root}")
    return found


def flip_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    require(len(data) > 0, f"object file {path} unexpectedly empty")
    data[-1] ^= 0xFF
    path.write_bytes(bytes(data))


def run_format(binary: str, algorithm: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"fg-maint-e2e-{algorithm}-") as directory:
        root = Path(directory)
        raw_source = root / "raw"
        node = root / "node"

        fixture(raw_source, algorithm)
        invoke(binary, ["init", node, TENANT, REPOSITORY, algorithm])
        invoke(binary, ["import", node, TENANT, REPOSITORY, PRINCIPAL, "maint-seed", raw_source])

        common = [
            node,
            TENANT,
            REPOSITORY,
            "--trusted-local",
            "--object-format",
            algorithm,
        ]

        # 1. Baseline bundle export before any maintenance or faults.
        before_bundle = root / "before.bundle"
        document(
            invoke(
                binary,
                [
                    "bundle",
                    "export",
                    node,
                    TENANT,
                    REPOSITORY,
                    before_bundle,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                ],
            )
        )
        before_refs, before_objs = decode_export(before_bundle.read_bytes(), algorithm)

        # 2. Plant orphan physical object + abandoned staging + superseded caches.
        existing_objects = find_canonical_object_files(node)
        orphan_hex = "fe" * (20 if algorithm == "sha1" else 32)
        orphan_file = existing_objects[0].parent / orphan_hex
        orphan_file.write_bytes(b"unreferenced-orphan-payload-for-gc-e2e")

        staging_file = node / "staging" / "abandoned-upload.stage"
        staging_file.parent.mkdir(parents=True, exist_ok=True)
        staging_file.write_bytes(b"abandoned-staging-residue" * 4)

        # Hold a REAL cross-process OS flock on an active staging file while `fg gc --apply` runs!
        active_staging_file = node / "staging" / "active-concurrent-writer.stage"
        active_staging_file.write_bytes(b"in-flight-staged-upload-must-survive")

        # Plant obsolete maintenance debris (.rq and superseded compaction files).
        stale_rq = node / "maintenance" / "raptorq" / (("ab" * 32) + ".rq")
        stale_rq.parent.mkdir(parents=True, exist_ok=True)
        stale_rq.write_bytes(b"obsolete-raptorq-bundle" * 8)

        stale_gen = node / "maintenance" / "compaction" / (("cd" * 32) + ".gen.json")
        stale_gen.parent.mkdir(parents=True, exist_ok=True)
        stale_gen.write_text(
            '{"schema":"frankengit.compaction_generation.v1","generation_id":"old","input_head":"stale-head","manifest_digests":[]}\n'
        )
        stale_seg = node / "maintenance" / "compaction" / (("ef" * 32) + ".microseg")
        stale_seg.write_bytes(b"obsolete-compaction-segment" * 8)

        received_pack_file = node / "received-packs" / "superseded.pack"
        received_pack_file.parent.mkdir(parents=True, exist_ok=True)
        received_pack_file.write_bytes(b"superseded-pack-bytes" * 4)

        derived_gen_dir = node / "derived-index-generations" / "gen-0"
        derived_gen_dir.mkdir(parents=True, exist_ok=True)
        (derived_gen_dir / "old.idx").write_bytes(b"superseded-index-bytes" * 4)

        with active_staging_file.open("r+b") as active_lock_fh:
            fcntl.flock(active_lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            # Dry-run GC must report reclaimable bytes and touch nothing on disk.
            gc_dry = document(invoke(binary, ["gc", *common]))
            require(gc_dry["schema"] == "frankengit.cli.gc.v1", f"unexpected gc schema: {gc_dry}")
            require(gc_dry["apply"] is False, "gc dry-run must report apply=false")
            require(gc_dry["total_reclaimable_bytes"] > 0, "gc dry-run must find reclaimable bytes")
            require(gc_dry["total_freed_bytes"] == 0, "gc dry-run must free 0 bytes")
            require(gc_dry["protected_staging_entries"] >= 1, "gc dry-run must recognize active locked staging")
            require(orphan_file.exists() and staging_file.exists(), "gc dry-run must not delete files")

            # Grace-horizon persistence check (--grace-generations 1 across fresh processes):
            # Step 2a: tombstones orphan on gen G without deleting it!
            gc_grace_1 = document(invoke(binary, ["gc", *common, "--grace-generations", "1", "--apply"]))
            require(gc_grace_1["tombstoned_in_grace"] >= 1, "gc --grace-generations 1 must tombstone orphan")
            require(gc_grace_1["persisted_tombstones"] >= 1, "gc must persist tombstone across restarts")
            require(gc_grace_1["physically_deleted_objects"] == 0, "orphan in grace must not be deleted yet")
            require(orphan_file.exists(), "orphan in grace must still exist on disk")
            require(active_staging_file.exists(), "cross-process flocked staging file MUST survive fg gc --apply")
            require(gc_grace_1["protected_staging_entries"] >= 1, "protected_staging_entries must count flocked file")
            require(not staging_file.exists(), "unleased abandoned staging file must be removed")
            require(not stale_rq.exists(), "obsolete .rq artifact must be removed")
            require(not stale_gen.exists() and not stale_seg.exists(), "obsolete compaction artifacts must be removed")
            require(not received_pack_file.exists(), "received-pack residue must be removed")
            require(not derived_gen_dir.exists(), "superseded derived-index gen must be removed")

            # Step 2b: advance authority head by 1 generation (create a tag/branch ref)
            # then re-run `fg gc --grace-generations 1 --apply` in a fresh process ->
            # persisted grace horizon matures and deletes the orphan!
            main_tip = before_refs[b"refs/heads/main"]
            invoke(
                binary,
                [
                    "branch",
                    "create",
                    node,
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                    "--principal",
                    PRINCIPAL,
                    "--idempotency-key",
                    "gc-grace-advance",
                    "--ref",
                    "refs/heads/gc-grace-step",
                    "--target",
                    main_tip,
                ],
            )
            gc_apply = document(invoke(binary, ["gc", *common, "--grace-generations", "1", "--apply"]))
            require(gc_apply["apply"] is True, "gc --apply must report apply=true")
            require(gc_apply["retention_root_published"] is True, "gc --apply must publish retention root")
            require(gc_apply["physically_deleted_objects"] >= 1, "matured orphan must be deleted after grace")
            require(gc_apply["persisted_tombstones"] == 0, "tombstone store must prune deleted orphan")
            require(not orphan_file.exists(), "matured orphan must be removed by gc --apply")
            require(active_staging_file.exists(), "active flocked staging file must still survive second gc")

        # After releasing the OS flock, `fg gc --apply` reclaims the now-unleased staging file!
        gc_after_unlock = document(invoke(binary, ["gc", *common, "--apply"]))
        require(not active_staging_file.exists(), "unlocked staging file must be reclaimed after lease release")
        # Remove helper branch so post-maintenance bundle matches baseline refs identically.
        invoke(
            binary,
            [
                "branch",
                "delete",
                node,
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                algorithm,
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                "gc-grace-cleanup",
                "--ref",
                "refs/heads/gc-grace-step",
                "--expected-tip",
                main_tip,
            ],
        )
        gc_grace_matured = (
            gc_grace_1["tombstoned_in_grace"] >= 1
            and gc_grace_1["physically_deleted_objects"] == 0
            and gc_apply["physically_deleted_objects"] >= 1
            and gc_apply["persisted_tombstones"] == 0
        )
        staging_lease_protected = (
            gc_grace_1["protected_staging_entries"] >= 1
            and gc_after_unlock["abandoned_staging_entries"] >= 1
        )
        stale_maint_reclaimed = (not stale_rq.exists()) and (not stale_gen.exists()) and (not stale_seg.exists())

        # 3. Protect node closure with RaptorQ microsegments.
        protect = document(invoke(binary, ["repair", "protect", *common]))
        require(
            protect["schema"] == "frankengit.cli.repair_protect.v1",
            f"unexpected protect schema: {protect}",
        )
        require(protect["objects_protected"] >= 2, "expected >=2 objects protected")
        require(protect["microsegments_created"] >= 1, "expected >=1 protected microsegment")
        snapshot_token = protect["snapshot_token"]

        # 4. Plant real storage faults: corrupt object[0], delete object[1].
        live_objects = find_canonical_object_files(node)
        flip_byte(live_objects[0])
        live_objects[1].unlink()

        # `fg scrub` must detect both faults and exit 3.
        scrub_broken = run_raw(binary, ["scrub", *common])
        require(
            scrub_broken.returncode == 3,
            f"expected fg scrub exit 3 after planted faults, got {scrub_broken.returncode}: {scrub_broken.stderr}",
        )
        scrub_broken_doc = json.loads(scrub_broken.stdout.strip().splitlines()[-1])
        require(
            len(scrub_broken_doc["findings"]) >= 2,
            f"expected >=2 scrub findings, got {scrub_broken_doc['findings']}",
        )

        # Dry-run `fg repair run` must exit 3, leave disk damaged, report repairable targets.
        repair_dry = run_raw(binary, ["repair", "run", *common])
        require(
            repair_dry.returncode == 3,
            f"expected dry-run repair exit 3, got {repair_dry.returncode}: {repair_dry.stderr}",
        )
        repair_dry_doc = json.loads(repair_dry.stdout.strip().splitlines()[-1])
        require(repair_dry_doc["apply"] is False, "dry-run repair must have apply=false")
        require(repair_dry_doc["objects_repaired"] == 0, "dry-run repair must repair 0 objects")
        require(
            repair_dry_doc["dry_run_repairable_targets"] >= 1,
            "dry-run repair must report repairable microsegments",
        )
        require(not live_objects[1].exists(), "dry-run repair must not restore deleted file")

        # Stale `--expected-head` refusal twin must exit 2 without repairing disk.
        stale_digest = hashlib.sha256(b"stale-authority-head-e2e").hexdigest()
        stale_token = f"alg:1:{stale_digest}"
        require(stale_token != snapshot_token, "stale head token must differ from live token")
        repair_stale = run_raw(
            binary,
            ["repair", "run", *common, "--apply", "--expected-head", stale_token],
        )
        require(
            repair_stale.returncode == 2,
            f"expected stale-head repair refusal exit 2, got {repair_stale.returncode}",
        )
        require(not live_objects[1].exists(), "stale-head refusal must not mutate disk")

        # Live `--apply --drop-source-symbols 2` must reconstruct via parity symbols and exit 0.
        repair_apply = document(
            invoke(
                binary,
                [
                    "repair",
                    "run",
                    *common,
                    "--apply",
                    "--expected-head",
                    snapshot_token,
                    "--drop-source-symbols",
                    "2",
                ],
            )
        )
        require(repair_apply["apply"] is True, "repair --apply must report apply=true")
        require(repair_apply["repairs_published"] >= 1, "repair --apply must publish >=1 repair")
        require(repair_apply["objects_repaired"] >= 2, "repair --apply must repair >=2 objects")
        require(live_objects[1].exists(), "deleted object must be restored on disk")

        # Post-repair `fg scrub` must exit 0 with 0 findings and full verification.
        scrub_clean = document(invoke(binary, ["scrub", *common]))
        require(scrub_clean["findings"] == [], f"expected 0 scrub findings, got {scrub_clean}")
        require(
            scrub_clean["all_selected_object_bytes_verified"] is True,
            "post-repair scrub must verify every selected object",
        )

        # 5. Equivalence-checked compaction (dry-run then --apply) with deterministic GenerationId.
        compact_dry = document(
            invoke(binary, ["compact", *common, "--expected-head", snapshot_token])
        )
        compact_apply = document(
            invoke(binary, ["compact", *common, "--apply", "--expected-head", snapshot_token])
        )
        require(compact_dry["logical_equivalence_verified"] is True, "compact dry-run equivalence")
        require(compact_apply["logical_equivalence_verified"] is True, "compact apply equivalence")
        require(compact_apply["output_segments"] >= 1, "compact must produce >=1 segment")
        require(
            compact_dry["generation_id"] == compact_apply["generation_id"],
            "compact generation_id must be deterministic across dry-run and apply",
        )

        # 6. Full post-maintenance bundle export must match baseline byte-for-byte.
        after_bundle = root / "after.bundle"
        document(
            invoke(
                binary,
                [
                    "bundle",
                    "export",
                    node,
                    TENANT,
                    REPOSITORY,
                    after_bundle,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                ],
            )
        )
        after_refs, after_objs = decode_export(after_bundle.read_bytes(), algorithm)
        restore_identical = (before_refs == after_refs) and (before_objs == after_objs)
        require(restore_identical, "post-maintenance bundle does not match baseline")

        return {
            "gc_reclaimed": (gc_grace_1["total_freed_bytes"] + gc_apply["total_freed_bytes"]) > 0,
            "gc_freed_bytes": gc_grace_1["total_freed_bytes"] + gc_apply["total_freed_bytes"],
            "gc_grace_matured": gc_grace_matured,
            "staging_lease_protected": staging_lease_protected,
            "stale_maint_reclaimed": stale_maint_reclaimed,
            "objects_protected": protect["objects_protected"],
            "coding_amplification_per_mille": protect["coding_amplification_per_mille"],
            "scrub_detected_faults": len(scrub_broken_doc["findings"]) >= 2,
            "stale_head_refused": repair_stale.returncode == 2,
            "repaired_and_verified_clean": (
                repair_apply["objects_repaired"] >= 2
                and scrub_clean["findings"] == []
                and scrub_clean["all_selected_object_bytes_verified"] is True
            ),
            "compaction_equivalence_verified": (
                compact_apply["logical_equivalence_verified"] is True
                and compact_dry["generation_id"] == compact_apply["generation_id"]
            ),
            "restore_identical": restore_identical,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, help="Path to prebuilt fg binary")
    parser.add_argument("--summary", required=True, help="Path to write summary JSON")
    args = parser.parse_args()

    summary = {
        "sha1": run_format(args.fg, "sha1"),
        "sha256": run_format(args.fg, "sha256"),
    }
    Path(args.summary).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
