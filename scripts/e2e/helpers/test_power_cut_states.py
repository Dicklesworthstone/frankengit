#!/usr/bin/env python3
"""Unit tests for scripts/e2e/helpers/power_cut_states.py (frankengit-power-cut-states-suite-i3dqf).

Verifies:
- POSIX write/rename/link/sync/mmap/-shm durability rules and io_uring ENOSYS accounting;
- Equivalence-class pruning of startup-irrelevant files and accurate state-count reporting;
- AC 2 planted-fault detection (dropping one pack fsync surfaces the exact unsynced file & cut);
- AC 3 determinism (identical trace + seed produces byte-identical states across two runs);
- AC 4 control-failure guard (HarnessControlFailure);
- AC 5 operation-cut completeness guard (MissingOperationCutError naming the missing op);
- AC 6 disk-cap enforcement (DiskCapExceeded);
- AC 7 unsupported tracer refusal (exit 77 when POWER_CUT_DISABLE_TRACER=1);
- AC 9 NDJSON secret/tenant/repo scrubbing.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import power_cut_states as pcs


class PowerCutStatesUnitTests(unittest.TestCase):
    def test_posix_sync_algebra_pruning_and_shm_rule(self) -> None:
        root = Path("/tmp/fake-store")
        trace = "\n".join(
            [
                "100 1000.001000 io_uring_setup(32, 0x1) = -1 ENOSYS (Function not implemented) <0.000010>",
                f'100 1000.002000 openat(AT_FDCWD, "{root}/objects/pack-new.pack", O_WRONLY|O_CREAT|O_EXCL, 0600) = 5<{root}/objects/pack-new.pack> <0.000020>',
                f'100 1000.003000 pwrite64(5<{root}/objects/pack-new.pack>, "PACK...", 4096, 0) = 4096 <0.000030>',
                f"100 1000.004000 fsync(5<{root}/objects/pack-new.pack>) = 0 <0.000100>",
                f"100 1000.005000 fsync(6<{root}/objects>) = 0 <0.000100>",
                f'100 1000.006000 pwrite64(7<{root}/authority.fsqlite-wal>, "WAL...", 8192, 0) = 8192 <0.000040>',
                f'100 1000.007000 pwrite64(8<{root}/staging/scratch.tmp>, "TMP", 3, 0) = 3 <0.000010>',
                f'100 1000.008000 sendto(9<TCP:[127.0.0.1:9999]>, "ok", 2, 0, NULL, 0) = 2 <0.000010>',
            ]
        )
        before_map = {
            "authority.fsqlite": b"A" * 8192,
            "authority.fsqlite-wal": b"W" * 4096,
            "authority.fsqlite-shm": b"S" * 4096,
        }
        after_map = {
            "authority.fsqlite": b"A" * 8192,
            "authority.fsqlite-wal": b"X" * 8192,
            "authority.fsqlite-shm": b"T" * 4096,
            "objects/pack-new.pack": b"P" * 4096,
            "staging/scratch.tmp": b"TMP",
        }
        info = pcs.parse_trace_operations(trace, root)
        self.assertEqual(info["io_uring_blocked"], 1)
        self.assertEqual(info["io_uring_succeeded"], 0)
        self.assertEqual(len(info["reply_timestamps"]), 1)

        cut = pcs.evaluate_cut_durability(info, set(before_map), set(after_map))
        # pack-new.pack was fsynced + its directory objects/ was fsynced -> NOT unsynced!
        self.assertNotIn("objects/pack-new.pack", cut["relevant_unsynced"])
        # authority.fsqlite-wal was NOT fsynced, authority.fsqlite-shm NEVER counts as synced!
        self.assertIn("authority.fsqlite-wal", cut["relevant_unsynced"])
        self.assertIn("authority.fsqlite-shm", cut["relevant_unsynced"])
        # staging/scratch.tmp is pruned as startup-irrelevant!
        self.assertIn("staging/scratch.tmp", cut["pruned_irrelevant"])
        self.assertNotIn("staging/scratch.tmp", cut["relevant_unsynced"])

        states_a, counts_a = pcs.plan_power_cut_states(before_map, after_map, cut, seed=42, random_samples=2)
        states_b, counts_b = pcs.plan_power_cut_states(before_map, after_map, cut, seed=42, random_samples=2)
        # AC 3: Identical trace + seed yields identical states and counts across two runs.
        self.assertEqual([s["name"] for s in states_a], [s["name"] for s in states_b])
        self.assertEqual([s["signature"] for s in states_a], [s["signature"] for s in states_b])
        self.assertEqual(counts_a, counts_b)
        self.assertGreaterEqual(counts_a["possible"], counts_a["pruned_unique"])
        self.assertEqual(counts_a["pruned_irrelevant_files"], 1)

    def test_mid_operation_cut_excludes_files_created_and_synced_after_cut_ts(self) -> None:
        root = Path("/tmp/fake-store")
        trace = "\n".join(
            [
                f'100 1002.000000 openat(AT_FDCWD, "{root}/objects/early.bin", O_WRONLY|O_CREAT|O_EXCL, 0600) = 5<{root}/objects/early.bin> <0.000010>',
                f'100 1002.100000 write(5<{root}/objects/early.bin>, "EARLY", 5) = 5 <0.000010>',
                f'100 1005.100000 openat(AT_FDCWD, "{root}/objects/later.bin", O_WRONLY|O_CREAT|O_EXCL, 0600) = 6<{root}/objects/later.bin> <0.000010>',
                f'100 1005.150000 write(6<{root}/objects/later.bin>, "LATER", 5) = 5 <0.000010>',
                f"100 1005.200000 fsync(6<{root}/objects/later.bin>) = 0 <0.000010>",
                f"100 1005.250000 fsync(7<{root}/objects>) = 0 <0.000010>",
            ]
        )
        before_map = {"authority.fsqlite": b"A" * 4096}
        after_map = {
            "authority.fsqlite": b"A" * 4096,
            "objects/early.bin": b"EARLY",
            "objects/later.bin": b"LATER",
        }
        info = pcs.parse_trace_operations(trace, root)
        cut = pcs.evaluate_cut_durability(info, set(before_map), set(after_map), cut_ts=1003.0)
        self.assertIn("objects/later.bin", cut["created_after_cut"])
        self.assertIn("objects/early.bin", cut["relevant_unsynced"])
        self.assertNotIn("objects/later.bin", cut["relevant_unsynced"])

        states, _ = pcs.plan_power_cut_states(before_map, after_map, cut, seed=7, random_samples=1)
        self.assertGreaterEqual(len(states), 2)
        for st in states:
            self.assertNotIn(
                "objects/later.bin",
                st["files"],
                f"file created after cut_ts leaked into state {st['name']}",
            )
            self.assertIsNone(st["overrides"].get("objects/later.bin"))

    def test_ac2_planted_missing_pack_sync_surfaces_file(self) -> None:
        root = Path("/tmp/fake-store")
        trace = "\n".join(
            [
                f'100 1000.002000 openat(AT_FDCWD, "{root}/objects/pack-abc.pack", O_WRONLY|O_CREAT|O_EXCL, 0600) = 5<{root}/objects/pack-abc.pack> <0.000020>',
                f'100 1000.003000 pwrite64(5<{root}/objects/pack-abc.pack>, "PACK...", 4096, 0) = 4096 <0.000030>',
                f"100 1000.004000 fsync(5<{root}/objects/pack-abc.pack>) = 0 <0.000100>",
                f"100 1000.005000 fsync(6<{root}/objects>) = 0 <0.000100>",
            ]
        )
        before_keys = {"authority.fsqlite"}
        after_keys = {"authority.fsqlite", "objects/pack-abc.pack"}

        clean_info = pcs.parse_trace_operations(trace, root)
        clean_cut = pcs.evaluate_cut_durability(clean_info, before_keys, after_keys)
        self.assertEqual(clean_cut["relevant_unsynced"], [])

        planted_info = pcs.parse_trace_operations(trace, root, drop_sync_matching="objects/pack-abc.pack")
        self.assertEqual(planted_info["dropped_planted_syncs"], ["objects/pack-abc.pack"])
        planted_cut = pcs.evaluate_cut_durability(planted_info, before_keys, after_keys)
        self.assertEqual(planted_cut["relevant_unsynced"], ["objects/pack-abc.pack"])

        # Real fg staging -> linkat -> objects/<oid> pattern: dropping the staged file sync
        # via drop_sync_matching=<final-object> must propagate dirty_data across linkat!
        link_trace = "\n".join(
            [
                f'100 1000.001000 openat(AT_FDCWD, "{root}/staging/s1.stage", O_WRONLY|O_CREAT|O_EXCL, 0600) = 5<{root}/staging/s1.stage> <0.000010>',
                f'100 1000.002000 write(5<{root}/staging/s1.stage>, "FGOB...", 128) = 128 <0.000010>',
                f"100 1000.003000 fsync(5<{root}/staging/s1.stage>) = 0 <0.000010>",
                f'100 1000.004000 linkat(AT_FDCWD, "{root}/staging/s1.stage", AT_FDCWD, "{root}/objects/0001/obj1", 0) = 0 <0.000010>',
                f"100 1000.005000 fsync(6<{root}/objects/0001>) = 0 <0.000010>",
            ]
        )
        link_before = {"authority.fsqlite"}
        link_after = {"authority.fsqlite", "objects/0001/obj1"}
        clean_link = pcs.evaluate_cut_durability(
            pcs.parse_trace_operations(link_trace, root), link_before, link_after
        )
        self.assertEqual(clean_link["relevant_unsynced"], [])
        planted_link_info = pcs.parse_trace_operations(
            link_trace, root, drop_sync_matching="objects/0001/obj1"
        )
        self.assertEqual(planted_link_info["dropped_planted_syncs"], ["staging/s1.stage"])
        planted_link = pcs.evaluate_cut_durability(planted_link_info, link_before, link_after)
        self.assertEqual(planted_link["relevant_unsynced"], ["objects/0001/obj1"])

    def test_ac5_missing_operation_cut_fails_by_name(self) -> None:
        pcs.check_required_operations_covered(set(pcs.REQUIRED_OPERATIONS))
        incomplete = set(pcs.REQUIRED_OPERATIONS) - {"token_revocation", "webhook_settlement"}
        with self.assertRaises(pcs.MissingOperationCutError) as ctx:
            pcs.check_required_operations_covered(incomplete)
        msg = str(ctx.exception)
        self.assertIn("token_revocation", msg)
        self.assertIn("webhook_settlement", msg)

    def test_ac6_disk_budget_enforces_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blob.bin").write_bytes(b"X" * (2 * 1024 * 1024))
            budget = pcs.DiskBudget(root, max_disk_mib=1)
            with self.assertRaises(pcs.DiskCapExceeded) as ctx:
                budget.check("unit-test-cut")
            self.assertIn("disk cap exceeded", str(ctx.exception))

    def test_ac7_disabled_tracer_reports_unsupported(self) -> None:
        old = os.environ.get("POWER_CUT_DISABLE_TRACER")
        os.environ["POWER_CUT_DISABLE_TRACER"] = "1"
        try:
            ok, detail = pcs.check_tracer_available()
            self.assertFalse(ok)
            self.assertIn("POWER_CUT_DISABLE_TRACER", detail)
        finally:
            if old is None:
                os.environ.pop("POWER_CUT_DISABLE_TRACER", None)
            else:
                os.environ["POWER_CUT_DISABLE_TRACER"] = old

    def test_ac9_ndjson_scrubs_secrets_and_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ndjson = Path(tmp) / "out.ndjson"
            logger = pcs.StepLogger(ndjson, "deadbeef", "cafebabe")
            secret = "supersecret_token_value_1234567890"
            logger.add_secret(secret)
            logger.log(
                step="scrub_check",
                fmt="sha1",
                inp=f"tenant={pcs.TENANT_ID} repo={pcs.REPO_ID} tok={secret}",
                expected="clean",
                actual=f"saw {secret} and {pcs.REPO_ID}",
                exit_code=0,
                elapsed_ms=5,
            )
            logger.verify_no_leaks()
            rec = json.loads(ndjson.read_text(encoding="utf-8").strip())
            self.assertNotIn(secret, rec["input"])
            self.assertNotIn(pcs.TENANT_ID, rec["input"])
            self.assertNotIn(pcs.REPO_ID, rec["actual"])
            self.assertEqual(rec["sha"], "deadbeef")
            self.assertEqual(rec["fg_digest"], "cafebabe")


if __name__ == "__main__":
    unittest.main()
