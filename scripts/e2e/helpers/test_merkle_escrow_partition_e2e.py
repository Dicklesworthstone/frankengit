#!/usr/bin/env python3
"""Fail-closed unit tests for merkle_escrow_partition_e2e.py (frankengit-saguw)."""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import merkle_escrow_partition_e2e as drv


def valid_summary() -> dict:
    fmt = {
        "n_keys": 100_000,
        "divergent_expected": 10,
        "divergent_found": 10,
        "merkle_rounds": 14,
        "merkle_bytes": 18_500,
        "full_manifest_baseline_bytes": 6_200_000,
        "bandwidth_ratio_bps": 29,
        "subtrees_pruned": 80,
        "anti_rollback_refused": True,
        "max_round_trips_refused": True,
        "galaxy_brain_card_id": "gb-card-1",
        "galaxy_brain_card_verified": True,
    }
    return {
        "schema_version": 1,
        "bead": "frankengit-saguw",
        "test_bin_sha256_before": "a" * 64,
        "test_bin_sha256_after": "a" * 64,
        "orphans": [],
        "obligations_outstanding": 0,
        "merkle_100k": {"sha1": copy.deepcopy(fmt), "sha256": copy.deepcopy(fmt)},
        "partition_sigkill": {
            "global_quota": 100,
            "recovered_local_used_after_sigkill": 25,
            "recovered_remaining_after_sigkill": 5,
            "partition_total_used": 90,
            "post_heal_total_used": 100,
            "quota_exhausted_refused": True,
            "obligations_outstanding": 0,
            "escrow_ledger_card_id": "gb-card-2",
            "escrow_ledger_card_verified": True,
        },
        "fallback_mutant": {
            "direct_fallback_parity": True,
            "planted_sigkill_reset_mutant_true_used": 115,
            "planted_sigkill_reset_mutant_caught": True,
        },
        "cancel_sigterm": {
            "mid_sync_cancel_clean": True,
            "mid_lease_abort_conserved": True,
            "sigterm_reopen_clean": True,
            "orphans": [],
            "obligations_outstanding": 0,
        },
        "constitutional": {
            "fgit_resource_strict_l0": True,
            "forbid_unsafe_all": True,
            "zero_new_blake3_dep": True,
        },
        "ndjson_receipts_count": 2,
    }


class MerkleEscrowPartitionValidatorTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_summary(valid_summary())

    def test_bandwidth_ge_1pct_or_missing_anti_rollback_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["merkle_100k"]["sha1"]["bandwidth_ratio_bps"] = 100
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["merkle_100k"]["sha256"]["anti_rollback_refused"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

    def test_sigkill_reset_or_oversubscription_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["partition_sigkill"]["recovered_local_used_after_sigkill"] = 0
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["partition_sigkill"]["post_heal_total_used"] = 101
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

        s3 = valid_summary()
        s3["fallback_mutant"]["planted_sigkill_reset_mutant_caught"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s3)

    def test_l0_violation_or_leaked_obligations_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["constitutional"]["fgit_resource_strict_l0"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["obligations_outstanding"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)


if __name__ == "__main__":
    unittest.main()
