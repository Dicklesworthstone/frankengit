#!/usr/bin/env python3
"""Fail-closed unit tests for cross_repo_dedup_e2e.py summary validation."""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cross_repo_dedup_e2e as drv


def valid_summary() -> dict:
    fmt_entry = {
        "format": "sha1",
        "unshared_ab_bytes": 320000,
        "shared_ab_bytes": 165000,
        "savings_bps": 4843,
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
        "gc_after_repo_a_deleted_objects": 3,
        "gc_after_repo_a_retained_objects": 23,
        "repo_b_git_oracle": {"git_fsck_strict_passed": True},
        "gc_after_repo_b_freed_bytes": 165000,
        "final_pool_objects": 0,
        "staging_leftover_count": 0,
    }
    sha256_entry = copy.deepcopy(fmt_entry)
    sha256_entry["format"] = "sha256"
    return {
        "schema_version": 1,
        "bead": "frankengit-pj3v",
        "fg_sha256_before": "a" * 64,
        "fg_sha256_after": "a" * 64,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": {"sha1": fmt_entry, "sha256": sha256_entry},
    }


class CrossRepoDedupValidatorTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_summary(valid_summary())

    def test_low_savings_or_cross_tenant_leak_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["formats"]["sha1"]["savings_bps"] = 3999
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["formats"]["sha256"]["foreign_tenant_c_shared_bytes"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

        s3 = valid_summary()
        s3["formats"]["sha1"]["existence_oracle_indistinguishable"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s3)

    def test_binary_drift_or_unreclaimed_pool_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["fg_sha256_after"] = "b" * 64
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["formats"]["sha256"]["final_pool_objects"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)


if __name__ == "__main__":
    unittest.main()
