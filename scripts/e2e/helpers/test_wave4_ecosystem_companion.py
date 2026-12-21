#!/usr/bin/env python3
"""Fail-closed unit tests for wave4_ecosystem_companion.py (frankengit-zyut).

Proves the Wave 4 companion campaign validator fails closed on:
  1. Missing or non-advancing rs36 leader failover assertions;
  2. Missing cross-tenant isolation probe, cross-tenant byte leak, or low dedup savings;
  3. Non-zero D-WEB browser console/network/page errors (> 0);
  4. Omitted autonomous-merge revocation-race or target-move-race checks;
  5. Candidate binary SHA-256 drift, non-empty orphans, or leaked obligations.
"""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import wave4_ecosystem_companion as drv


def valid_summary() -> dict:
    pj3v_fmt = {
        "unshared_ab_bytes": 346572,
        "shared_ab_bytes": 178264,
        "savings_bps": 4856,
        "foreign_tenant_shared_bytes": 0,
        "cross_tenant_probe_verified": True,
        "all_refusals_verified": True,
        "existence_oracle_indistinguishable": True,
        "git_fsck_strict_passed": True,
        "gc_reclaimed_all": True,
        "gc_after_repo_b_freed_bytes": 172642,
    }
    tapj_fmt = {
        "passed": True,
        "server_drained_exit": 0,
        "page_error_count": 0,
        "unhandled_rejection_count": 0,
        "console_error_count": 0,
        "network_error_count": 0,
        "issue_count_after_reload_retry": 1,
        "read_only_fallback_active": True,
    }
    ckw6_fmt = {
        "all_refusals_verified": True,
        "revocation_race_verified": True,
        "target_move_race_verified": True,
        "sensitive_path_prompt_injection_verified": True,
        "clean_atomic_landing": True,
        "cold_reopen_verified": True,
        "idempotent_retry_recovered": True,
    }
    return {
        "schema_version": 1,
        "bead": "frankengit-zyut",
        "fg_sha256_before": "a" * 64,
        "fg_sha256_after": "a" * 64,
        "authorityd_sha256_before": "b" * 64,
        "authorityd_sha256_after": "b" * 64,
        "orphans": [],
        "obligations_outstanding": 0,
        "pillars": {
            "rs36_authorityd_cluster": {
                "passed": True,
                "duration_ms": 12000,
                "initial_leader": 1,
                "failover_leader": 2,
                "initial_term": 1,
                "failover_term": 2,
                "rejoin_term_matched": True,
                "sha1_commits": 6,
                "sha256_commits": 6,
                "doctor_sha1_ok": True,
                "doctor_sha256_ok": True,
                "doctor_sha1_issues": 6,
                "doctor_sha256_issues": 6,
            },
            "pj3v_cross_repo_dedup": {
                "passed": True,
                "duration_ms": 11000,
                "orphans": [],
                "obligations_outstanding": 0,
                "sha1": copy.deepcopy(pj3v_fmt),
                "sha256": copy.deepcopy(pj3v_fmt),
            },
            "tapj_dweb_browser": {
                "passed": True,
                "duration_ms": 15000,
                "schema_drift_clean": True,
                "sdk_tsc_and_unit_passed": True,
                "react_tsc_passed": True,
                "browser_console_and_network_errors": 0,
                "orphans": [],
                "obligations_outstanding": 0,
                "sha1": copy.deepcopy(tapj_fmt),
                "sha256": copy.deepcopy(tapj_fmt),
            },
            "ckw6_autonomous_merge": {
                "passed": True,
                "duration_ms": 7500,
                "orphans": [],
                "obligations_outstanding": 0,
                "sha1": copy.deepcopy(ckw6_fmt),
                "sha256": copy.deepcopy(ckw6_fmt),
            },
        },
    }


class Wave4EcosystemValidatorTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_summary(valid_summary())

    def test_missing_failover_assertions_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["pillars"]["rs36_authorityd_cluster"]["failover_leader"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["pillars"]["rs36_authorityd_cluster"]["failover_term"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

        s3 = valid_summary()
        del s3["pillars"]["rs36_authorityd_cluster"]
        with self.assertRaises(ValueError):
            drv.validate_summary(s3)

    def test_missing_cross_tenant_isolation_probe_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["pillars"]["pj3v_cross_repo_dedup"]["sha1"]["cross_tenant_probe_verified"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["pillars"]["pj3v_cross_repo_dedup"]["sha256"]["foreign_tenant_shared_bytes"] = 64
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

        s3 = valid_summary()
        s3["pillars"]["pj3v_cross_repo_dedup"]["sha1"]["savings_bps"] = 3500
        with self.assertRaises(ValueError):
            drv.validate_summary(s3)

    def test_browser_console_or_network_errors_gt_zero_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["pillars"]["tapj_dweb_browser"]["browser_console_and_network_errors"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["pillars"]["tapj_dweb_browser"]["sha256"]["page_error_count"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

        s3 = valid_summary()
        s3["pillars"]["tapj_dweb_browser"]["sha1"]["unhandled_rejection_count"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s3)

    def test_omitted_revocation_race_checks_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["pillars"]["ckw6_autonomous_merge"]["sha1"]["revocation_race_verified"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["pillars"]["ckw6_autonomous_merge"]["sha256"]["target_move_race_verified"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

    def test_binary_drift_or_orphans_fails_closed(self) -> None:
        s1 = valid_summary()
        s1["fg_sha256_after"] = "c" * 64
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["orphans"] = ["leaked-pid-1234"]
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)

        s3 = valid_summary()
        s3["obligations_outstanding"] = 1
        with self.assertRaises(ValueError):
            drv.validate_summary(s3)


if __name__ == "__main__":
    unittest.main()
