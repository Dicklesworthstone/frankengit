#!/usr/bin/env python3
"""Fail-closed driver unit tests & planted-fallback-bypass control (`frankengit-5a6t`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import conformal_combiner_e2e as drv  # noqa: E402


def good_summary() -> dict:
    fmt_row = {
        "object_format": "sha1",
        "serial_equivalence_32_writers_ok": True,
        "disjoint_refs_verified": 24,
        "contend_winner_exact": True,
        "idempotent_retries_ok": 2,
        "pinned_git_fsck_strict": True,
        "live_conformal_budget_card_sha256": "a" * 64,
        "timescale_min_ratio_milli": 25_000,
        "stall_conservative_fallback_verified": True,
        "stall_witness_shed_count": 3,
        "stall_regime_transition_card_sha256": "b" * 64,
        "static_rollback_verified": True,
        "invalid_mode_refused_exit2": True,
        "stats_32_adaptive": {"count": 27, "p50_us": 80_000, "p95_us": 200_000, "p99_us": 350_000},
    }
    sha256_row = copy.deepcopy(fmt_row)
    sha256_row["object_format"] = "sha256"
    return {
        "schema": "frankengit.conformal-combiner-e2e.v1",
        "bead": "frankengit-5a6t",
        "status": "pass",
        "fg_sha256_before": "1" * 64,
        "fg_sha256_after": "1" * 64,
        "formats": {"sha1": fmt_row, "sha256": sha256_row},
        "orphans": [],
        "obligations_outstanding": 0,
    }


class ConformalCombinerE2ETests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_summary(good_summary())

    def test_planted_fallback_bypass_control_rejected(self) -> None:
        # Planted mutant: disables CUSUM conservative fallback under fsync stall.
        s = good_summary()
        s["formats"]["sha256"]["stall_conservative_fallback_verified"] = False
        with self.assertRaises(AssertionError):
            drv.validate_summary(s)

        # Planted mutant: disables fgit-witness overload shedding.
        s2 = good_summary()
        s2["formats"]["sha1"]["stall_witness_shed_count"] = 0
        with self.assertRaises(AssertionError):
            drv.validate_summary(s2)

    def test_rejects_timescale_breach_or_neg051_tail_collapse(self) -> None:
        s1 = good_summary()
        s1["formats"]["sha1"]["timescale_min_ratio_milli"] = 9_999
        with self.assertRaises(AssertionError):
            drv.validate_summary(s1)

        s2 = good_summary()
        s2["formats"]["sha256"]["stats_32_adaptive"]["p99_us"] = 7_700_000
        with self.assertRaises(AssertionError):
            drv.validate_summary(s2)

    def test_rejects_binary_drift_missing_card_or_orphans(self) -> None:
        s1 = good_summary()
        s1["fg_sha256_after"] = "9" * 64
        with self.assertRaises(AssertionError):
            drv.validate_summary(s1)

        s2 = good_summary()
        s2["formats"]["sha1"]["live_conformal_budget_card_sha256"] = "not-hex"
        with self.assertRaises(AssertionError):
            drv.validate_summary(s2)

        s3 = good_summary()
        s3["orphans"] = [12345]
        with self.assertRaises(AssertionError):
            drv.validate_summary(s3)


if __name__ == "__main__":
    unittest.main()
