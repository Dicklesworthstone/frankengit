#!/usr/bin/env python3
"""Unit tests for FG-083b race campaign oracle (`workflow_merge_queue_races.py`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workflow_merge_queue_races as wmqr  # noqa: E402


def _clean_report() -> dict[str, object]:
    row = {
        "concurrent_enqueue_winner_pr": 9,
        "concurrent_enqueue_loser_pr": 7,
        "concurrent_enqueue_loser_refusal": "EvidenceStale",
        "tie_break_order": [9, 7, 11],
        "stale_lands": 0,
        "wasted_checks_or_preparations": 2,
        "queue_final_version": 12,
        "reply_loss_recovered": True,
        "key_reuse_refused": True,
        "direct_bypass_refused": True,
        "landed_transactions": [
            {"pr": 7, "tx_id": "tx1", "decision_sequence": 10},
            {"pr": 9, "tx_id": "tx2", "decision_sequence": 15},
            {"pr": 11, "tx_id": "tx3", "decision_sequence": 21},
        ],
    }
    return {
        "schema": "frankengit.merge-queue-races.v1",
        "formats": {"sha1": copy.deepcopy(row), "sha256": copy.deepcopy(row)},
    }


class TestMergeQueueRaceOracle(unittest.TestCase):
    def test_clean_report_passes_and_planted_regressions_fail_closed(self) -> None:
        clean = _clean_report()
        self.assertEqual(wmqr.evaluate_race_report(clean), [])

        # Planted stale land
        r1 = _clean_report()
        r1["formats"]["sha256"]["stale_lands"] = 1  # type: ignore[index]
        self.assertTrue(any("stale_land_detected:sha256" in e for e in wmqr.evaluate_race_report(r1)))

        # Planted tie-break ordering drift
        r2 = _clean_report()
        r2["formats"]["sha1"]["tie_break_order"] = [7, 9, 11]  # type: ignore[index]
        self.assertTrue(any("tie_break_drift:sha1" in e for e in wmqr.evaluate_race_report(r2)))

        # Planted reply-loss failure
        r3 = _clean_report()
        r3["formats"]["sha256"]["reply_loss_recovered"] = False  # type: ignore[index]
        self.assertTrue(any("reply_loss_check_failed:sha256" in e for e in wmqr.evaluate_race_report(r3)))

        # Planted queue protection bypass
        r4 = _clean_report()
        r4["formats"]["sha1"]["direct_bypass_refused"] = False  # type: ignore[index]
        self.assertTrue(any("queue_protection_bypass:sha1" in e for e in wmqr.evaluate_race_report(r4)))

        # Planted non-monotonic decision sequence
        r5 = _clean_report()
        r5["formats"]["sha1"]["landed_transactions"][2]["decision_sequence"] = 15  # type: ignore[index]
        self.assertTrue(any("non_monotonic_decision_sequences:sha1" in e for e in wmqr.evaluate_race_report(r5)))


if __name__ == "__main__":
    unittest.main()
