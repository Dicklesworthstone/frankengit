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
        "key_reuse_error": "IdempotencyKeyReuse",
        "direct_bypass_refused": True,
        "landed_transactions": [
            {"pr": 7, "tx_id": "tx1", "decision_sequence": 10},
            {"pr": 9, "tx_id": "tx2", "decision_sequence": 16},
            {"pr": 11, "tx_id": "tx3", "decision_sequence": 22},
        ],
    }
    formats = {}
    for fmt, size in (("sha1", 40), ("sha256", 64)):
        case = copy.deepcopy(row)
        t0, t1, t2, t3, stale = [digit * size for digit in "12345"]
        case["initial_target_oid"] = t0
        case["final_target_oid"] = t3
        for tx, oid in zip(case["landed_transactions"], (t1, t2, t3), strict=True):
            tx["target_after"] = oid
        case["workflow_checks"] = [
            {
                "pr": pr, "target_before": base, "commit": commit,
                "policy_epoch": epoch, "decision_sequence": seq,
                "publisher": wmqr.PUBLISHER_2 if epoch == 4 else wmqr.PUBLISHER_1,
                "graph_sha256": "ab" * 32, "check_id": f"check-{seq}",
            }
            for pr, base, commit, epoch, seq in (
                (9, t0, stale, 2, 7), (7, t0, t1, 2, 9),
                (9, t1, t2, 3, 15), (11, t2, t3, 3, 17), (11, t2, t3, 4, 21),
            )
        ]
        case["refused_landings"] = [
            {"pr": pr, "decision_sequence": seq, "refusal_code": code, "refs_changed": False}
            for pr, seq, code in (
                (9, 11, "TargetRefMoved"), (9, 12, "EvidenceStale"),
                (9, 13, "EvidenceMissing"), (9, 14, "ProtectedRefTransitionDenied"),
                (11, 18, "EvidenceStale"), (11, 19, "EvidenceMissing"),
                (11, 20, "ProtectedRefTransitionDenied"),
            )
        ]
        formats[fmt] = case
    return {"schema": "frankengit.merge-queue-races.v1", "formats": formats}


class TestMergeQueueRaceOracle(unittest.TestCase):
    def test_stale_or_misattributed_execution_cannot_explain_a_landing(self) -> None:
        for position, key, replacement in (
            (0, "commit", "3" * 40),       # no distinct speculative candidate
            (2, "target_before", "1" * 40),  # still testing on T0
            (2, "commit", "5" * 40),       # old success on the wrong commit
            (2, "decision_sequence", 17),  # published after landing
            (2, "graph_sha256", "cd" * 32),
            (4, "policy_epoch", 3),
            (4, "publisher", wmqr.PUBLISHER_1),
            (4, "check_id", "check-17"),
        ):
            with self.subTest(position=position, key=key):
                case = _clean_report()
                case["formats"]["sha1"]["workflow_checks"][position][key] = replacement
                self.assertIn("workflow_check_drift:sha1", wmqr.evaluate_race_report(case))

    def test_missing_check_and_duplicate_or_reordered_landings_fail(self) -> None:
        for field, value in (("tx_id", "tx1"), ("pr", 7), ("target_after", "5" * 64)):
            with self.subTest(field=field):
                case = _clean_report()
                case["formats"]["sha256"]["landed_transactions"][1][field] = value
                self.assertTrue(wmqr.evaluate_race_report(case))
        case = _clean_report()
        case["formats"]["sha1"]["workflow_checks"].pop(0)
        self.assertIn("workflow_check_drift:sha1", wmqr.evaluate_race_report(case))

    def test_refusals_need_unchanged_refs_and_the_expected_decision_order(self) -> None:
        for field, value in (("refs_changed", True), ("refusal_code", "EvidenceMissing"),
                             ("decision_sequence", 22)):
            with self.subTest(field=field):
                case = _clean_report()
                case["formats"]["sha256"]["refused_landings"][-1][field] = value
                self.assertTrue(wmqr.evaluate_race_report(case))

    def test_bundle_failure_is_not_key_reuse_evidence(self) -> None:
        report = _clean_report()
        report["formats"]["sha1"]["key_reuse_error"] = "InvalidWorkspaceCandidate"
        self.assertIn("reply_loss_check_failed:sha1", wmqr.evaluate_race_report(report))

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
