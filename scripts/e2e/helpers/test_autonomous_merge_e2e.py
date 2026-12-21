#!/usr/bin/env python3
"""Fail-closed unit & planted-regression tests for autonomous_merge_e2e.py (frankengit-ckw6)."""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import autonomous_merge_e2e as drv  # noqa: E402


def valid_summary() -> dict:
    fmt_entry = {
        "object_format": "sha1",
        "committed_tx_id": "tx-1",
        "policy_digest": "a" * 64,
        "receipt_digest": "b" * 64,
        "ecc_commitment_digest": "c" * 64,
        "verified_dimensions_count": 7,
        "cold_reopen_verified": True,
        "lost_response_retry_recovered_identical_tx": True,
        "refusals": {
            "disabled_by_default_refused": True,
            "self_verified_ecc_refused": True,
            "stale_check_refused": True,
            "model_score_without_checks_refused": True,
            "model_score_override_refused": True,
            "sensitive_path_prompt_injection_refused": True,
            "competing_target_advance_refused": True,
            "mid_queue_sponsor_revocation_refused": True,
        },
    }
    sha256_entry = copy.deepcopy(fmt_entry)
    sha256_entry["object_format"] = "sha256"
    return {
        "schema": "frankengit.autonomous_merge_e2e.v1",
        "bead": "frankengit-ckw6",
        "status": "pass",
        "fg_sha256_before": "d" * 64,
        "fg_sha256_after": "d" * 64,
        "formats": {"sha1": fmt_entry, "sha256": sha256_entry},
        "orphans": [],
        "obligations_outstanding": 0,
    }


class TestAutonomousMergeValidator(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_summary(valid_summary())

    def test_planted_missing_refusal_fails_closed(self) -> None:
        s = valid_summary()
        s["formats"]["sha256"]["refusals"]["mid_queue_sponsor_revocation_refused"] = False
        with self.assertRaises(ValueError):
            drv.validate_summary(s)

    def test_planted_binary_drift_and_low_independence_fail_closed(self) -> None:
        s1 = valid_summary()
        s1["fg_sha256_after"] = "e" * 64
        with self.assertRaises(ValueError):
            drv.validate_summary(s1)

        s2 = valid_summary()
        s2["formats"]["sha1"]["verified_dimensions_count"] = 2
        with self.assertRaises(ValueError):
            drv.validate_summary(s2)


if __name__ == "__main__":
    unittest.main()
