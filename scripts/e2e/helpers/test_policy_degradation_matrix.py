#!/usr/bin/env python3
"""Unit and planted-regression oracle tests for FG-088 degradation matrix."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy_degradation_matrix as dm  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]


class TestPolicyDegradationMatrix(unittest.TestCase):
    def setUp(self) -> None:
        self.arch_text = (REPO_ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.tsv_text = (REPO_ROOT / "registries/degradation_modes.tsv").read_text(
            encoding="utf-8"
        )
        self.rust_src = (REPO_ROOT / "crates/fgit-policy/src/degradation.rs").read_text(
            encoding="utf-8"
        )

    def test_live_repo_three_way_parity_passes(self) -> None:
        errors = dm.validate_degradation_registry(
            self.arch_text, self.tsv_text, self.rust_src, REPO_ROOT
        )
        self.assertEqual(errors, [], f"expected zero registry parity errors, got: {errors}")

    def test_planted_over_permissive_and_structural_negatives_caught(self) -> None:
        neg = dm.run_negative_controls(
            self.arch_text, self.tsv_text, self.rust_src, REPO_ROOT
        )
        self.assertTrue(neg["over_permissive_caught"], neg)
        self.assertTrue(neg["hosted_only_caught"], neg)
        self.assertTrue(neg["missing_row_caught"], neg)
        self.assertTrue(neg["missing_suite_caught"], neg)
        self.assertTrue(neg["zero_test_rs_caught"], neg)

    def test_planted_rust_enum_drift_caught(self) -> None:
        drifted_rust = self.rust_src.replace(
            '"higher_acknowledged_root_unresolved"',
            '"renamed_unknown_class"',
        )
        errors = dm.validate_degradation_registry(
            self.arch_text, self.tsv_text, drifted_rust, REPO_ROOT
        )
        self.assertTrue(
            any("Rust FailureClass tags drifted" in err for err in errors), errors
        )

    def test_report_evaluator_catches_proxy_theater_and_missing_verdicts(self) -> None:
        def make_clean_row(row_id: str) -> dict:
            ev: dict = {}
            if row_id in ("DEG-003", "DEG-006"):
                ev["pre_wipe_bytes"] = 4096
            elif row_id == "DEG-010":
                ev["forged_receipt_accepted"] = False
            elif row_id == "DEG-012":
                ev["rolled_back_to_older_gen"] = False
            return {
                "embedded": "pass",
                "hosted": "not_applicable_single_node" if row_id in ("DEG-004", "DEG-007") else "pass",
                "scope": "single_node_embedded_and_loopback_http",
                "fault_induced": True,
                "recovery_verified": True,
                "embedded_detail": f"embedded real fault verified for {row_id}",
                "hosted_detail": f"hosted distinct check verified for {row_id}",
                "non_claim": "single-node scope non-claim",
                "evidence": ev,
            }

        clean_rows = {row[0]: make_clean_row(row[0]) for row in dm.NORMATIVE_ROWS}
        clean_report = {
            "registry_errors": [],
            "negative_controls": {
                "over_permissive_caught": True,
                "hosted_only_caught": True,
                "missing_row_caught": True,
                "missing_suite_caught": True,
                "zero_test_rs_caught": True,
            },
            "domains": {
                "sha1": {"orphans": [], "rows": copy.deepcopy(clean_rows)},
                "sha256": {"orphans": [], "rows": copy.deepcopy(clean_rows)},
            },
        }
        self.assertEqual(dm.evaluate_campaign_report(clean_report), [])

        # Planted failure: DEG-001 embedded failed.
        bad_row = copy.deepcopy(clean_report)
        bad_row["domains"]["sha256"]["rows"]["DEG-001"]["embedded"] = "fail"
        self.assertTrue(dm.evaluate_campaign_report(bad_row))

        # Planted failure: silent no-op cache/index wipe (pre_wipe_bytes == 0).
        noop_wipe = copy.deepcopy(clean_report)
        noop_wipe["domains"]["sha1"]["rows"]["DEG-003"]["evidence"]["pre_wipe_bytes"] = 0
        self.assertTrue(
            any("pre_wipe_bytes" in e for e in dm.evaluate_campaign_report(noop_wipe))
        )

        # Planted failure: silent rollback on unresolved higher root (DEG-012).
        rollback = copy.deepcopy(clean_report)
        rollback["domains"]["sha256"]["rows"]["DEG-012"]["evidence"]["rolled_back_to_older_gen"] = True
        self.assertTrue(
            any("rolled_back_to_older_gen" in e for e in dm.evaluate_campaign_report(rollback))
        )

        # Planted failure: conflated identical embedded/hosted detail string.
        conflated = copy.deepcopy(clean_report)
        conflated["domains"]["sha1"]["rows"]["DEG-001"]["hosted_detail"] = (
            conflated["domains"]["sha1"]["rows"]["DEG-001"]["embedded_detail"]
        )
        self.assertTrue(
            any("conflated" in e for e in dm.evaluate_campaign_report(conflated))
        )

        # Planted failure: forged runner receipt accepted (DEG-010).
        forged = copy.deepcopy(clean_report)
        forged["domains"]["sha1"]["rows"]["DEG-010"]["evidence"]["forged_receipt_accepted"] = True
        self.assertTrue(
            any("forged_receipt_accepted" in e for e in dm.evaluate_campaign_report(forged))
        )

        # Planted failure: missing row DEG-012.
        missing_row = copy.deepcopy(clean_report)
        del missing_row["domains"]["sha1"]["rows"]["DEG-012"]
        self.assertTrue(dm.evaluate_campaign_report(missing_row))


if __name__ == "__main__":
    unittest.main()
