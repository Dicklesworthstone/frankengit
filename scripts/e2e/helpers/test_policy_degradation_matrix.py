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

    def test_report_evaluator_catches_missing_or_failed_row_and_uncaught_negative(self) -> None:
        clean_rows = {
            row[0]: {"embedded": "pass", "hosted": "pass", "detail": "ok"}
            for row in dm.NORMATIVE_ROWS
        }
        clean_report = {
            "registry_errors": [],
            "negative_controls": {
                "over_permissive_caught": True,
                "hosted_only_caught": True,
                "missing_row_caught": True,
                "missing_suite_caught": True,
            },
            "domains": {
                "sha1": {"rows": copy.deepcopy(clean_rows)},
                "sha256": {"rows": copy.deepcopy(clean_rows)},
            },
        }
        self.assertEqual(dm.evaluate_campaign_report(clean_report), [])

        # Planted failure: DEG-001 embedded failed.
        bad_row = copy.deepcopy(clean_report)
        bad_row["domains"]["sha256"]["rows"]["DEG-001"]["embedded"] = "fail"
        self.assertTrue(dm.evaluate_campaign_report(bad_row))

        # Planted failure: over-permissive negative control uncaught.
        bad_neg = copy.deepcopy(clean_report)
        bad_neg["negative_controls"]["over_permissive_caught"] = False
        self.assertTrue(dm.evaluate_campaign_report(bad_neg))

        # Planted failure: missing row DEG-012.
        missing_row = copy.deepcopy(clean_report)
        del missing_row["domains"]["sha1"]["rows"]["DEG-012"]
        self.assertTrue(dm.evaluate_campaign_report(missing_row))


if __name__ == "__main__":
    unittest.main()
