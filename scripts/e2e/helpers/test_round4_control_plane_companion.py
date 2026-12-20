#!/usr/bin/env python3
"""Fail-closed unit tests for Round 4 Control-Plane Companion driver (`frankengit-l6r7w`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import round4_control_plane_companion as drv  # noqa: E402


def good_summary() -> dict:
    digests = {"fg": "1" * 64, "fgit_benchmark": "2" * 64, "fgit_registry_check": "3" * 64}
    return {
        "schema": "frankengit.round4-control-plane-companion.v1",
        "bead": "frankengit-l6r7w",
        "status": "pass",
        "candidate_sha256_before": copy.deepcopy(digests),
        "candidate_sha256_after": copy.deepcopy(digests),
        "stages": {
            "stage1_six_controller_interference": {
                "lyapunov_witness_suite_ok": True,
                "conformal_combiner_suite_ok": True,
                "min_timescale_ratio_milli": 25_000,
                "ece_ceiling_ppm": 50_000,
                "foreground_starvation_count": 0,
                "stall_shed_sha1": 2,
                "stall_shed_sha256": 3,
                "static_rollbacks_verified": True,
            },
            "stage2_cvar_eprocess_attribution": {
                "cvar_dro_tail_gate_ok": True,
                "planted_1pct_8000ms_stall_rejected": True,
                "e_process_aa_admitted_and_ab_rejected": True,
                "aa_wealth_sha1_ppm": 500_000,
                "aa_wealth_sha256_ppm": 600_000,
                "ab_wealth_sha1_ppm": 120_000_000,
                "ab_wealth_sha256_ppm": 115_000_000,
            },
            "stage3_celf_surf_entropy": {
                "graph_refinement_cli_http_mcp_parity_ok": True,
                "unauthorized_principal_non_interference_ok": True,
                "celf_surf_entropy_live_ok": True,
            },
            "stage4_sheaf_constitution": {
                "sheaf_h1_obstruction_and_descent_ok": True,
                "constitution_gate_ok": True,
            },
            "stage5_galaxy_brain_integrity": {
                "matrices_count": 5,
                "all_8_card_kinds_verified": 8,
                "offline_replayed_cards": 10,
                "tampered_card_rejected": True,
                "planted_counterfactual_mutant_rejected": True,
                "adversarial_conservative_fallbacks_verified": 55,
            },
        },
        "orphans": [],
        "obligations_outstanding": 0,
    }


class Round4ControlPlaneCompanionTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_round4_summary(good_summary())

    def test_rejects_timescale_breach_or_starvation(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage1_six_controller_interference"]["min_timescale_ratio_milli"] = 9_500
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage1_six_controller_interference"]["foreground_starvation_count"] = 1
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s2)

    def test_rejects_missed_1pct_stall_or_eprocess_threshold(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage2_cvar_eprocess_attribution"]["planted_1pct_8000ms_stall_rejected"] = False
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage2_cvar_eprocess_attribution"]["ab_wealth_sha256_ppm"] = 50_000_000
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s2)

    def test_rejects_broken_merkle_ledger_sheaf_or_skipped_stage(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage5_galaxy_brain_integrity"]["tampered_card_rejected"] = False
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage4_sheaf_constitution"]["sheaf_h1_obstruction_and_descent_ok"] = False
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s2)

        s3 = good_summary()
        s3["candidate_sha256_after"]["fg"] = "f" * 64
        with self.assertRaises(AssertionError):
            drv.validate_round4_summary(s3)


if __name__ == "__main__":
    unittest.main()
