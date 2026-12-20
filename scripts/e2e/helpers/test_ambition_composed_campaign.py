#!/usr/bin/env python3
"""Fail-closed unit tests for Master Companion Integration Campaign (`frankengit-8wmnz`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ambition_composed_campaign as drv  # noqa: E402


def good_summary() -> dict:
    digests = {"fg": "a" * 64, "fgit_proof_bridge_gen": "b" * 64}
    srv = {
        "concurrent_16_pushers_exact": True,
        "concurrent_4_cold_clones_fsck_ok": True,
        "peak_load_unauth_probes_refused": True,
        "sheaf_h1_zero_before_and_after": True,
        "joint_budget_zero_leaked_permits": True,
        "timescale_min_ratio_milli": 25_000,
        "regime_transitions": 2,
        "conformal_card_sha256": "c" * 64,
        "static_rollback_verified": True,
    }
    return {
        "schema": "frankengit.ambition-composed-campaign.v1",
        "bead": "frankengit-8wmnz",
        "status": "pass",
        "candidate_sha256_before": copy.deepcopy(digests),
        "candidate_sha256_after": copy.deepcopy(digests),
        "stage1_composed_server": {"sha1": copy.deepcopy(srv), "sha256": copy.deepcopy(srv)},
        "composed_breakthrough_matrix": {
            "a1_roaring_reachability_ok": True,
            "a3_s3_fifo_scan_immunity_ok": True,
            "a4_lean4_v4_32_0_dpor_ok": True,
            "a5_ephemeral_ed25519_revocation_ok": True,
            "a6_conformal_combiner_stall_shed_ok": True,
            "a8_sheaf_h1_obstruction_kill_ok": True,
            "a10_leapfrog_provenance_ok": True,
            "a11_galaxy_brain_5_matrices_8_cards_ok": True,
            "a12_celf_surf_entropy_ok": True,
            "a13_egraph_rewrite_cert_ok": True,
        },
        "orphans": [],
        "obligations_outstanding": 0,
    }


class AmbitionComposedCampaignTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_master_summary(good_summary())

    def test_rejects_composed_server_refusal_bypass_or_timescale_breach(self) -> None:
        s1 = good_summary()
        s1["stage1_composed_server"]["sha256"]["peak_load_unauth_probes_refused"] = False
        with self.assertRaises(AssertionError):
            drv.validate_master_summary(s1)

        s2 = good_summary()
        s2["stage1_composed_server"]["sha1"]["timescale_min_ratio_milli"] = 9_999
        with self.assertRaises(AssertionError):
            drv.validate_master_summary(s2)

    def test_rejects_any_missing_breakthrough_or_binary_drift(self) -> None:
        s1 = good_summary()
        s1["composed_breakthrough_matrix"]["a13_egraph_rewrite_cert_ok"] = False
        with self.assertRaises(AssertionError):
            drv.validate_master_summary(s1)

        s2 = good_summary()
        s2["candidate_sha256_after"]["fg"] = "f" * 64
        with self.assertRaises(AssertionError):
            drv.validate_master_summary(s2)


if __name__ == "__main__":
    unittest.main()
