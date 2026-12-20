#!/usr/bin/env python3
"""Fail-closed unit tests for Wave 3 Hardening Companion driver (`frankengit-89ax`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wave3_hardening_companion as drv  # noqa: E402


def good_summary() -> dict:
    digests = {
        "fg": "1" * 64,
        "fg_mcp": "2" * 64,
        "fgit_benchmark": "3" * 64,
        "fgit_proof_bridge_gen": "4" * 64,
    }
    atp_fmt = {
        "git_pin": "git-2.54.0",
        "non_loopback_plaintext_refused": True,
        "rogue_client_refused": True,
        "encrypted_parity": True,
        "mitm_single_refused": True,
        "mitm_multipath_failover_ok": True,
        "polluted_single_refused": True,
        "antipollution_multipath_ok": True,
        "smart_http_fallback_ok": True,
        "sigint_cancel_ok": True,
    }
    eproc_fmt = {
        "aa_verdict": "admitted",
        "aa_wealth_ppm": 950_000,
        "aa_replay_bit_identical": True,
        "planted_regression_verdict": "regression_detected",
        "planted_regression_wealth_ppm": 150_000_000,
        "planted_regression_posterior_ppm": 999_500,
        "fallback_verdict": "insufficient_support_fallback",
        "perf_targets_binary_parity_ok": True,
    }
    refine_fmt = {
        "cli_hybrid_initial_ok": True,
        "cli_hybrid_context_ok": True,
        "cli_progressive_ok": True,
        "cli_budget_zero_fallback_ok": True,
        "cli_related_hybrid_ok": True,
        "http_context_hybrid_ok": True,
        "http_related_hybrid_ok": True,
        "http_auth_and_invalid_refusals_ok": True,
        "mcp_context_hybrid_ok": True,
        "mcp_related_hybrid_ok": True,
        "mcp_fallback_and_refusal_ok": True,
    }
    capsule_fmt = {
        "capsule_and_receipt_ids_verified": True,
        "clean_export_exact": True,
        "fork_trust_domain_refused": True,
        "bit_flipped_blob_refused": True,
        "restored_blob_recovered": True,
    }
    return {
        "schema": "frankengit.wave3-hardening-companion.v1",
        "bead": "frankengit-89ax",
        "status": "pass",
        "git_pin": "git-2.54.0",
        "candidate_sha256_before": copy.deepcopy(digests),
        "candidate_sha256_after": copy.deepcopy(digests),
        "fg_mcp_live_probe": {
            "sha1": {"untrusted_refused_fail_closed": True, "initialize_ok": True},
            "sha256": {"untrusted_refused_fail_closed": True, "initialize_ok": True},
        },
        "stages": {
            "stage1_6e92_sha1dc": {
                "shattered_loose_refused": True,
                "shambles_chosen_prefix_refused": True,
                "pack_trailer_shattered_refused": True,
                "ofs_ref_delta_collision_refused": True,
                "benign_twin_committed_sha1": True,
                "benign_twin_committed_sha256": True,
                "pinned_git_oracle_verified": True,
            },
            "stage2_h12z_atp_aead": {"formats": {"sha1": copy.deepcopy(atp_fmt), "sha256": copy.deepcopy(atp_fmt)}},
            "stage3_15zs_e_process": {"formats": {"sha1": copy.deepcopy(eproc_fmt), "sha256": copy.deepcopy(eproc_fmt)}},
            "stage4_3wzm_lean_hist": {
                "lean_toolchain": "leanprover/lean4:v4.32.0",
                "bridge_schema": "fgit-proof-bridge-schema=3",
                "hist06_08_positive_and_mutants_verified": True,
                "false_variant_control_rejected": True,
                "dpor_competing_heads_verified": True,
                "stale_bridge_refused_exit2": True,
            },
            "stage5_6f16_graph_refinement": {"formats": {"sha1": copy.deepcopy(refine_fmt), "sha256": copy.deepcopy(refine_fmt)}},
            "stage6_8j8t_output_store": {"formats": {"sha1": copy.deepcopy(capsule_fmt), "sha256": copy.deepcopy(capsule_fmt)}},
        },
        "orphans": [],
        "obligations_outstanding": 0,
    }


class Wave3HardeningCompanionTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        drv.validate_wave3_summary(good_summary())

    def test_rejects_candidate_digest_drift_or_orphans(self) -> None:
        s = good_summary()
        s["candidate_sha256_after"]["fg"] = "f" * 64
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s)

        s2 = good_summary()
        s2["orphans"] = [99999]
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s2)

    def test_rejects_sha1dc_or_atp_attack_bypass(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage1_6e92_sha1dc"]["ofs_ref_delta_collision_refused"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage2_h12z_atp_aead"]["formats"]["sha256"]["polluted_single_refused"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s2)

    def test_rejects_e_process_missed_regression_or_aa_false_alarm(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage3_15zs_e_process"]["formats"]["sha1"]["planted_regression_wealth_ppm"] = 99_999_999
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage3_15zs_e_process"]["formats"]["sha256"]["aa_verdict"] = "regression_detected"
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s2)

    def test_rejects_lean_mutant_or_stale_bridge_bypass(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage4_3wzm_lean_hist"]["stale_bridge_refused_exit2"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage4_3wzm_lean_hist"]["hist06_08_positive_and_mutants_verified"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s2)

    def test_rejects_cross_tenant_leak_or_tampered_output_blob(self) -> None:
        s1 = good_summary()
        s1["stages"]["stage5_6f16_graph_refinement"]["formats"]["sha256"]["http_auth_and_invalid_refusals_ok"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s1)

        s2 = good_summary()
        s2["stages"]["stage6_8j8t_output_store"]["formats"]["sha1"]["bit_flipped_blob_refused"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s2)

        s3 = good_summary()
        s3["stages"]["stage6_8j8t_output_store"]["formats"]["sha256"]["fork_trust_domain_refused"] = False
        with self.assertRaises(AssertionError):
            drv.validate_wave3_summary(s3)


if __name__ == "__main__":
    unittest.main()
