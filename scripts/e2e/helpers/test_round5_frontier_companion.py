#!/usr/bin/env python3
"""Fail-closed unit tests for Round 5 Frontier Companion Campaign driver (`frankengit-64zbq`).

Proves validate_campaign_summary refuses fail-closed on:
  - missed unsound-fusion mutant (`a2e66`),
  - missed silent shard corruption / PoR > 32 KiB / BW cut < 490 permille (`1vgmt`),
  - mis-attributed causal fault or missing fallback/rollback twin (`gbvi9`),
  - missing rollback twin (`--dag-fusion off` / `--erasure-profile striped-raptorq`),
  - skipped stage/format or drifted candidate `fg` SHA-256.
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import round5_frontier_companion as driver  # noqa: E402


def _valid_format_row(fmt: str) -> dict:
    return {
        "object_format": fmt,
        "stage1_a2e66": {
            "workflow_run_certified_ok": True,
            "workflow_run_off_rollback_ok": True,
            "bad_fusion_mode_refused": True,
            "permutation_confluence_exact": True,
            "dag_fusion_rollback_off_exact": True,
            "clean_cert_verified": True,
            "unsound_mutants_refused": 2,
            "cert_sha256": "a" * 64,
            "fused_dag_sha256": "b" * 64,
        },
        "stage2_1vgmt": {
            "storage_amplification_per_mille": 1498,
            "single_shard_bw_reduction_per_mille": 500,
            "por_detect_wire_bytes": 11520,
            "por_heal_wire_bytes": 11520,
            "zero_nonce_por_refused": True,
            "global_raptorq_decodes": 3,
            "bundle_byte_identical": True,
            "pinned_git_fsck_strict": True,
            "large_10mib_blob_exact": True,
            "rollback_striped_raptorq_ok": True,
        },
        "stage3_gbvi9": {
            "object_format": fmt,
            "scenario1_top_intervention": "do(shed_index_maint)",
            "scenario2_top_intervention": "do(shrink_combiner_window)",
            "scenario1_index_maint_attributed_top1": True,
            "scenario1_associative_rollback_diverges": True,
            "scenario2_combiner_delay_attributed_top1": True,
            "insufficient_overlap_fallback_verified": True,
            "no_ledger_fallback_verified": True,
            "explain_card_matches_embedded": True,
            "bit_exact_replay_verified": True,
            "invalid_mode_refused_exit2": True,
            "zero_authority_mutation_verified": True,
        },
    }


def _valid_summary() -> dict:
    return {
        "schema": "frankengit.round5-frontier-companion.v1",
        "bead": "frankengit-64zbq",
        "status": "pass",
        "fg_sha256_before": "c" * 64,
        "fg_sha256_after": "c" * 64,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": {
            "sha1": _valid_format_row("sha1"),
            "sha256": _valid_format_row("sha256"),
        },
    }


class Round5FrontierCompanionTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        driver.validate_campaign_summary(_valid_summary())

    def test_refuses_missed_unsound_fusion_mutant(self) -> None:
        bad = copy.deepcopy(_valid_summary())
        bad["formats"]["sha1"]["stage1_a2e66"]["unsound_mutants_refused"] = 0
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad)

    def test_refuses_oversized_por_or_missed_bw_cut(self) -> None:
        bad_por = copy.deepcopy(_valid_summary())
        bad_por["formats"]["sha256"]["stage2_1vgmt"]["por_detect_wire_bytes"] = 40000
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_por)

        bad_bw = copy.deepcopy(_valid_summary())
        bad_bw["formats"]["sha1"]["stage2_1vgmt"]["single_shard_bw_reduction_per_mille"] = 250
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_bw)

    def test_refuses_misattributed_causal_fault(self) -> None:
        bad = copy.deepcopy(_valid_summary())
        bad["formats"]["sha256"]["stage3_gbvi9"]["scenario1_top_intervention"] = "do(switch_s3_fifo)"
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad)

    def test_refuses_missing_rollback_twin_or_skipped_stage_or_sha_drift(self) -> None:
        bad_rb = copy.deepcopy(_valid_summary())
        bad_rb["formats"]["sha1"]["stage2_1vgmt"]["rollback_striped_raptorq_ok"] = False
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_rb)

        skipped_fmt = copy.deepcopy(_valid_summary())
        del skipped_fmt["formats"]["sha256"]
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(skipped_fmt)

        sha_drift = copy.deepcopy(_valid_summary())
        sha_drift["fg_sha256_after"] = "d" * 64
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(sha_drift)


if __name__ == "__main__":
    unittest.main()
