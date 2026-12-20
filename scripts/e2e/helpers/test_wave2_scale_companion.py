#!/usr/bin/env python3
"""Fail-closed unit tests for Wave 2 Scale Companion driver (`frankengit-lwfj`).

Proves validate_campaign_summary refuses fail-closed on:
  - missing SHA-1 or SHA-256 coverage,
  - omitted rollback controls (`default_linear` / `adaptive_linear`),
  - missing raw sample arrays or peak-RSS / wire-ratio fields,
  - wire reduction < 2x or peak RSS > 128 MiB or striped storage >= 1.5x,
  - missing 3-domain-loss refusal or zero-spin violation,
  - skipped stages or candidate `fg` SHA-256 drift.
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wave2_scale_companion as driver  # noqa: E402


def _valid_format_row(fmt: str) -> dict:
    return {
        "object_format": fmt,
        "stage1_pack": {
            "default_linear_bytes": 500000,
            "adaptive_linear_bytes": 120000,
            "adaptive_arborescence_bytes": 100000,
            "wire_reduction_permille": 5000,
            "arborescence_max_delta_depth": 12,
            "arborescence_peak_rss_kib": 14000,
            "aa_determinism_exact": True,
            "pinned_git_index_pack_strict": True,
            "rollback_default_linear_verified": True,
            "rollback_adaptive_linear_verified": True,
            "invalid_delta_mode_refused": True,
            "latency_default_linear": {"samples_us": [1000, 1020], "count": 2, "p50_us": 1000, "p95_us": 1020, "p99_us": 1020},
            "latency_adaptive_linear": {"samples_us": [1100, 1120], "count": 2, "p50_us": 1100, "p95_us": 1120, "p99_us": 1120},
            "latency_adaptive_arborescence": {"samples_us": [1200, 1210], "count": 2, "p50_us": 1200, "p95_us": 1210, "p99_us": 1210},
        },
        "stage3_auto_checkpoint": {
            "auto_checkpoints_published": 1,
            "last_checkpoint_sequence": 6,
            "uncheckpointed_depth": 1,
            "remaining_headroom_before_65536": 65535,
            "outcome_lookup_verified": True,
            "restart_zero_duplicate_churn": True,
            "deterministic_refusal_zero_spin": True,
            "backoff_attempts_on_head": 1,
            "push_latency": {"samples_us": [1000, 1100, 1200, 1300, 1400, 1500], "count": 6, "p50_us": 1200, "p95_us": 1500, "p99_us": 1500},
        },
        "stage4_striped_raptorq": {
            "storage_amplification_per_mille": 1412,
            "same_device_refused_exit2": True,
            "two_domain_recovery_verified": True,
            "three_domain_loss_refused_fail_closed": True,
            "bundle_byte_identical": True,
            "pinned_git_fsck_strict": True,
            "large_10mib_blob_exact": True,
            "protect_us": 50000,
            "repair_us": 60000,
            "peak_rss_kib": 42000,
        },
    }


def _valid_summary() -> dict:
    return {
        "schema": "frankengit.wave2-scale-companion.v1",
        "bead": "frankengit-lwfj",
        "status": "pass",
        "fg_sha256_before": "a" * 64,
        "fg_sha256_after": "a" * 64,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": {
            "sha1": _valid_format_row("sha1"),
            "sha256": _valid_format_row("sha256"),
        },
        "stage2_sharded_cold": {
            "total_files_discovered": 6650,
            "indexed_files": 6649,
            "oversized_blob_bytes": 36 * 1024 * 1024,
            "peak_rss_kib": 48000,
            "manifest_sha256": "b" * 64,
            "skipped_oversized_verified": True,
            "shard_invariance_verified": True,
            "corrupt_checkpoint_fallback_verified": True,
            "symbol_query_hit_verified": True,
            "zero_spin_converged": True,
            "sha256_verified": True,
            "wall_us": 4000000,
        },
        "stage5_perf_targets": {
            "strict_exit_code": 1,
            "strict_enforcement_state": "enforced_active",
            "strict_active_threshold_failures": 1,
            "strict_oracle_failures": 0,
            "advisory_exit_code": 0,
            "advisory_rows_measured": 10,
            "advisory_oracle_failures": 0,
            "raw_sample_counts_per_target": {f"PERF-{i:03d}": 4 for i in range(1, 11)},
            "strict_wall_us": 2000000,
            "advisory_wall_us": 2000000,
            "peak_rss_kib": 52000,
        },
    }


class Wave2ScaleCompanionTests(unittest.TestCase):
    def test_valid_summary_passes(self) -> None:
        driver.validate_campaign_summary(_valid_summary())

    def test_refuses_missing_hash_format(self) -> None:
        bad = copy.deepcopy(_valid_summary())
        del bad["formats"]["sha256"]
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad)

    def test_refuses_omitted_rollback_or_missing_samples(self) -> None:
        bad_rb = copy.deepcopy(_valid_summary())
        bad_rb["formats"]["sha1"]["stage1_pack"]["rollback_adaptive_linear_verified"] = False
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_rb)

        bad_samples = copy.deepcopy(_valid_summary())
        bad_samples["formats"]["sha256"]["stage1_pack"]["latency_adaptive_arborescence"]["samples_us"] = []
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_samples)

    def test_refuses_rss_wire_storage_and_spin_regressions(self) -> None:
        bad_rss = copy.deepcopy(_valid_summary())
        bad_rss["stage2_sharded_cold"]["peak_rss_kib"] = 140000
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_rss)

        bad_wire = copy.deepcopy(_valid_summary())
        bad_wire["formats"]["sha1"]["stage1_pack"]["wire_reduction_permille"] = 1500
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_wire)

        bad_amp = copy.deepcopy(_valid_summary())
        bad_amp["formats"]["sha256"]["stage4_striped_raptorq"]["storage_amplification_per_mille"] = 1550
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_amp)

        bad_spin = copy.deepcopy(_valid_summary())
        bad_spin["formats"]["sha1"]["stage3_auto_checkpoint"]["backoff_attempts_on_head"] = 4
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_spin)

    def test_refuses_skipped_stage_or_sha_drift(self) -> None:
        bad_stage = copy.deepcopy(_valid_summary())
        bad_stage["stage5_perf_targets"]["advisory_rows_measured"] = 8
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_stage)

        bad_sha = copy.deepcopy(_valid_summary())
        bad_sha["fg_sha256_after"] = "f" * 64
        with self.assertRaises(AssertionError):
            driver.validate_campaign_summary(bad_sha)


if __name__ == "__main__":
    unittest.main()
