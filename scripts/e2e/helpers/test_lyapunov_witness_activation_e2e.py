#!/usr/bin/env python3
"""Unit tests for scripts/e2e/helpers/lyapunov_witness_activation_e2e.py (frankengit-3a9ci)."""

from __future__ import annotations

import pathlib
import sys
import unittest

HELPERS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HELPERS_DIR))

import lyapunov_witness_activation_e2e as drv  # noqa: E402


def _clean_format_result() -> dict:
    return {
        "object_format": "sha256",
        "lyapunov_trial": {
            "sigterm_clean": True,
            "disjoint_pushes_succeeded": 12,
            "disjoint_pushes_total": 12,
            "ls_remote_refs_exact": True,
            "joint_budget_lyapunov": {
                "schema": "frankengit.e2e.v1",
                "kind": "joint_budget_lyapunov",
                "configured_mode": "lyapunov",
                "active_mode": "lyapunov",
                "observations": 12,
                "foreground_protected_count": 12,
                "max_ece_ppm": 50_000,
                "timescale_guard_ok": True,
                "min_timescale_ratio_milli": 10_000,
                "timescale_certificate_sha256": "a" * 64,
            },
            "cas_witness_telemetry": {
                "schema": "frankengit.cas_witness_telemetry.v1",
                "cas_losses_observed": 2,
                "ladder_evaluations": 2,
                "retry_decisions": 2,
            },
            "doctor_joint_budget": {
                "pool_conserved": True,
                "outstanding_permits": 0,
            },
        },
        "static_rollback_trial": {
            "sigterm_clean": True,
            "push_succeeded": True,
            "joint_budget_lyapunov": {
                "configured_mode": "static",
                "fallback_active": True,
                "fallback_reason": "rollback_static",
            },
        },
        "invalid_mode_refused": True,
    }


class LyapunovWitnessDriverTests(unittest.TestCase):
    def test_clean_report_passes_and_mutations_fail_closed(self) -> None:
        self.assertEqual(drv.validate_format_result(_clean_format_result()), [])

        # Planted timescale violation (< 10x) fails closed!
        bad_ts = _clean_format_result()
        bad_ts["lyapunov_trial"]["joint_budget_lyapunov"]["min_timescale_ratio_milli"] = 5_000
        self.assertTrue(drv.validate_format_result(bad_ts))

        # Planted leaked permit fails closed!
        bad_leak = _clean_format_result()
        bad_leak["lyapunov_trial"]["doctor_joint_budget"]["outstanding_permits"] = 1
        self.assertTrue(drv.validate_format_result(bad_leak))

        # Planted missing static rollback tag fails closed!
        bad_rb = _clean_format_result()
        bad_rb["static_rollback_trial"]["joint_budget_lyapunov"]["fallback_reason"] = "none"
        self.assertTrue(drv.validate_format_result(bad_rb))

    def test_parse_stderr_telemetry_extracts_both_records(self) -> None:
        sample = (
            "non-json log line\n"
            '{"schema":"frankengit.e2e.v1","kind":"joint_budget_lyapunov","configured_mode":"lyapunov"}\n'
            '{"schema":"frankengit.cas_witness_telemetry.v1","cas_losses_observed":3}\n'
        )
        lyap, cas = drv.parse_stderr_telemetry(sample)
        assert lyap is not None and cas is not None
        self.assertEqual(lyap["configured_mode"], "lyapunov")
        self.assertEqual(cas["cas_losses_observed"], 3)


if __name__ == "__main__":
    unittest.main()
