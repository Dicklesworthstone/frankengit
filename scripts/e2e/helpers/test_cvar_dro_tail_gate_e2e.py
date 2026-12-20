#!/usr/bin/env python3
"""Unit tests for scripts/e2e/helpers/cvar_dro_tail_gate_e2e.py (frankengit-7mfqd)."""

from __future__ import annotations

import pathlib
import sys
import unittest

HELPERS_DIR = pathlib.Path(__file__).resolve().parent
BENCH_DIR = HELPERS_DIR.parent / "suites" / "benchmark"
sys.path.insert(0, str(HELPERS_DIR))
sys.path.insert(0, str(BENCH_DIR))

import cvar_dro_tail_gate_e2e as drv  # noqa: E402
import perf_targets as pt  # noqa: E402


class CvarDroTailGateDriverTests(unittest.TestCase):
    def test_planted_one_percent_cliff_structure(self) -> None:
        trace = drv.build_planted_one_percent_cliff([12_000, 15_000, 18_000], spike_us=8_000_000)
        self.assertEqual(len(trace), 100)
        self.assertEqual(trace[-1], 8_000_000)
        self.assertTrue(all(x <= 18_000 for x in trace[:99]))

    def test_cvar_dro_catches_cliff_while_fixed_p99_rollback_admits(self) -> None:
        trace = drv.build_planted_one_percent_cliff([10_000, 11_000, 12_000], spike_us=8_000_000)
        dro = pt._exact_integer_cvar_dro_eval(trace, 2_000_000, mode="cvar-dro")
        p99 = pt._exact_integer_cvar_dro_eval(trace, 2_000_000, mode="fixed-p99")
        self.assertEqual(dro["verdict"], "refused_tail_budget_exceeded")
        self.assertFalse(dro["admitted"])
        self.assertEqual(dro["tail_risk_card"]["cvar_99_us"], 8_000_000)
        self.assertEqual(p99["verdict"], "fallback_admitted")
        self.assertTrue(p99["admitted"])
        self.assertEqual(p99["tail_risk_card"]["fallback_reason"], "rollback_fixed_p99")

    def test_wasserstein_radius_monotonicity_and_calibration_drift_fallback(self) -> None:
        trace = [20_000] * 100
        r_lo = pt._exact_integer_cvar_dro_eval(
            trace, 5_000_000, prior_radius_us=0, empirical_calibration_error_us=1_000
        )
        r_hi = pt._exact_integer_cvar_dro_eval(
            trace, 5_000_000, prior_radius_us=0, empirical_calibration_error_us=5_000
        )
        self.assertLess(
            r_lo["tail_risk_card"]["cvar_dro_us"],
            r_hi["tail_risk_card"]["cvar_dro_us"],
        )
        drift = pt._exact_integer_cvar_dro_eval(
            trace, 5_000_000, calibration_error_ppm=250_000, max_calibration_error_ppm=100_000
        )
        self.assertEqual(drift["verdict"], "fallback_admitted")
        self.assertEqual(
            drift["tail_risk_card"]["fallback_reason"],
            "radius_calibration_degraded",
        )


if __name__ == "__main__":
    unittest.main()
