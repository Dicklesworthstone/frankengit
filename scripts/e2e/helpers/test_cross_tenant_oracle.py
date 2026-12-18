#!/usr/bin/env python3
"""Unit tests for FG-071 cross-tenant isolation and existence-oracle helper."""

from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

HELPER_DIR = Path(__file__).resolve().parent
REPO_ROOT = HELPER_DIR.parent.parent.parent
sys.path.insert(0, str(HELPER_DIR))

import cross_tenant_oracle as cto  # noqa: E402


class TestCrossTenantOracle(unittest.TestCase):
    def test_static_seven_domains_pass_on_repo(self) -> None:
        audit = cto.inspect_seven_domains(REPO_ROOT)
        self.assertTrue(audit["ok"], f"domain audit failed: {audit}")
        self.assertEqual(audit["domain_count"], 7)
        self.assertEqual(
            set(audit["domains"].keys()),
            {"storage", "cache", "index", "context", "runner", "log", "repair"},
        )

    def test_aa_calibration_uses_honest_null_phrase_never_zero_signal(self) -> None:
        rng = random.Random(42)
        arm0 = [500.0 + rng.gauss(0.0, 45.0) for _ in range(50)]
        arm1 = [500.0 + rng.gauss(0.0, 45.0) for _ in range(50)]
        cfg = cto.ContrastConfig(
            alpha=0.01,
            practical_shift_us=2000.0,
            practical_cliffs_delta=0.33,
            min_samples_per_arm=30,
            permutation_iterations=400,
        )
        res = cto.analyze_contrasts([("aa", False, arm0, arm1)], config=cfg, seed=77)[0]
        self.assertEqual(res.classification, "not_detected")
        self.assertEqual(res.verdict_phrase, cto.NULL_RESULT_PHRASE)
        self.assertNotIn("zero measurable signal", res.verdict_phrase.lower())
        self.assertNotIn("universal proof", res.verdict_phrase.lower())

    def test_planted_leak_detected_with_required_power(self) -> None:
        rng = random.Random(101)
        arm0 = [480.0 + rng.gauss(0.0, 60.0) for _ in range(45)]
        arm1 = [480.0 + 4000.0 + rng.gauss(0.0, 60.0) for _ in range(45)]
        cfg = cto.ContrastConfig(
            alpha=0.01,
            practical_shift_us=2000.0,
            practical_cliffs_delta=0.33,
            min_samples_per_arm=30,
            permutation_iterations=400,
            target_power=0.90,
        )
        res = cto.analyze_contrasts(
            [("planted", True, arm0, arm1)], config=cfg, seed=99
        )[0]
        self.assertEqual(res.classification, "detected")
        self.assertGreater(res.hodges_lehmann_shift_us, 3500.0)
        self.assertGreater(res.cliffs_delta, 0.90)
        power = cto.estimate_planted_detection_power(
            arm0, injected_shift_us=4000.0, config=cfg, trials=20, seed=123
        )
        self.assertGreaterEqual(power, 0.90)

    def test_holm_bonferroni_and_inconclusive_detection(self) -> None:
        rng = random.Random(202)
        c0 = [400.0 + rng.gauss(0.0, 30.0) for _ in range(40)]
        c1 = [405.0 + rng.gauss(0.0, 30.0) for _ in range(40)]
        c2 = [410.0 + rng.gauss(0.0, 30.0) for _ in range(40)]
        short = [400.0, 410.0, 420.0]
        cfg = cto.ContrastConfig(min_samples_per_arm=30, permutation_iterations=200)
        results = cto.analyze_contrasts(
            [
                ("clean_1", False, c0, c1),
                ("clean_2", False, c0, c2),
                ("too_few", False, short, short),
            ],
            config=cfg,
            seed=303,
        )
        by_name = {r.name: r for r in results}
        self.assertEqual(by_name["clean_1"].classification, "not_detected")
        self.assertEqual(by_name["clean_2"].classification, "not_detected")
        self.assertGreaterEqual(
            by_name["clean_1"].holm_adjusted_p, by_name["clean_1"].raw_p_mann_whitney
        )
        self.assertEqual(by_name["too_few"].classification, "inconclusive")

    def test_normalized_header_signature_preserves_order_and_auth_headers(self) -> None:
        h1 = [
            ("content-type", "text/plain"),
            ("date", "Fri, 18 Dec 2026 05:00:01 GMT"),
            ("www-authenticate", 'Basic realm="FrankenGit"'),
        ]
        h2 = [
            ("content-type", "text/plain"),
            ("date", "Fri, 18 Dec 2026 05:00:09 GMT"),
            ("www-authenticate", 'Basic realm="FrankenGit"'),
        ]
        h3 = [
            ("www-authenticate", 'Basic realm="FrankenGit"'),
            ("content-type", "text/plain"),
            ("date", "Fri, 18 Dec 2026 05:00:09 GMT"),
        ]
        self.assertEqual(
            cto.normalized_header_signature(h1), cto.normalized_header_signature(h2)
        )
        self.assertNotEqual(
            cto.normalized_header_signature(h1), cto.normalized_header_signature(h3)
        )


if __name__ == "__main__":
    unittest.main()
