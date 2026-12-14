#!/usr/bin/env python3
"""Unit tests for scripts/e2e/suites/benchmark/perf_targets.py (x2mv.4.63)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import perf_targets as pt


REPO_ROOT = Path(__file__).resolve().parents[4]


class PerfTargetsUnitTests(unittest.TestCase):
    def test_live_registry_loads_and_covers_minimum_rows(self) -> None:
        rows = pt.load_performance_targets(REPO_ROOT / "registries/performance_targets.tsv")
        self.assertGreaterEqual(len(rows), 10)
        ids = [r.row_id for r in rows]
        self.assertEqual(ids, sorted(ids))
        self.assertTrue(any(r.object_format == "sha256" for r in rows))
        self.assertTrue(
            any(
                "writer_throughput" in r.metric
                and r.owner_bead == "frankengit-root-doctrine-x2mv.4.9"
                for r in rows
            )
        )
        for r in rows:
            self.assertEqual(r.claim_class, "CLAIM-006")

    def test_rejects_inflated_claim_class(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "performance_targets.tsv"
            bad.write_text(
                "# franken-registry-v1\n"
                + "\t".join(pt.REQUIRED_COLUMNS)
                + "\n"
                + "\t".join(
                    [
                        "PERF-001",
                        "clone_latency_ms",
                        "clone",
                        "corpus",
                        "sha1",
                        "linux_x86_64",
                        "cold",
                        "p95",
                        "<= 5000 ms",
                        "CLAIM-001",
                        "git fsck",
                        "frankengit-root-doctrine-x2mv.4.63",
                        "scripts/e2e/suites/benchmark/perf_targets.sh",
                        "specified",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "exceeds benchmark/SLO ceiling"):
                pt.load_performance_targets(bad)

    def test_percentiles_and_aa_noise_math(self) -> None:
        stats = pt.summarize_samples([100, 200, 300, 400, 500])
        self.assertEqual(stats["min"], 100)
        self.assertEqual(stats["p50"], 300)
        self.assertEqual(stats["p95"], 500)
        self.assertEqual(stats["p99"], 500)
        self.assertEqual(stats["max"], 500)
        aa = pt.compute_aa_noise([100, 110, 120], [105, 115, 125])
        self.assertEqual(aa["spread_p50"], 5)

    def test_single_and_compound_threshold_evaluation(self) -> None:
        def make_row(threshold: str, percentile: str = "p95") -> pt.TargetRow:
            return pt.TargetRow(
                row_id="PERF-999",
                metric="test",
                workload="w",
                corpus="c",
                object_format="sha1",
                hardware_class="hw",
                hot_cold_state="warm",
                percentile=percentile,
                threshold=threshold,
                claim_class="CLAIM-006",
                equivalence_oracle="oracle",
                owner_bead="frankengit-root-doctrine-x2mv.4.63",
                owning_suite="scripts/e2e/suites/benchmark/perf_targets.sh",
                status="specified",
            )

        ok, _ = pt.evaluate_threshold(make_row("<= 5000 ms", "p95"), {"p95": 4200}, {})
        self.assertTrue(ok)
        bad, _ = pt.evaluate_threshold(make_row("<= 5000 ms", "p95"), {"p95": 5200}, {})
        self.assertFalse(bad)

        w_row = make_row(">= 12 pushes/min and p99 <= 15000 ms", "p99")
        self.assertTrue(pt.evaluate_threshold(w_row, {"p99": 3000}, {"accepted_pushes_per_min": 40})[0])
        self.assertFalse(pt.evaluate_threshold(w_row, {"p99": 3000}, {"accepted_pushes_per_min": 5})[0])
        self.assertFalse(pt.evaluate_threshold(w_row, {"p99": 20000}, {"accepted_pushes_per_min": 40})[0])

        s_row = make_row("<= 2500 ms index lag and <= 1000 ms query", "p95")
        self.assertTrue(pt.evaluate_threshold(s_row, {"p95": 400}, {"index_freshness_lag_p95_ms": 900})[0])
        self.assertFalse(pt.evaluate_threshold(s_row, {"p95": 400}, {"index_freshness_lag_p95_ms": 3000})[0])


if __name__ == "__main__":
    unittest.main()
