#!/usr/bin/env python3
"""Unit & planted-regression mutation-kill tests for s3_fifo_cache_e2e.py (frankengit-qi3s)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import s3_fifo_cache_e2e as driver  # noqa: E402


def _clean_report() -> dict:
    lru = {
        "policy": "lru-baseline",
        "exit_code": 0,
        "hits": 40,
        "misses": 260,
        "ghost_hits": 0,
        "hit_ppm": 133_333,
        "bytes_resident": 24_000,
        "max_cache_bytes": driver.CACHE_BYTES,
        "golden_api_sha256": "a" * 64,
        "oversized_api_sha256": "b" * 64,
        "hot_tree_sha256": "e" * 64,
        "clone_tree_sha256": "c" * 64,
        "clone_tree_consistent": True,
    }
    s3 = copy.deepcopy(lru)
    s3["policy"] = "s3-fifo-adaptive"
    s3["hits"] = 140
    s3["misses"] = 160
    s3["hit_ppm"] = 466_666
    fmt_block = {
        "lru_baseline": lru,
        "s3_fifo_adaptive": s3,
        "s3_fifo_adaptive_aa": copy.deepcopy(s3),
        "sigterm_drain_clean": True,
    }
    return {
        "schema": "frankengit.s3_fifo_cache_e2e.v1",
        "fg_sha256": "d" * 64,
        "formats": {"sha1": copy.deepcopy(fmt_block), "sha256": copy.deepcopy(fmt_block)},
    }


class TestS3FifoBenchmarkAudit(unittest.TestCase):
    def test_clean_report_passes(self) -> None:
        self.assertEqual(driver.validate_benchmark_report(_clean_report()), [])

    def test_planted_regression_lru_substituted_as_s3_fifo_fails_loudly(self) -> None:
        rep = _clean_report()
        rep["formats"]["sha1"]["s3_fifo_adaptive"] = copy.deepcopy(
            rep["formats"]["sha1"]["lru_baseline"]
        )
        errs = driver.validate_benchmark_report(rep)
        self.assertTrue(any("scan-immunity failure" in e for e in errs), errs)

    def test_golden_checksum_mismatch_fails(self) -> None:
        rep = _clean_report()
        rep["formats"]["sha256"]["s3_fifo_adaptive"]["golden_api_sha256"] = "f" * 64
        errs = driver.validate_benchmark_report(rep)
        self.assertTrue(any("API golden response checksum mismatch" in e for e in errs), errs)

    def test_byte_cap_breach_fails(self) -> None:
        rep = _clean_report()
        rep["formats"]["sha1"]["s3_fifo_adaptive"]["bytes_resident"] = driver.CACHE_BYTES + 1
        errs = driver.validate_benchmark_report(rep)
        self.assertTrue(any("bytes_resident exceeded" in e for e in errs), errs)

    def test_hot_tree_mismatch_fails(self) -> None:
        rep = _clean_report()
        rep["formats"]["sha256"]["s3_fifo_adaptive"]["hot_tree_sha256"] = "0" * 64
        errs = driver.validate_benchmark_report(rep)
        self.assertTrue(any("hot branch Git tree checksum mismatch" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
