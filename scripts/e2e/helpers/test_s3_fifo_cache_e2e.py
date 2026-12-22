#!/usr/bin/env python3
"""Unit & planted-regression mutation-kill tests for s3_fifo_cache_e2e.py (frankengit-qi3s)."""

from __future__ import annotations

import copy
import json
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
        "oversize_bypasses": 1,
        "revoked_auth_refused": True,
        "drain": {"type": "smart_http_drained", "accepted": 6, "completed_transports": 5, "refused_transports": 1},
        "raw_samples_us": list(range(1, 11)),
        "api_raw_samples_us": list(range(1, 65)),
        "sample_count": 10,
        "p50_us": 5, "p95_us": 10, "p99_us": 10,
        "api_p50_us": 32, "api_p95_us": 61, "api_p99_us": 64,
        "hit_ppm": 133_333,
        "bytes_resident": 24_000,
        "peak_bytes_resident": 160_000,
        "max_cache_bytes": driver.CACHE_BYTES,
        "golden_api_sha256": "a" * 64,
        "oversized_api_sha256": "b" * 64,
        "hot_tree_sha256": "e" * 64,
        "clone_tree_sha256": "c" * 64,
        "clone_tree_2_sha256": "1" * 64,
        "clone_tree_3_sha256": "2" * 64,
        "clone_pack_sha256": ["3" * 64, "4" * 64, "5" * 64],
        "clone_tree_consistent": True,
    }
    s3 = copy.deepcopy(lru)
    s3["policy"] = "s3-fifo-adaptive"
    s3["hits"] = 140
    s3["misses"] = 160
    s3["hit_ppm"] = 466_666
    for prefix in ("", "api_"):
        s3[prefix + "raw_samples_us"] = [1] * len(lru[prefix + "raw_samples_us"])
        for pct in (50, 95, 99):
            s3[f"{prefix}p{pct}_us"] = 1
    fmt_block = {
        "lru_baseline": lru,
        "s3_fifo_adaptive": s3,
        "s3_fifo_adaptive_aa": copy.deepcopy(s3),
        "sigterm_drain_clean": True,
        "sigterm": {"exit_code": 0, "drain": copy.deepcopy(lru["drain"]), "signal_observed": True,
                    "policy": "s3-fifo-adaptive", "bytes_resident": 0,
                    "peak_bytes_resident": 100_000, "max_cache_bytes": driver.CACHE_BYTES,
                    "clone_in_progress": True, "clone_exit": 128},
    }
    formats = {}
    for fmt, size in (("sha1", 40), ("sha256", 64)):
        formats[fmt] = copy.deepcopy(fmt_block)
        formats[fmt]["sigterm"].update(previous_tip="a" * size, observed_tip="b" * size, expected_tip="b" * size)
    return {
        "schema": "frankengit.s3_fifo_cache_e2e.v1",
        "fg_sha256": "d" * 64,
        "formats": formats,
    }


class TestS3FifoBenchmarkAudit(unittest.TestCase):
    def test_empty_at_shutdown_does_not_erase_an_over_budget_peak(self) -> None:
        for fmt in ("sha1", "sha256"):
            for label in ("lru_baseline", "s3_fifo_adaptive", "s3_fifo_adaptive_aa", "sigterm"):
                with self.subTest(fmt=fmt, label=label):
                    rep = _clean_report()
                    trial = rep["formats"][fmt][label]
                    trial.update(bytes_resident=0, peak_bytes_resident=driver.CACHE_BYTES)
                    self.assertEqual(driver.validate_benchmark_report(rep), [])
                    trial["peak_bytes_resident"] += 1
                    errors = driver.validate_benchmark_report(rep)
                    self.assertTrue(any(f"{fmt}/{label}: bytes_resident" in e for e in errors), errors)

    def test_server_must_supply_unambiguous_integer_measurements(self) -> None:
        event = dict(_clean_report()["formats"]["sha1"]["lru_baseline"],
                     schema="frankengit.e2e.v1", kind="cache_telemetry", cache="object_decode", promotions=0)
        text = json.dumps(event)
        self.assertTrue(driver.valid_byte_accounting(driver.cache_metrics("startup\n" + text)))
        for bad in (text + "\n" + text, json.dumps(dict(event, kind="other")),
                    json.dumps(dict(event, schema="other")), json.dumps(dict(event, cache="other"))):
            with self.assertRaises(RuntimeError):
                driver.cache_metrics(bad)
        for key, bad in (
            ("bytes_resident", False), ("bytes_resident", "0"), ("bytes_resident", 1.5),
            ("max_cache_bytes", None), ("max_cache_bytes", float(driver.CACHE_BYTES)),
            ("max_cache_bytes", driver.CACHE_BYTES - 1), ("peak_bytes_resident", 23_999),
            ("peak_bytes_resident", "24000"), ("peak_bytes_resident", 0),
            ("peak_bytes_resident", True), ("peak_bytes_resident", None),
        ):
            with self.subTest(key=key, bad=bad):
                raw = dict(event)
                if bad is None:
                    del raw[key]
                else:
                    raw[key] = bad
                metrics = driver.cache_metrics(json.dumps(raw))
                self.assertFalse(driver.valid_byte_accounting(metrics))

    def test_zero_peak_after_clear_and_wrong_interrupted_policy_fail(self) -> None:
        rep = _clean_report()
        del rep["formats"]["sha1"]["sigterm"]
        self.assertTrue(driver.validate_benchmark_report(rep))
        for altered in ({"peak_bytes_resident": 0}, {"policy": "lru-baseline"}):
            rep = _clean_report()
            rep["formats"]["sha256"]["sigterm"].update(altered)
            self.assertTrue(driver.validate_benchmark_report(rep))

    def test_raw_counter_types_survive_parsing_and_cannot_fake_hits(self) -> None:
        for field, bad in (("hits", "40"), ("misses", 260.0), ("hits", True)):
            rep = _clean_report()
            baseline = rep["formats"]["sha1"]["lru_baseline"]
            raw = dict(baseline, schema="frankengit.e2e.v1", kind="cache_telemetry", cache="object_decode")
            raw[field] = bad
            baseline.update(driver.cache_metrics(json.dumps(raw)))
            errors = driver.validate_benchmark_report(rep)
            self.assertTrue(any("missing cache activity" in error for error in errors), errors)

    def test_nearest_rank_includes_the_slowest_small_sample(self) -> None:
        self.assertEqual(driver.percentile_us([1] * 9 + [999], 99), 999)

    def test_repeat_and_telemetry_corruptions_fail(self) -> None:
        for key, bad in (
            ("policy", "lru-baseline"), ("golden_api_sha256", "9" * 64),
            ("clone_tree_2_sha256", "0" * 64), ("clone_tree_3_sha256", "f" * 64),
            ("clone_pack_sha256", ["7" * 64] * 3), ("oversize_bypasses", 0),
            ("bytes_resident", -1), ("max_cache_bytes", driver.CACHE_BYTES + 1),
            ("hits", 0), ("hit_ppm", 999_999), ("revoked_auth_refused", False),
            ("raw_samples_us", []), ("api_p95_us", 100), ("drain", None),
        ):
            with self.subTest(key=key):
                rep = _clean_report()
                rep["formats"]["sha1"]["s3_fifo_adaptive_aa"][key] = bad
                self.assertTrue(driver.validate_benchmark_report(rep))

    def test_absent_matching_checksums_are_not_evidence(self) -> None:
        rep = _clean_report()
        for name in ("lru_baseline", "s3_fifo_adaptive", "s3_fifo_adaptive_aa"):
            del rep["formats"]["sha1"][name]["golden_api_sha256"]
        self.assertTrue(driver.validate_benchmark_report(rep))

    def test_latency_and_drain_must_be_measured(self) -> None:
        for bad in ({"exit_code": -15}, {"exit_code": 143}, {"signal_observed": False},
                    {"clone_in_progress": False}, {"drain": {"type": "smart_http_drained"}},
                    {"observed_tip": "a" * 64}, {"clone_exit": -9}):
            rep = _clean_report()
            rep["formats"]["sha256"]["sigterm"].update(bad)
            self.assertTrue(driver.validate_benchmark_report(rep))
        rep = _clean_report()
        group = rep["formats"]["sha1"]
        for key in ("raw_samples_us", "p50_us", "p95_us", "p99_us"):
            group["s3_fifo_adaptive"][key] = group["lru_baseline"][key]
        self.assertTrue(driver.validate_benchmark_report(rep))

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
