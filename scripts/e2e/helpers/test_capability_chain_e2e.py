#!/usr/bin/env python3
"""Unit & planted-bypass mutation-kill tests for capability_chain_e2e.py (frankengit-o9j7)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capability_chain_e2e as driver  # noqa: E402


def _clean_report() -> dict:
    fmt_body = {
        "positive_offline_verified": True,
        "positive_live_verified": True,
        "kat_bit_identical": True,
        "offline_env_secret_free": True,
        "revocation_race_clean": True,
        "revocation_proof_bytes": 187,
        "refusals": {
            cls: {"exit_code": 2, "detail": "typed refusal"}
            for cls in driver.REQUIRED_REFUSAL_CLASSES
        },
    }
    return {
        "schema": "frankengit.capability_chain_e2e.v1",
        "fg_sha256": "a" * 64,
        "formats": {"sha1": copy.deepcopy(fmt_body), "sha256": copy.deepcopy(fmt_body)},
        "secret_leaks_detected": 0,
    }


class TestCapabilityChainSecurityAudit(unittest.TestCase):
    def test_clean_report_passes(self) -> None:
        errs = driver.validate_security_report(_clean_report(), list(driver.SEEDS.values()))
        self.assertEqual(errs, [])

    def test_planted_bypass_on_any_refusal_class_fails_loudly(self) -> None:
        for fmt in ("sha1", "sha256"):
            for cls in driver.REQUIRED_REFUSAL_CLASSES:
                rep = _clean_report()
                rep["formats"][fmt]["refusals"][cls]["exit_code"] = 0
                errs = driver.validate_security_report(rep, list(driver.SEEDS.values()))
                self.assertTrue(
                    any(cls in e and "planted bypass" in e for e in errs),
                    f"expected planted bypass error for {fmt}/{cls}, got {errs}",
                )

    def test_missing_hash_format_fails(self) -> None:
        rep = _clean_report()
        del rep["formats"]["sha256"]
        errs = driver.validate_security_report(rep, list(driver.SEEDS.values()))
        self.assertTrue(any("sha256" in e for e in errs))

    def test_secret_leak_in_count_or_payload_fails(self) -> None:
        rep = _clean_report()
        rep["secret_leaks_detected"] = 1
        self.assertTrue(driver.validate_security_report(rep, list(driver.SEEDS.values())))

        rep2 = _clean_report()
        rep2["formats"]["sha1"]["refusals"]["expired_epoch"]["detail"] = driver.SEEDS["issuer"]
        errs = driver.validate_security_report(rep2, list(driver.SEEDS.values()))
        self.assertTrue(any("raw private seed" in e for e in errs))

    def test_non_isolated_offline_env_fails(self) -> None:
        rep = _clean_report()
        rep["formats"]["sha1"]["offline_env_secret_free"] = False
        errs = driver.validate_security_report(rep, list(driver.SEEDS.values()))
        self.assertTrue(any("secret-free" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
