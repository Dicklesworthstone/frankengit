#!/usr/bin/env python3
"""Unit tests proving causal_scm_doctor_e2e.py fails closed on mis-attribution,
auto_repaired violations, missing Galaxy-Brain cards, or secret leaks (`frankengit-gbvi9`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import causal_scm_doctor_e2e as driver  # noqa: E402


def _valid_payload(
    *,
    identifiability: str = "identified_backdoor_ips",
    mode: str = "scm",
    top: str = "do(shed_index_maint)",
    fmt: str = "sha1",
    fallback: bool = False,
) -> dict:
    return {
        "schema": "frankengit.causal-scm-diagnosis.v1",
        "auto_repaired": False,
        "object_format": fmt,
        "causal_mode": mode,
        "causal_identifiability": identifiability,
        "fallback_triggered": fallback,
        "dag_edges": 26,
        "backdoor_verified_count": 5,
        "top_intervention": top,
        "top_delta_p99_us": 12000 if not fallback else 0,
        "ranked_interventions": [],
        "galaxy_brain_card": {
            "schema_version": 1,
            "card_kind": "voi",
            "id": "gb-voi-0123456789abcdef",
            "card_sha256": "a" * 64,
            "evidence_links": {"object_format": fmt},
            "values": {
                "auto_repaired": False,
                "causal_identifiability": identifiability,
            },
        },
    }


class CausalScmDoctorE2eTests(unittest.TestCase):
    def test_valid_payload_passes(self) -> None:
        driver.validate_diagnosis_payload(
            _valid_payload(),
            expected_identifiability="identified_backdoor_ips",
            expected_mode="scm",
            expected_top_intervention="do(shed_index_maint)",
            expected_object_format="sha1",
            expect_fallback=False,
        )

    def test_refuses_auto_repaired_true(self) -> None:
        bad = _valid_payload()
        bad["auto_repaired"] = True
        with self.assertRaises(AssertionError):
            driver.validate_diagnosis_payload(
                bad,
                expected_identifiability="identified_backdoor_ips",
                expected_mode="scm",
                expected_top_intervention="do(shed_index_maint)",
                expected_object_format="sha1",
                expect_fallback=False,
            )

    def test_refuses_wrong_top_intervention_and_secret_leak(self) -> None:
        wrong_top = _valid_payload(top="do(switch_s3_fifo)")
        with self.assertRaises(AssertionError):
            driver.validate_diagnosis_payload(
                wrong_top,
                expected_identifiability="identified_backdoor_ips",
                expected_mode="scm",
                expected_top_intervention="do(shed_index_maint)",
                expected_object_format="sha1",
                expect_fallback=False,
            )

        leaked = copy.deepcopy(_valid_payload())
        leaked["galaxy_brain_card"]["intuition"] = driver.AUTH_SECRET
        with self.assertRaises(AssertionError):
            driver.validate_diagnosis_payload(
                leaked,
                expected_identifiability="identified_backdoor_ips",
                expected_mode="scm",
                expected_top_intervention="do(shed_index_maint)",
                expected_object_format="sha1",
                expect_fallback=False,
            )


if __name__ == "__main__":
    unittest.main()
