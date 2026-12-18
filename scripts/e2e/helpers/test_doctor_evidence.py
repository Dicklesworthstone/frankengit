#!/usr/bin/env python3
"""Unit tests for FG-051b doctor_evidence.py contract, redaction, and negative controls."""

from __future__ import annotations

import unittest

from scripts.e2e.helpers import doctor_evidence as de


class TestDoctorEvidence(unittest.TestCase):
    def test_secret_safe_argv_redaction_and_digest_invariance(self) -> None:
        tok1 = "fg_pat_secret_alpha_12345"
        tok2 = "fg_pat_secret_beta_99999"
        red1 = de.redact_secrets(f"Authorization: Bearer {tok1} {tok1}")
        self.assertNotIn(tok1, red1)
        self.assertIn("[REDACTED]", red1)
        d1 = de.secret_safe_argv_digest(["fg", "setup", "claim", "--token", tok1])
        d2 = de.secret_safe_argv_digest(["fg", "setup", "claim", "--token", tok2])
        self.assertEqual(d1, d2)

    def test_report_contract_validator_passes_clean_and_catches_planted_defects(self) -> None:
        clean = {
            "schema": "frankengit.fg051b-doctor-evidence.v1",
            "all_passed": True,
            "findings": [
                de.make_finding(
                    code="FG-051B-CLEAN-1",
                    domain="installation",
                    severity="high",
                    observed_basis="clean twin verified",
                    claim_class="CLAIM-006",
                    remediation="none",
                    non_claim="single-node local only",
                    passed=True,
                )
            ],
        }
        self.assertEqual(de.validate_report_contract(clean), [])

        # Planted auto-repair violation.
        auto_rep = {
            "all_passed": True,
            "findings": [
                de.make_finding(
                    code="FG-051B-AUTO",
                    domain="joint_budget",
                    severity="high",
                    observed_basis="auto repaired",
                    claim_class="CLAIM-006",
                    remediation="none",
                    non_claim="none",
                    passed=True,
                    auto_repaired=True,
                )
            ],
        }
        self.assertTrue(any("auto_repaired" in e for e in de.validate_report_contract(auto_rep)))

        # Planted secret leak violation.
        leaked = {
            "all_passed": True,
            "findings": [
                de.make_finding(
                    code="FG-051B-LEAK",
                    domain="creds",
                    severity="critical",
                    observed_basis="leaked fg_pat_deadbeef123456 in output",
                    claim_class="CLAIM-006",
                    remediation="redact",
                    non_claim="none",
                    passed=True,
                )
            ],
        }
        self.assertTrue(any("secret token pattern" in e for e in de.validate_report_contract(leaked)))

        # Planted duplicate finding code & failing check.
        failed = {
            "all_passed": True,
            "findings": [
                de.make_finding(
                    code="FG-051B-DUP",
                    domain="d",
                    severity="high",
                    observed_basis="fail",
                    claim_class="CLAIM-006",
                    remediation="fix",
                    non_claim="none",
                    passed=False,
                ),
                de.make_finding(
                    code="FG-051B-DUP",
                    domain="d",
                    severity="high",
                    observed_basis="ok",
                    claim_class="CLAIM-006",
                    remediation="fix",
                    non_claim="none",
                    passed=True,
                ),
            ],
        }
        errs = de.validate_report_contract(failed)
        self.assertTrue(any("duplicate" in e for e in errs))
        self.assertTrue(any("failed" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
