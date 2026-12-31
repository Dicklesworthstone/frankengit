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

    def test_authority_fsqlite_locator_and_anti_silent_skip_key_enforcement(self) -> None:
        import pathlib
        import tempfile

        with tempfile.TemporaryDirectory(prefix="fg051b-auth-test-") as td:
            root = pathlib.Path(td)
            # Planted missing authority.fsqlite -> returns None (must hard-fail in driver).
            self.assertIsNone(de.find_authority_db_file(root))
            # Real authority.fsqlite is preferred and found explicitly.
            db_path = root / "nested" / "authority.fsqlite"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            db_path.write_bytes(b"SQLite format 3\x00")
            self.assertEqual(de.find_authority_db_file(root), db_path)

        # Complete exact check-key set passes.
        full_checks = {k: True for k in de.EXPECTED_REPO_CHECK_KEYS}
        self.assertEqual(de.validate_repo_check_keys(full_checks), [])

        # Dropping corrupt_authority_detected or restored_authority_clean MUST fail closed.
        missing_auth = dict(full_checks)
        del missing_auth["corrupt_authority_detected"]
        errs = de.validate_repo_check_keys(missing_auth)
        self.assertTrue(any("corrupt_authority_detected" in e for e in errs), errs)

    def test_native_doctor_json_validator_and_concurrent_trace_guards(self) -> None:
        clean_doc = {
            "schema": de.REPO_DOCTOR_SCHEMA,
            "schema_version": 1,
            "overall_status": "ok",
            "code": "FG_DOCTOR_REPO_HEALTHY",
            "severity": "info",
            "claim_class": "CLAIM-006",
            "observed_basis": "generation=2",
            "auto_repaired": False,
            "remediation": "none",
            "non_claim": "single-node",
            "findings": [{"code": "FG_DOCTOR_REPO_HEALTHY", "auto_repaired": False}],
        }
        self.assertEqual(de.validate_native_doctor_json(clean_doc, expect_ok=True), [])

        bad_auto = dict(clean_doc, auto_repaired=True)
        self.assertTrue(de.validate_native_doctor_json(bad_auto, expect_ok=True))

        leaked = dict(clean_doc, observed_basis="leaked fg_pat_secret999")
        self.assertTrue(de.validate_native_doctor_json(leaked, expect_ok=True))

        # True overlapping monotone concurrent trace passes.
        good_reads = [
            {"start_ns": 100, "end_ns": 150, "exit_code": 0, "json_valid": True, "auto_repaired": False, "generation": 1},
            {"start_ns": 160, "end_ns": 220, "exit_code": 0, "json_valid": True, "auto_repaired": False, "generation": 2},
        ]
        ok, summary = de.validate_concurrent_trace(good_reads, 120, 200, 1, 4)
        self.assertTrue(ok, summary)
        self.assertEqual(summary["overlapping_reads"], 2)

        # Zero-overlap sequential trace MUST fail closed.
        seq_reads = [
            {"start_ns": 10, "end_ns": 50, "exit_code": 0, "json_valid": True, "auto_repaired": False, "generation": 1},
            {"start_ns": 300, "end_ns": 350, "exit_code": 0, "json_valid": True, "auto_repaired": False, "generation": 4},
        ]
        ok_seq, _ = de.validate_concurrent_trace(seq_reads, 120, 200, 1, 4)
        self.assertFalse(ok_seq)

        # Non-monotone generation regression MUST fail closed.
        regressed = [
            {"start_ns": 100, "end_ns": 150, "exit_code": 0, "json_valid": True, "auto_repaired": False, "generation": 3},
            {"start_ns": 160, "end_ns": 220, "exit_code": 0, "json_valid": True, "auto_repaired": False, "generation": 2},
        ]
        ok_reg, _ = de.validate_concurrent_trace(regressed, 120, 200, 1, 4)
        self.assertFalse(ok_reg)

        # Full 84-verb CLI contract inventory is non-empty and unique.
        self.assertEqual(len(de.ALL_DOCUMENTED_FG_VERBS), 84)
        self.assertEqual(len(set(de.ALL_DOCUMENTED_FG_VERBS)), 84)

    def test_documented_verbs_parity_validator_catches_missing_extra_and_duplicates(self) -> None:
        import pathlib
        import tempfile

        synthetic_help = "\n".join(f"  fg {v:<24} description for {v}" for v in de.ALL_DOCUMENTED_FG_VERBS)
        self.assertEqual(de.validate_documented_verbs_parity(synthetic_help), [])

        # Missing verb from matrix MUST fail closed.
        short_matrix = de.ALL_DOCUMENTED_FG_VERBS[:-1]
        errs_missing = de.validate_documented_verbs_parity(synthetic_help, short_matrix)
        self.assertTrue(any("missing from matrix" in e for e in errs_missing), errs_missing)

        # Extra verb in matrix absent from fg --help MUST fail closed.
        extra_matrix = de.ALL_DOCUMENTED_FG_VERBS + ("phantom-verb",)
        errs_extra = de.validate_documented_verbs_parity(synthetic_help, extra_matrix)
        self.assertTrue(any("absent from fg --help" in e for e in errs_extra), errs_extra)

        # Duplicate verb in fg --help MUST fail closed.
        dup_help = synthetic_help + "\n  fg doctor                   duplicate doctor entry\n"
        errs_dup_help = de.validate_documented_verbs_parity(dup_help)
        self.assertTrue(any("duplicate top-level verbs" in e for e in errs_dup_help), errs_dup_help)

        # Duplicate verb in matrix MUST fail closed.
        dup_matrix = de.ALL_DOCUMENTED_FG_VERBS + ("doctor",)
        errs_dup_mat = de.validate_documented_verbs_parity(synthetic_help, dup_matrix)
        self.assertTrue(any("ALL_DOCUMENTED_FG_VERBS contains duplicates" in e for e in errs_dup_mat), errs_dup_mat)

        # Streaming sha256_file matches sha256_bytes.
        with tempfile.TemporaryDirectory(prefix="fg051b-sha-test-") as td:
            sample = pathlib.Path(td) / "sample.bin"
            payload = b"frankengit-streaming-hash-check" * 5000
            sample.write_bytes(payload)
            self.assertEqual(de.sha256_file(sample), de.sha256_bytes(payload))

    def test_storage_features_encoding_finding_codes_and_declared_inventory(self) -> None:
        encoded = de.encode_storage_features_v1([("future-tier-v99", "9.9.0")])
        self.assertTrue(encoded.startswith(b"FGSF\x00\x01\x00\x00\x00\x00\x00\x01"))
        self.assertGreaterEqual(len(encoded), 44)

        codes = de.extract_finding_codes(
            {
                "code": "FG_DOCTOR_DB_INTEGRITY_FAILED",
                "findings": [
                    {"code": "FG_DOCTOR_DB_INTEGRITY_FAILED"},
                    {"code": "FG_DOCTOR_REF_STATE_UNREADABLE"},
                ],
            }
        )
        self.assertEqual(codes, ["FG_DOCTOR_DB_INTEGRITY_FAILED", "FG_DOCTOR_REF_STATE_UNREADABLE"])

        # Every declared doctor finding code must carry a valid coverage bucket & non-empty reason.
        self.assertGreaterEqual(len(de.DECLARED_DOCTOR_FINDING_INVENTORY), 37)
        live_codes = {
            k
            for k, v in de.DECLARED_DOCTOR_FINDING_INVENTORY.items()
            if v.get("coverage") == "live_e2e_planted"
        }
        for required_live in (
            "FG_DOCTOR_INCARNATION_MISMATCH",
            "FG_DOCTOR_OBJECT_CORRUPT_OR_MISSING",
            "FG_DOCTOR_AUTHORITY_UNAVAILABLE_OR_CORRUPT",
            "FG_DOCTOR_DB_INTEGRITY_FAILED",
            "FG_DOCTOR_DERIVED_PROJECTION_MISSING",
            "FG_DOCTOR_STORAGE_FEATURES_CORRUPT",
            "FG_DOCTOR_UNSUPPORTED_STORAGE_FEATURE",
            "FG_DOCTOR_OUTCOME_CHECKPOINT_CORRUPT",
            "FG_DOCTOR_OBJECT_CLOSURE_UNREADABLE",
            "FG_DOCTOR_CONFIG_UNREADABLE",
            "FG_DOCTOR_HIDDEN_REF_POLICY_UNREADABLE",
            "FG_DOCTOR_NODE_REFUSAL",
            "FG_DOCTOR_UNCLEAN_WAL_UNPROVEN_TAIL",
            "FG_DOCTOR_CAUSAL_DIAGNOSIS_REFUSED",
            "FG_DOCTOR_JOINT_BUDGET_RECOVERY_REFUSED",
            "FG_DOCTOR_COLD_INDEX_SKIPPED_PATHS",
        ):
            self.assertIn(required_live, live_codes)
        self.assertGreaterEqual(len(live_codes), 29)
        for code, meta in de.DECLARED_DOCTOR_FINDING_INVENTORY.items():
            self.assertTrue(code.startswith("FG_DOCTOR_"), code)
            self.assertTrue(meta.get("reason"), code)
            # Only codes actually asserted in Rust tests may declare rust_unit_test_only.
            if meta.get("coverage") == "rust_unit_test_only":
                self.assertEqual(code, "FG_DOCTOR_READ_ONLY_WAL_RECOVERY_REQUIRED")


if __name__ == "__main__":
    unittest.main()
