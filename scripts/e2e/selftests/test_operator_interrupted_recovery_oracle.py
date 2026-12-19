#!/usr/bin/env python3
"""Unit tests for the independent event comparator (frankengit-arji)."""
from __future__ import annotations

import copy
from pathlib import Path
import sys
import unittest

E2E_DIR = Path(__file__).resolve().parents[1]
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import operator_interrupted_recovery_oracle as oracle  # noqa: E402


class InterruptedRecoveryOracleTests(unittest.TestCase):
    SOURCE_SHA = "1" * 40
    FG_SHA = "a" * 64
    WRONG_FG_SHA = "b" * 64
    NODE_VER = "26.8.1"
    OP_FILES = ["tests/operator/alpha.test.mjs", "tests/operator/beta.test.mjs"]

    def _clean_format(self, fmt: str) -> dict:
        return {
            "binary_sha256": self.FG_SHA,
            "input_and_artifact_digests": {
                "issue_cli_sha256": "1" * 64,
                "backup_cli_sha256": "2" * 64,
                "basis_archive_sha256": "3" * 64,
                "basis_approval_sha256": "4" * 64,
                "post_archive_sha256": "5" * 64,
                "post_approval_sha256": "6" * 64,
                "held_record_sha256": "7" * 64,
                "grant_record_sha256": "8" * 64,
            },
            "counters": {
                "proxy_get_count": 6,
                "proxy_post_count": 5,
                "admitted_post_count": 4,
                "drains_verified": 4,
                "retained_first_failures_count": 4,
                "contention_first_failures": 1,
                "contention_retries_committed": 1,
            },
            "retained_first_failures": {
                "held_issue_initial_uncertain": {"attempt": 1, "exit_code": 2, "state": "submitted_unknown"},
                "backup_acquisition_first_failure": {"attempt": 1, "exit_code": 1, "phase": "acquiring"},
                "backup_native_verify_first_failure": {"attempt": 1, "interrupted": True, "phase": "native"},
                "denied_grant_first_failure": {"attempt": 1, "exit_code": 2, "http_status": 403},
            },
            "contention_retry": {
                "first_failure": {"attempt": 1, "label": "b", "exit_code": 2, "http_status": 409},
                "retry_result": {"attempt": 2, "exit_code": 0, "state": "terminal_observed", "outcome": "committed", "tx_id": f"tx-{fmt}-retry"},
                "winner_tx_id": f"tx-{fmt}-winner",
                "retry_tx_id": f"tx-{fmt}-retry",
                "winner_and_retry_distinct": True,
                "canonical_issue_version": 6,
                "canonical_both_comments_present_once": True,
                "first_failure_retained_separately_and_retry_committed": True,
            },
            "held_issue_recovery": {
                "idempotency_key": f"key-{fmt}-001",
                "recovered_idempotency_key": f"key-{fmt}-001",
                "same_key_retry_idempotency_key": f"key-{fmt}-001",
                "proxy_admitted_before_hold": True,
                "initial_client_uncertain": True,
                "absence_proves_non_commit": False,
                "server_restarted_before_recovery": True,
                "admitted_tx_id": f"tx-{fmt}-100",
                "recovered_tx_id": f"tx-{fmt}-100",
                "same_key_retry_tx_id": f"tx-{fmt}-100",
                "canonical_tx_id": f"tx-{fmt}-100",
                "status_mutation_submitted": False,
                "same_key_retry_mutation_submitted": False,
                "canonical_matching_event_count": 1,
                "backup_basis_head_generation": 4,
                "recovered_head_generation": 6,
                "post_recovery_backup_head_generation": 6,
                "restored_basis_contains_inflight_issue": False,
                "restored_basis_matches_canonical_at_basis": True,
                "restored_post_recovery_contains_recovered_issue": True,
            },
            "backup_interruption_recovery": {
                "acquisition_interruption": {
                    "interrupted": True,
                    "phase": "acquiring",
                    "partial_destination_exists": False,
                    "leaked_children": 0,
                },
                "native_verify_interruption": {
                    "interrupted": True,
                    "phase": "native",
                    "partial_destination_exists": False,
                    "leaked_children": 0,
                },
                "post_restart_resume": {
                    "completed": True,
                    "supported_durable_material_only": True,
                    "canonical_git_and_forge_verified": True,
                },
            },
            "controls": {
                "clean_control_committed": True,
                "unsent_cancellation_no_dispatch": True,
                "denied_grant_refused_then_permitted": True,
                "stale_key_body_refused_preserving_decision": True,
                "same_key_retry_single_decision": True,
                "missing_root_explicit_unresolved": True,
            },
            "drains": [
                {"name": "issue_listener_1", "drained": True, "active_sockets": 0, "orphans": [], "cleanup_failures": []},
                {"name": "hold_proxy", "drained": True, "active_sockets": 0, "orphans": [], "cleanup_failures": []},
                {"name": "https_backup_fixture", "drained": True, "active_sockets": 0, "orphans": [], "cleanup_failures": []},
                {"name": "issue_listener_restarted", "drained": True, "active_sockets": 0, "orphans": [], "cleanup_failures": []},
            ],
            "phase_timings_ms": {
                "clean_control": 42,
                "held_issue": 1520,
                "backup_acq_interrupt": 1030,
                "backup_native_interrupt": 180,
                "post_restart_resume": 310,
            },
        }

    def _clean_bundle(self) -> dict:
        return {
            "source_sha": self.SOURCE_SHA,
            "binary_sha256": self.FG_SHA,
            "node_version": self.NODE_VER,
            "live_admission_and_native_evidence": {
                "observed_executable_digests": [self.FG_SHA],
                "formats": {
                    "sha1": self._clean_format("sha1"),
                    "sha256": self._clean_format("sha256"),
                },
            },
            "fixture_and_unit_evidence": {
                "operator_discovery": {
                    "revision": self.SOURCE_SHA,
                    "independently_enumerated_files": list(self.OP_FILES),
                    "profile_accounted_files": list(self.OP_FILES),
                    "interrupted_run_nonzero": True,
                    "interrupted_run_cleaned_up": True,
                    "clean_profile_ok": True,
                }
            },
        }

    def _verify(self, bundle: dict, **extra) -> list[str]:
        return oracle.verify_interrupted_recovery_bundle(
            bundle,
            expected_source_sha=self.SOURCE_SHA,
            expected_binary_sha256=self.FG_SHA,
            expected_node_version=self.NODE_VER,
            expected_operator_files=self.OP_FILES,
            **extra,
        )

    def test_clean_bundle_passes(self) -> None:
        self.assertEqual(self._verify(self._clean_bundle()), [])

    def test_wrong_key_substitution_refused(self) -> None:
        for field in ("recovered_idempotency_key", "same_key_retry_idempotency_key"):
            with self.subTest(field=field):
                b = self._clean_bundle()
                b["live_admission_and_native_evidence"]["formats"]["sha1"]["held_issue_recovery"][field] = "wrong-key"
                errs = self._verify(b)
                self.assertTrue(any("wrong key" in e for e in errs), errs)

    def test_stale_outcome_substitution_refused(self) -> None:
        cases = [
            ("recovered_tx_id", "tx-stale-000"),
            ("canonical_tx_id", "tx-stale-000"),
            ("recovered_head_generation", 4),
            ("restored_basis_contains_inflight_issue", True),
        ]
        for field, val in cases:
            with self.subTest(field=field, val=val):
                b = self._clean_bundle()
                b["live_admission_and_native_evidence"]["formats"]["sha256"]["held_issue_recovery"][field] = val
                errs = self._verify(b)
                self.assertTrue(any("stale outcome" in e for e in errs), errs)

    def test_missing_drain_refused(self) -> None:
        cases = [
            lambda b: b["live_admission_and_native_evidence"]["formats"]["sha1"]["drains"][0].update({"drained": False}),
            lambda b: b["live_admission_and_native_evidence"]["formats"]["sha1"]["drains"][1].update({"active_sockets": 2}),
            lambda b: b["live_admission_and_native_evidence"]["formats"]["sha256"]["backup_interruption_recovery"]["acquisition_interruption"].update({"partial_destination_exists": True}),
            lambda b: b["live_admission_and_native_evidence"]["formats"]["sha256"]["backup_interruption_recovery"]["native_verify_interruption"].update({"leaked_children": 1}),
        ]
        for idx, mutate in enumerate(cases):
            with self.subTest(case=idx):
                b = copy.deepcopy(self._clean_bundle())
                mutate(b)
                errs = self._verify(b)
                self.assertTrue(any("missing drain" in e for e in errs), errs)

    def test_duplicate_request_refused(self) -> None:
        cases = [
            ("same_key_retry_tx_id", "tx-sha1-duplicate-999"),
            ("status_mutation_submitted", True),
            ("same_key_retry_mutation_submitted", True),
            ("canonical_matching_event_count", 2),
        ]
        for field, val in cases:
            with self.subTest(field=field, val=val):
                b = self._clean_bundle()
                b["live_admission_and_native_evidence"]["formats"]["sha1"]["held_issue_recovery"][field] = val
                errs = self._verify(b)
                self.assertTrue(any("duplicate request" in e for e in errs), errs)

    def test_right_source_paired_with_wrong_executable_refused(self) -> None:
        b = self._clean_bundle()
        b["live_admission_and_native_evidence"]["observed_executable_digests"] = [self.FG_SHA, self.WRONG_FG_SHA]
        errs = self._verify(b)
        self.assertTrue(any("executable digest mismatch" in e for e in errs), errs)

        b2 = self._clean_bundle()
        b2["binary_sha256"] = self.WRONG_FG_SHA
        errs2 = self._verify(b2)
        self.assertTrue(any("wrong executable" in e for e in errs2), errs2)

    def test_discovery_mismatch_and_secret_leak_refused(self) -> None:
        b = self._clean_bundle()
        b["fixture_and_unit_evidence"]["operator_discovery"]["profile_accounted_files"] = [self.OP_FILES[0]]
        errs = self._verify(b)
        self.assertTrue(any("operator_discovery file mismatch" in e for e in errs), errs)

        b2 = self._clean_bundle()
        b2["leaked_note"] = "CANARY_SECRET_999"
        errs2 = self._verify(b2, forbidden_secrets=["CANARY_SECRET_999"])
        self.assertTrue(any("secret/canary leakage" in e for e in errs2), errs2)

    def test_dropped_first_failure_or_contention_collapse_refused(self) -> None:
        b = self._clean_bundle()
        del b["live_admission_and_native_evidence"]["formats"]["sha1"]["retained_first_failures"]["denied_grant_first_failure"]
        errs = self._verify(b)
        self.assertTrue(any("retained first failure" in e for e in errs), errs)

        b2 = self._clean_bundle()
        cont = b2["live_admission_and_native_evidence"]["formats"]["sha256"]["contention_retry"]
        cont["first_failure"]["exit_code"] = 0
        errs2 = self._verify(b2)
        self.assertTrue(any("contention first failure" in e for e in errs2), errs2)

        b3 = self._clean_bundle()
        cont3 = b3["live_admission_and_native_evidence"]["formats"]["sha1"]["contention_retry"]
        cont3["retry_tx_id"] = cont3["winner_tx_id"]
        errs3 = self._verify(b3)
        self.assertTrue(any("same tx" in e for e in errs3), errs3)

    def test_missing_or_malformed_artifact_digests_and_counters_refused(self) -> None:
        b = self._clean_bundle()
        b["live_admission_and_native_evidence"]["formats"]["sha1"]["input_and_artifact_digests"]["basis_archive_sha256"] = "not-a-sha256"
        errs = self._verify(b)
        self.assertTrue(any("artifact digest" in e for e in errs), errs)

        b2 = self._clean_bundle()
        b2["live_admission_and_native_evidence"]["formats"]["sha256"]["counters"]["drains_verified"] = 99
        errs2 = self._verify(b2)
        self.assertTrue(any("counter mismatch" in e for e in errs2), errs2)


if __name__ == "__main__":
    unittest.main()
