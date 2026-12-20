#!/usr/bin/env python3
"""Unit & mutation-survival tests for gate_integrity_audit.py (frankengit-7sqj)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate_integrity_audit as audit  # noqa: E402


def _clean_report() -> dict:
    return {
        "schema": "frankengit.gate_integrity_audit.v1",
        "binaries": {
            "fg_path": "/bin/fg",
            "fg_sha256": "a" * 64,
            "fg_mcp_path": "/bin/fg-mcp",
            "fg_mcp_sha256": "b" * 64,
            "registry_check_path": "/bin/fgit-registry-check",
            "registry_check_sha256": "c" * 64,
        },
        "mutations": [
            {
                "id": mid,
                "gate": mid.split("_")[0].replace("M", "G"),
                "expected": "fail",
                "actual": "fail",
                "matched": True,
                "refusal_code": f"Refused::{mid}",
                "detail": "killed",
                "duration_ms": 5,
            }
            for mid in audit.REQUIRED_MUTATIONS
        ],
        "clean_twins": [
            {
                "id": tid,
                "gate": tid.split("_")[0].replace("T", "G"),
                "expected": "pass",
                "actual": "pass",
                "matched": True,
                "refusal_code": "ok",
                "detail": "clean",
                "duration_ms": 5,
            }
            for tid in audit.REQUIRED_CLEAN_TWINS
        ],
        "orphans": [],
        "obligations_outstanding": 0,
        "total_duration_ms": 100,
    }


class TestGateIntegrityAuditValidator(unittest.TestCase):
    def test_clean_report_passes(self) -> None:
        self.assertEqual(audit.validate_audit_report(_clean_report()), [])

    def test_any_surviving_mutation_m1_through_m7_fails_loudly(self) -> None:
        for idx, mid in enumerate(audit.REQUIRED_MUTATIONS):
            rep = _clean_report()
            rep["mutations"][idx]["actual"] = "pass"
            rep["mutations"][idx]["matched"] = False
            errs = audit.validate_audit_report(rep)
            self.assertTrue(
                any(f"mutation survived ({mid})" in e for e in errs),
                f"validator failed to reject surviving mutation {mid}: {errs}",
            )

    def test_skipped_required_mutation_stage_fails(self) -> None:
        rep = _clean_report()
        dropped = rep["mutations"].pop(4)["id"]
        errs = audit.validate_audit_report(rep)
        self.assertTrue(any(f"missing/skipped required mutation stage: {dropped}" in e for e in errs), errs)

    def test_skipped_or_failed_clean_twin_fails(self) -> None:
        rep = _clean_report()
        dropped = rep["clean_twins"].pop(2)["id"]
        errs = audit.validate_audit_report(rep)
        self.assertTrue(any(f"missing/skipped required clean twin: {dropped}" in e for e in errs), errs)

        rep2 = _clean_report()
        rep2["clean_twins"][0]["actual"] = "fail"
        rep2["clean_twins"][0]["matched"] = False
        errs2 = audit.validate_audit_report(rep2)
        self.assertTrue(any("clean twin failed" in e for e in errs2), errs2)

    def test_missing_binary_sha256_digests_fail(self) -> None:
        for key in ("fg_sha256", "fg_mcp_sha256", "registry_check_sha256"):
            rep = _clean_report()
            rep["binaries"][key] = "not-a-sha256"
            errs = audit.validate_audit_report(rep)
            self.assertTrue(any(f"missing or invalid binary digest: {key}" in e for e in errs), errs)

    def test_nonzero_orphans_or_obligations_fail(self) -> None:
        rep = _clean_report()
        rep["orphans"] = [12345]
        errs = audit.validate_audit_report(rep)
        self.assertTrue(any("orphans must be empty list" in e for e in errs), errs)

        rep2 = _clean_report()
        rep2["obligations_outstanding"] = 1
        errs2 = audit.validate_audit_report(rep2)
        self.assertTrue(any("obligations_outstanding must be 0" in e for e in errs2), errs2)


if __name__ == "__main__":
    unittest.main()
