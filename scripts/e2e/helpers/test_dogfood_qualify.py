#!/usr/bin/env python3
"""Fail-closed unit and subprocess self-tests for `scripts/dogfood_qualify.sh`
and `scripts/e2e/helpers/dogfood_qualify.py` (`frankengit-znx5`).

Verifies that the qualification oracle NEVER skips silently and ALWAYS refuses
fail-closed with an exact typed refusal code on:
1. Missing / non-executable candidate `fg` binary digest;
2. Planted HTTP 405 (and non-200 / bad schema) on `GET /api/v1/visibility`;
3. Planted private-vs-nonexistent existence-oracle divergence;
4. Planted spinning index CPU exceeding ceiling;
5. Planted stale rendered viewer commit SHA or HTTP 404/405/413/mirror-fallback;
6. Planted failed `fg doctor --installation` or secret/token leakage;
7. Planted truncated or corrupt `frankengit.e2e.v1` NDJSON telemetry;
8. Read-only `--check-live` healthy vs degraded systemd/CPU/KV-freshness snapshots.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HELPERS_DIR = Path(__file__).resolve().parent
REPO_ROOT = HELPERS_DIR.parents[2]
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

import dogfood_qualify as dq  # noqa: E402


class DogfoodQualifyFailClosedTests(unittest.TestCase):
    def test_refuses_missing_or_non_executable_candidate_digest(self) -> None:
        with self.assertRaises(dq.QualifyRefusal) as ctx_none:
            dq.verify_candidate_binary(None)
        self.assertEqual(ctx_none.exception.code, "candidate_digest_unavailable")

        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "no-such-fg"
            with self.assertRaises(dq.QualifyRefusal) as ctx_missing:
                dq.verify_candidate_binary(missing)
            self.assertEqual(ctx_missing.exception.code, "candidate_digest_unavailable")

            non_exec = Path(td) / "fg-not-exec"
            non_exec.write_bytes(b"#!/bin/sh\n")
            non_exec.chmod(0o600)
            with self.assertRaises(dq.QualifyRefusal) as ctx_mode:
                dq.verify_candidate_binary(non_exec)
            self.assertEqual(ctx_mode.exception.code, "candidate_digest_unavailable")

    def test_refuses_http_405_and_accepts_valid_visibility(self) -> None:
        with self.assertRaises(dq.QualifyRefusal) as ctx_405:
            dq.validate_visibility_response(405, b"Method Not Allowed", "owner/demo")
        self.assertEqual(ctx_405.exception.code, "visibility_http_405")

        with self.assertRaises(dq.QualifyRefusal) as ctx_private:
            dq.validate_visibility_response(
                200,
                json.dumps({"schema_version": 1, "repos": [{"repo": "owner/demo", "visibility": "private"}]}).encode(),
                "owner/demo",
            )
        self.assertEqual(ctx_private.exception.code, "visibility_schema_invalid")

        ok = dq.validate_visibility_response(
            200,
            json.dumps({"schema_version": 1, "repos": [{"repo": "owner/demo", "visibility": "public"}]}).encode(),
            "owner/demo",
        )
        self.assertEqual(ok["schema_version"], 1)

    def test_refuses_existence_oracle_divergence_and_accepts_identical_404(self) -> None:
        dq.validate_existence_oracle_parity(404, b"not found", 404, b"not found")

        with self.assertRaises(dq.QualifyRefusal) as ctx_status:
            dq.validate_existence_oracle_parity(401, b"auth required", 404, b"not found")
        self.assertEqual(ctx_status.exception.code, "existence_oracle_divergence")

        with self.assertRaises(dq.QualifyRefusal) as ctx_body:
            dq.validate_existence_oracle_parity(404, b"private repo", 404, b"missing repo")
        self.assertEqual(ctx_body.exception.code, "existence_oracle_divergence")

    def test_refuses_spinning_index_cpu(self) -> None:
        dq.validate_index_cpu_sample(1.2, max_cpu_pct=5.0)
        with self.assertRaises(dq.QualifyRefusal) as ctx:
            dq.validate_index_cpu_sample(91.4, max_cpu_pct=5.0)
        self.assertEqual(ctx.exception.code, "index_cpu_spin_detected")

    def test_refuses_stale_rendered_commit_and_pages_http_errors(self) -> None:
        head = "abcdef1234567890abcdef1234567890abcdef12"
        dq.validate_rendered_freshness(f"<html>commit {head[:7]}</html>", head, "rendered ok")

        with self.assertRaises(dq.QualifyRefusal) as ctx_stale:
            dq.validate_rendered_freshness("<html>commit 43dfc01</html>", head, "rendered ok")
        self.assertEqual(ctx_stale.exception.code, "stale_rendered_commit")

        with self.assertRaises(dq.QualifyRefusal) as ctx_405:
            dq.validate_rendered_freshness(
                f"<html>{head}</html>", head, "visibility request failed with HTTP 405"
            )
        self.assertEqual(ctx_405.exception.code, "pages_http_error")

        with self.assertRaises(dq.QualifyRefusal) as ctx_413:
            dq.validate_rendered_freshness(
                f"<html>{head}</html>", head, "upload rejected status 413"
            )
        self.assertEqual(ctx_413.exception.code, "pages_http_error")

        with self.assertRaises(dq.QualifyRefusal) as ctx_mirror:
            dq.validate_rendered_freshness(
                f"<html>{head}</html>", head, "falling back to mirror snapshot"
            )
        self.assertEqual(ctx_mirror.exception.code, "pages_mirror_fallback")

    def test_refuses_failed_doctor_installation_and_secret_leakage(self) -> None:
        passing_doc = {
            "overall_status": "ok",
            "checks": [
                {"id": cid, "status": "pass"} for cid in dq.EXPECTED_DOCTOR_CHECKS
            ],
        }
        secret = "fgtok_super_secret_value_123456"
        dq.validate_doctor_installation_json(json.dumps(passing_doc), "", [secret])

        # Planted failed operational check
        failing_doc = json.loads(json.dumps(passing_doc))
        failing_doc["overall_status"] = "failed"
        failing_doc["checks"][2]["status"] = "fail"
        with self.assertRaises(dq.QualifyRefusal) as ctx_fail:
            dq.validate_doctor_installation_json(json.dumps(failing_doc), "", [secret])
        self.assertEqual(ctx_fail.exception.code, "doctor_installation_failed")

        # Planted secret leakage into stderr
        with self.assertRaises(dq.QualifyRefusal) as ctx_leak:
            dq.validate_doctor_installation_json(
                json.dumps(passing_doc), f"debug leaked token={secret}\n", [secret]
            )
        self.assertEqual(ctx_leak.exception.code, "doctor_secret_leakage")

    def test_refuses_truncated_or_corrupt_ndjson_telemetry(self) -> None:
        valid = "\n".join(
            [
                json.dumps({"schema": "frankengit.e2e.v1", "kind": "run_begin"}),
                json.dumps(
                    {
                        "schema": "frankengit.e2e.v1",
                        "kind": "terminal",
                        "terminal": {"status": "pass", "passed": 1, "failed": 0},
                    }
                ),
            ]
        )
        recs = dq.validate_ndjson_telemetry(valid)
        self.assertEqual(len(recs), 2)

        with self.assertRaises(dq.QualifyRefusal) as ctx_trunc:
            dq.validate_ndjson_telemetry('{"schema":"frankengit.e2e.v1","kind":"run_begin"}\n{"broken')
        self.assertEqual(ctx_trunc.exception.code, "truncated_ndjson_telemetry")

        with self.assertRaises(dq.QualifyRefusal) as ctx_no_term:
            dq.validate_ndjson_telemetry('{"schema":"frankengit.e2e.v1","kind":"run_begin"}\n')
        self.assertEqual(ctx_no_term.exception.code, "truncated_ndjson_telemetry")

    def test_check_live_readonly_fixture_healthy_and_degraded(self) -> None:
        healthy = {
            "units": {
                "frankengit-forge.service": {"ActiveState": "active", "SubState": "running", "Result": "success", "cpu_pct": 0.4},
                "frankengit-forge-asupersync.service": {"ActiveState": "active", "SubState": "running", "Result": "success", "cpu_pct": 0.8},
                "frankengit-forge-pages.service": {"ActiveState": "inactive", "SubState": "dead", "Result": "success"},
                "frankengit-forge-pages.timer": {"ActiveState": "active", "SubState": "waiting", "Result": "success"},
            },
            "freshness": {"expected_head_sha": "cef20ea715007bc1", "rendered_head_sha": "cef20ea71"},
        }
        res_ok = dq.evaluate_live_snapshot(healthy)
        self.assertTrue(res_ok["ok"])
        self.assertFalse(res_ok["live_host_mutated"])

        degraded = {
            "units": {
                "frankengit-forge.service": {"ActiveState": "active", "SubState": "running", "Result": "success", "cpu_pct": 0.4},
                "frankengit-forge-asupersync.service": {"ActiveState": "active", "SubState": "running", "Result": "success", "cpu_pct": 91.5},
                "frankengit-forge-pages.service": {"ActiveState": "failed", "SubState": "failed", "Result": "exit-code"},
                "frankengit-forge-pages.timer": {"ActiveState": "active", "SubState": "waiting", "Result": "success"},
            },
            "freshness": {"expected_head_sha": "cef20ea715007bc1", "rendered_head_sha": "43dfc0164"},
        }
        res_bad = dq.evaluate_live_snapshot(degraded)
        self.assertFalse(res_bad["ok"])
        self.assertFalse(res_bad["live_host_mutated"])
        self.assertTrue(any("unit_high_cpu:frankengit-forge-asupersync.service" in i for i in res_bad["issues"]))
        self.assertTrue(any("unit_failed:frankengit-forge-pages.service" in i for i in res_bad["issues"]))
        self.assertTrue(any("kv_stale_commit:43dfc0164" in i for i in res_bad["issues"]))

    def test_shell_entrypoint_fails_closed_on_missing_candidate_and_degraded_live_fixture(self) -> None:
        script = REPO_ROOT / "scripts" / "dogfood_qualify.sh"
        with tempfile.TemporaryDirectory() as td:
            p_missing = subprocess.run(
                ["bash", str(script), "--fg", str(Path(td) / "missing-fg")],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertNotEqual(p_missing.returncode, 0)
            payload = json.loads(p_missing.stdout)
            self.assertEqual(payload["refusal_code"], "candidate_digest_unavailable")
            self.assertFalse(payload["live_host_mutated"])

            fx = Path(td) / "live_degraded.json"
            fx.write_text(
                json.dumps(
                    {
                        "units": {
                            "frankengit-forge.service": {"ActiveState": "active", "SubState": "running", "Result": "success", "cpu_pct": 0.2},
                            "frankengit-forge-asupersync.service": {"ActiveState": "active", "SubState": "running", "Result": "success", "cpu_pct": 91.0},
                            "frankengit-forge-pages.service": {"ActiveState": "failed", "SubState": "failed", "Result": "exit-code"},
                            "frankengit-forge-pages.timer": {"ActiveState": "active", "SubState": "waiting", "Result": "success"},
                        },
                        "freshness": {"expected_head_sha": "cef20ea715007bc1", "rendered_head_sha": "43dfc0164"},
                    }
                ),
                encoding="utf-8",
            )
            p_live = subprocess.run(
                ["bash", str(script), "--check-live", "--live-fixture-json", str(fx)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertNotEqual(p_live.returncode, 0)
            live_payload = json.loads(p_live.stdout)
            self.assertFalse(live_payload["ok"])
            self.assertFalse(live_payload["live_host_mutated"])


if __name__ == "__main__":
    unittest.main()
