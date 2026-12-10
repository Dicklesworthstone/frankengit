#!/usr/bin/env python3
"""Unit and real-fg integration tests for scripts/bench/push_workload.py (frankengit-epic-zy8q.54)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import push_workload as pw  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestTraceExtraction(unittest.TestCase):
    def test_extract_trace_from_pinned_history_is_deterministic(self) -> None:
        t1 = pw.extract_trace(REPO_ROOT, pw.DEFAULT_TRACE_RANGE)
        t2 = pw.extract_trace(REPO_ROOT, pw.DEFAULT_TRACE_RANGE)
        self.assertEqual(t1, t2)
        self.assertGreaterEqual(len(t1), 50)
        for entry in t1:
            self.assertEqual(len(entry.commit_sha), 40)
            self.assertGreaterEqual(entry.inter_arrival_s, 1.0)
            self.assertLessEqual(entry.inter_arrival_s, 600.0)
            self.assertGreaterEqual(entry.payload_bytes, 256)
            self.assertLessEqual(entry.payload_bytes, 64 * 1024)
        # Pinned range of this repo touches .beads/issues.jsonl
        self.assertTrue(any(e.touches_jsonl for e in t1))

    def test_extract_trace_refuses_unpinned_or_empty_range(self) -> None:
        with self.assertRaises(pw.PushWorkloadError):
            pw.extract_trace(REPO_ROOT, "HEAD")
        with self.assertRaises(pw.PushWorkloadError):
            pw.extract_trace(REPO_ROOT, "HEAD..HEAD")


class TestOutcomeClassifierPairs(unittest.TestCase):
    """AC3: paired recorded responses separating throttle/capacity refusals from normal pushes."""

    NORMAL_PUSH_TRACE = (
        "10:05:12.100 http.c:860 => Send header: POST /repo/git-receive-pack HTTP/1.1\n"
        "10:05:12.100 http.c:860 => Send header: Content-Length: 4218\n"
        "10:05:12.150 http.c:860 <= Recv header: HTTP/1.1 200 OK\n"
        "To http://127.0.0.1:41234/repo\n"
        "   abc1234..def5678  HEAD -> refs/heads/agent/01\n"
    )

    def test_pair_http_429_throttle_vs_normal(self) -> None:
        throttle_stderr = (
            "10:05:12.100 http.c:860 => Send header: POST /repo/git-receive-pack HTTP/1.1\n"
            "10:05:12.100 http.c:860 => Send header: Content-Length: 2048\n"
            "10:05:12.150 http.c:860 <= Recv header: HTTP/1.1 429 Too Many Requests\n"
            "10:05:12.150 http.c:860 <= Recv header: Retry-After: 45\n"
            "error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429\n"
        )
        throttled = pw.classify_push_outcome(1, throttle_stderr)
        normal = pw.classify_push_outcome(0, self.NORMAL_PUSH_TRACE)
        self.assertEqual(throttled.outcome, "throttled")
        self.assertEqual(throttled.http_status, 429)
        self.assertEqual(throttled.retry_after_secs, 45)
        self.assertEqual(throttled.wire_bytes_out, 2048)
        self.assertEqual(normal.outcome, "accepted")
        self.assertEqual(normal.http_status, 200)
        self.assertIsNone(normal.refusal_cause)
        self.assertEqual(normal.wire_bytes_out, 4218)

    def test_pair_http_503_with_retry_after_vs_normal(self) -> None:
        stderr_503 = (
            "10:05:12.150 http.c:860 <= Recv header: HTTP/1.1 503 Service Unavailable\n"
            "10:05:12.150 http.c:860 <= Recv header: Retry-After: 12\n"
            "error: RPC failed; HTTP 503 curl 22 The requested URL returned error: 503\n"
        )
        res = pw.classify_push_outcome(1, stderr_503)
        ok = pw.classify_push_outcome(0, self.NORMAL_PUSH_TRACE)
        self.assertEqual(res.outcome, "throttled")
        self.assertEqual(res.refusal_cause, "http_503_retry_after")
        self.assertEqual(res.http_status, 503)
        self.assertEqual(res.retry_after_secs, 12)
        self.assertEqual(ok.outcome, "accepted")

    def test_pair_typed_capacity_refusal_vs_normal(self) -> None:
        stderr_cap = (
            "10:05:12.150 http.c:860 <= Recv header: HTTP/1.1 503 Service Unavailable\n"
            "remote: writer gate busy: capacity limit reached; retry the push\n"
            "error: RPC failed; HTTP 503\n"
        )
        refused = pw.classify_push_outcome(1, stderr_cap)
        ok = pw.classify_push_outcome(0, self.NORMAL_PUSH_TRACE)
        self.assertEqual(refused.outcome, "refused_typed")
        self.assertEqual(refused.refusal_cause, "writer_gate_busy")
        self.assertEqual(refused.http_status, 503)
        self.assertEqual(ok.outcome, "accepted")

    def test_pair_non_fast_forward_vs_normal(self) -> None:
        stderr_nff = (
            "10:05:12.150 http.c:860 <= Recv header: HTTP/1.1 200 OK\n"
            "To http://127.0.0.1:41234/repo\n"
            " ! [rejected]        HEAD -> main (non-fast-forward)\n"
            "error: failed to push some refs to 'http://127.0.0.1:41234/repo'\n"
            "hint: Updates were rejected because the tip of your current branch is behind\n"
        )
        nff = pw.classify_push_outcome(1, stderr_nff)
        ok = pw.classify_push_outcome(0, self.NORMAL_PUSH_TRACE)
        self.assertEqual(nff.outcome, "rejected_non_fast_forward")
        self.assertEqual(nff.refusal_cause, "non_fast_forward")
        self.assertEqual(nff.http_status, 200)
        self.assertEqual(ok.outcome, "accepted")

    def test_pair_transport_error_vs_normal(self) -> None:
        stderr_err = "fatal: unable to access 'http://127.0.0.1:41234/repo/': Failed to connect: Connection refused\n"
        err = pw.classify_push_outcome(128, stderr_err)
        ok = pw.classify_push_outcome(0, self.NORMAL_PUSH_TRACE)
        self.assertEqual(err.outcome, "transport_error")
        self.assertEqual(err.refusal_cause, "connection_refused")
        self.assertEqual(ok.outcome, "accepted")


class TestRateLimiter(unittest.TestCase):
    def test_constant_rate_and_trace_weighted_rate_preserve_mean_spacing(self) -> None:
        now = [0.0]

        def clock() -> float:
            return now[0]

        def sleep(dt: float) -> None:
            now[0] += dt

        limiter = pw.PacingRateLimiter(offered_per_min=60.0, clock_fn=clock, sleep_fn=sleep)
        times = []
        for _ in range(5):
            ok, _slot = limiter.acquire(deadline=10.0)
            self.assertTrue(ok)
            times.append(round(now[0], 6))
        self.assertEqual(times, [0.0, 1.0, 2.0, 3.0, 4.0])

        # Trace-weighted intervals preserve mean interval 60/offered_per_min
        now[0] = 0.0
        weighted = pw.PacingRateLimiter(
            offered_per_min=60.0,
            weights=[1.0, 3.0],
            clock_fn=clock,
            sleep_fn=sleep,
        )
        wtimes = []
        for _ in range(5):
            ok, _slot = weighted.acquire(deadline=10.0)
            self.assertTrue(ok)
            wtimes.append(round(now[0], 6))
        self.assertEqual(wtimes, [0.0, 0.5, 2.0, 2.5, 4.0])

        # Deadline exhaustion returns (False, -1)
        ok, slot = weighted.acquire(deadline=4.0)
        self.assertFalse(ok)
        self.assertEqual(slot, -1)

        # Saturated workers where wall clock passes deadline stop immediately
        # even if _next_at lagged behind.
        now[0] = 0.0
        sat = pw.PacingRateLimiter(offered_per_min=600.0, clock_fn=clock, sleep_fn=sleep)
        ok, _ = sat.acquire(deadline=5.0)
        self.assertTrue(ok)
        now[0] = 5.1
        ok, slot = sat.acquire(deadline=5.0)
        self.assertFalse(ok)
        self.assertEqual(slot, -1)


class TestCredentialRedaction(unittest.TestCase):
    """AC4: zero credential material in logs or artifacts."""

    def test_redacts_git_trace_curl_headers_tokens_and_url_userinfo(self) -> None:
        token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        gh_pat = "ghp_SecretTokenValue1234567890"
        sample = (
            f"10:05:12.100 http.c:860 => Send header: Authorization: Bearer {token}\n"
            f"10:05:12.100 http.c:860 => Send header: X-FrankenGit-Proxy-Auth: super-secret-proxy\n"
            f"remote url https://alice:{gh_pat}@github.com/org/repo.git failed with Basic dXNlcjpwYXNz\n"
        )
        redacted = pw.redact_secrets(sample, [token, gh_pat])
        self.assertNotIn(token, redacted)
        self.assertNotIn(gh_pat, redacted)
        self.assertNotIn("super-secret-proxy", redacted)
        self.assertNotIn("dXNlcjpwYXNz", redacted)
        self.assertIn("<REDACTED>", redacted)
        self.assertEqual(
            pw.sanitize_url(f"https://alice:{gh_pat}@github.com/org/repo.git"),
            "https://github.com/org/repo.git",
        )


class TestStepAnalysis(unittest.TestCase):
    def test_analyze_step_distinguishes_flat_steady_state_from_collapse_and_refusal(self) -> None:
        def make_attempt(end_s: float, outcome: str = "accepted", cause: str | None = None) -> dict[str, object]:
            return {
                "outcome": outcome,
                "refusal_cause": cause,
                "latency_ns": 100_000_000,
                "bytes_out": 1024,
                "retries": 0,
                "end_monotonic_s": end_s,
            }

        # Flat step: 6 in half 1, 6 in half 2, zero refusals
        flat_attempts = [make_attempt(t) for t in (5, 10, 15, 20, 25, 29, 35, 40, 45, 50, 55, 59)]
        flat = pw.analyze_step(1, 12.0, 60.0, 0.0, flat_attempts)
        self.assertTrue(flat["steady_state_flat"])
        self.assertEqual(flat["accepted_per_min"], 12.0)

        # Second-half collapse: 8 in half 1, 2 in half 2 -> not flat
        collapse_attempts = [make_attempt(t) for t in (2, 5, 8, 11, 14, 17, 20, 25, 45, 55)]
        collapse = pw.analyze_step(2, 12.0, 60.0, 0.0, collapse_attempts)
        self.assertFalse(collapse["steady_state_flat"])
        self.assertEqual(collapse["non_nff_refusals"], 0)

        # Throttle refusal disqualifies steady state even if halves are balanced
        throttled_attempts = flat_attempts + [make_attempt(32, outcome="throttled", cause="http_429_rate_limited")]
        throttled = pw.analyze_step(3, 12.0, 60.0, 0.0, throttled_attempts)
        self.assertFalse(throttled["steady_state_flat"])
        self.assertEqual(throttled["throttled_count"], 1)


class TestTwoAgentTwoStepLoopbackIntegration(unittest.TestCase):
    """Integration test: 2 agents, 2 steps against real fg binary on loopback."""

    def test_two_agent_two_step_loopback_with_aa_control(self) -> None:
        fg_bin = os.environ.get("FG_BIN", "")
        if not fg_bin or not os.access(fg_bin, os.X_OK):
            self.skipTest("FG_BIN not set to an executable fg binary")
        with tempfile.TemporaryDirectory(prefix="fg-push-int-") as tmp:
            tpath = Path(tmp)
            out_ndjson = tpath / "benchmark.ndjson"
            summary_json = tpath / "summary.json"
            rc = pw.main(
                [
                    "--mode",
                    "loopback",
                    "--fg",
                    fg_bin,
                    "--agents",
                    "2",
                    "--steps",
                    "20,40",
                    "--step-seconds",
                    "6",
                    "--main-every",
                    "2",
                    "--ledger-lines",
                    "200",
                    "--trace-range",
                    pw.DEFAULT_TRACE_RANGE,
                    "--aa-control",
                    "--out",
                    str(out_ndjson),
                    "--summary-out",
                    str(summary_json),
                ]
            )
            self.assertEqual(rc, 0)
            lines = [json.loads(l) for l in out_ndjson.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(lines[0]["kind"], "begin")
            self.assertEqual(lines[0]["schema"], pw.ARTIFACT_SCHEMA)
            self.assertEqual(lines[-1]["kind"], "terminal")
            samples = [r for r in lines if r["kind"] == "sample"]
            self.assertGreaterEqual(len(samples), 4)
            variants = {r["variant"] for r in samples}
            self.assertEqual(variants, {"baseline", "aa_control"})
            for rec in samples:
                for field in pw.REQUIRED_LOG_FIELDS:
                    self.assertIn(field, rec)
                self.assertIn(rec["outcome"], pw.OUTCOMES)
            summary = json.loads(summary_json.read_text(encoding="utf-8"))
            self.assertTrue(summary["server"]["baseline_drained"])
            self.assertTrue(summary["server"]["aa_control_drained"])
            self.assertGreater(summary["terminal"]["baseline_sustained_accepted_per_min"], 0.0)
            self.assertTrue(summary["terminal"]["baseline_oracle"]["oracle_ok"])
            self.assertTrue(summary["terminal"]["aa_oracle"]["oracle_ok"])


if __name__ == "__main__":
    unittest.main()
