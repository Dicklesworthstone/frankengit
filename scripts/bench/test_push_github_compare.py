#!/usr/bin/env python3
"""Unit and loopback throttle-stop tests for scripts/bench/push_github_compare.py
(`frankengit-epic-zy8q.72`)."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import push_github_compare as pgc  # noqa: E402
import push_workload as pw  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestGitHubThrottleClassificationAndStop(unittest.TestCase):
    """AC2: stop logic unit-tested on recorded throttle responses paired with normal responses."""

    NORMAL_TRACE = (
        "10:05:12.100 http.c:860 => Send header: POST /org/repo.git/git-receive-pack HTTP/2\n"
        "10:05:12.100 http.c:860 => Send header: Content-Length: 3100\n"
        "10:05:12.150 http.c:860 <= Recv header: HTTP/2 200 OK\n"
        "To https://github.com/test-org/bench.git\n"
        "   abc1234..def5678  HEAD -> refs/heads/agent/00\n"
    )

    def test_recorded_github_429_403_secondary_and_retry_after_paired_with_normal(self) -> None:
        cases = [
            (
                "http_429",
                "<= Recv header: HTTP/2 429\n<= Recv header: retry-after: 60\n"
                "error: RPC failed; HTTP 429\n",
                429,
                60,
            ),
            (
                "github_403_secondary_text",
                "<= Recv header: HTTP/2 403\n"
                "remote: You have exceeded a secondary rate limit. Please wait a few minutes.\n"
                "error: RPC failed; HTTP 403\n",
                403,
                None,
            ),
            (
                "github_403_retry_after_header_only",
                "<= Recv header: HTTP/2 403\n<= Recv header: retry-after: 120\n"
                "error: RPC failed; HTTP 403\n",
                403,
                120,
            ),
        ]
        normal = pw.classify_push_outcome(0, self.NORMAL_TRACE)
        self.assertEqual(normal.outcome, "accepted")
        self.assertEqual(normal.http_status, 200)

        for label, trace, exp_status, exp_retry in cases:
            with self.subTest(label=label):
                res = pw.classify_push_outcome(1, trace)
                self.assertEqual(res.outcome, "throttled", res)
                self.assertEqual(res.http_status, exp_status)
                self.assertEqual(res.retry_after_secs, exp_retry)

    def test_live_run_pass_stops_on_first_throttle_with_zero_retries_past_signal(self) -> None:
        """Real stock git against a loopback HTTP server that serves clone normally
        and answers the VERY FIRST git-receive-pack with HTTP 403 + Retry-After: 60;
        verifies push_workload.run_pass stops immediately and never retries past it."""
        git_bin = "git"
        with tempfile.TemporaryDirectory(prefix="fg-zy8q72-throttle-") as tmp:
            tpath = Path(tmp)
            seed_wt = tpath / "seed-wt"
            seed_bare = tpath / "seed.git"
            pw._seed_source_repo(seed_wt, agents=1, ledger_lines=20, git_bin=git_bin)
            subprocess.run(
                [git_bin, "clone", "--bare", str(seed_wt), str(seed_bare)],
                env=pw._git_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            subprocess.run(
                [git_bin, "-C", str(seed_bare), "update-server-info"],
                env=pw._git_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )

            receive_posts = {"count": 0}
            post_throttle_requests = {"count": 0}
            lock = threading.Lock()

            class ThrottleHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    with lock:
                        if receive_posts["count"] > 0:
                            post_throttle_requests["count"] += 1
                    # Serve git-upload-pack /info/refs cleanly via git upload-pack --advertise-refs
                    if "service=git-upload-pack" in self.path:
                        proc = subprocess.run(
                            [git_bin, "upload-pack", "--stateless-rpc", "--advertise-refs", str(seed_bare)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            check=True,
                        )
                        hdr = b"001e# service=git-upload-pack\n0000"
                        body = hdr + proc.stdout
                        self.send_response(200)
                        self.send_header("Content-Type", "application/x-git-upload-pack-advertisement")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if "service=git-receive-pack" in self.path:
                        with lock:
                            receive_posts["count"] += 1
                        body = b"You have exceeded a secondary rate limit.\n"
                        self.send_response(403)
                        self.send_header("Retry-After", "60")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self) -> None:  # noqa: N802
                    with lock:
                        if receive_posts["count"] > 0:
                            post_throttle_requests["count"] += 1
                    n = int(self.headers.get("Content-Length", "0"))
                    req_body = self.rfile.read(n) if n > 0 else b""
                    if self.path.endswith("/git-upload-pack"):
                        proc = subprocess.run(
                            [git_bin, "upload-pack", "--stateless-rpc", str(seed_bare)],
                            input=req_body,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            check=True,
                        )
                        self.send_response(200)
                        self.send_header("Content-Type", "application/x-git-upload-pack-result")
                        self.send_header("Content-Length", str(len(proc.stdout)))
                        self.end_headers()
                        self.wfile.write(proc.stdout)
                        return
                    with lock:
                        receive_posts["count"] += 1
                    body = b"You have exceeded a secondary rate limit.\n"
                    self.send_response(403)
                    self.send_header("Retry-After", "60")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    return

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ThrottleHandler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            token_path = tpath / "gh.token"
            pw._write_private_file(token_path, "github_pat_TestSecretTokenValue1234567890\n")
            try:
                summary = pgc.run_github_comparison(
                    target_url=f"http://127.0.0.1:{srv.server_address[1]}/test-org/bench.git",
                    expected_org="test-org",
                    token_file=token_path,
                    repo_root=REPO_ROOT,
                    out_ndjson=tpath / "out.ndjson",
                    summary_out=tpath / "summary.json",
                    git_bin=git_bin,
                    agents=1,
                    steps=(20.0, 30.0),
                    max_offered_per_min=30.0,
                    step_seconds=4.0,
                    aa_control=True,
                    allow_non_github_test_url=True,
                )
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)

            # Stopped immediately on first throttle signal -> zero retries past throttle,
            # zero post-throttle requests of any kind, second step did NOT run, A-A did NOT run!
            self.assertTrue(summary["baseline_throttled_stop"])
            self.assertEqual(receive_posts["count"], 1)
            self.assertEqual(post_throttle_requests["count"], 0)
            self.assertEqual(summary["baseline_samples"], 1)
            self.assertFalse(summary["aa_control_ran"])
            self.assertEqual(summary["comparison_label"], pgc.COMPARISON_LABEL)
            self.assertEqual(summary["rate_cap_offered_per_min"], 30.0)
            # AC3: verify zero credential material in emitted artifacts.
            ndjson_txt = (tpath / "out.ndjson").read_text(encoding="utf-8")
            sum_txt = (tpath / "summary.json").read_text(encoding="utf-8")
            for blob in (ndjson_txt, sum_txt):
                self.assertNotIn("github_pat_TestSecretTokenValue1234567890", blob)
                self.assertNotIn("Authorization:", blob)
                self.assertNotIn("Bearer ", blob)
            rows = [json.loads(line) for line in ndjson_txt.splitlines() if line.strip()]
            begin_rows = [r for r in rows if r.get("kind") == "begin"]
            self.assertEqual(len(begin_rows), 1)
            self.assertEqual(begin_rows[0]["schema"], pw.ARTIFACT_SCHEMA)
            srv_meta = begin_rows[0]["push_benchmark_config"]["server"]
            self.assertEqual(srv_meta["comparison_label"], pgc.COMPARISON_LABEL)
            self.assertEqual(srv_meta["rate_cap_offered_per_min"], 30.0)
            self.assertTrue(srv_meta["stop_on_throttle"])
            sample_rows = [r for r in rows if r.get("kind") == "sample"]
            self.assertEqual(len(sample_rows), 1)
            self.assertEqual(sample_rows[0]["outcome"], "throttled")
            self.assertEqual(sample_rows[0]["http_status"], 403)
            self.assertEqual(sample_rows[0]["retry_after_secs"], 60)
            for field in pw.REQUIRED_LOG_FIELDS:
                self.assertIn(field, sample_rows[0])


class TestGitHubGuardsAndRedaction(unittest.TestCase):
    """AC3 + AC4: redaction, rate-cap, private token custody, GitHub Actions refusal, labeling."""

    def test_redacts_github_tokens_headers_and_userinfo(self) -> None:
        pat1 = "ghp_ExampleSecretToken1234567890abcdef"
        pat2 = "github_pat_11ABCDEFG_9876543210zyxwvutsrq"
        raw = (
            f"remote: Authorization: Basic dXNlcjpwYXNz\n"
            f"Send header: Authorization: Bearer {pat1}\n"
            f"fatal: unable to access 'https://x-access-token:{pat2}@github.com/org/repo.git/'\n"
        )
        cleaned = pgc.redact_and_assert_clean(raw, [pat1, pat2])
        self.assertNotIn(pat1, cleaned)
        self.assertNotIn(pat2, cleaned)
        self.assertNotIn("dXNlcjpwYXNz", cleaned)
        self.assertIn("<REDACTED>", cleaned)

    def test_refuses_github_actions_over_cap_bad_url_and_wide_token_perms(self) -> None:
        with self.assertRaises(pgc.GitHubCompareGuardError) as c_ci:
            pgc.refuse_github_actions({"GITHUB_ACTIONS": "true"})
        self.assertEqual(c_ci.exception.code, "github_actions_forbidden")

        # Rate cap: step <= cap passes; step > cap refused.
        pgc.validate_rate_cap([10.0, 25.0], 30.0)
        with self.assertRaises(pgc.GitHubCompareGuardError) as c_cap:
            pgc.validate_rate_cap([10.0, 35.0], 30.0)
        self.assertEqual(c_cap.exception.code, "step_exceeds_rate_cap")

        # Target URL: valid dedicated test org passes; wrong org / inline creds refused.
        self.assertEqual(
            pgc.validate_github_target_url("https://github.com/my-test-org/bench.git", "my-test-org"),
            "https://github.com/my-test-org/bench.git",
        )
        with self.assertRaises(pgc.GitHubCompareGuardError) as c_org:
            pgc.validate_github_target_url("https://github.com/prod-org/bench.git", "my-test-org")
        self.assertEqual(c_org.exception.code, "org_mismatch_refused")

        with self.assertRaises(pgc.GitHubCompareGuardError) as c_cred:
            pgc.validate_github_target_url(
                "https://user:ghp_secret12345678@github.com/my-test-org/bench.git", "my-test-org"
            )
        self.assertEqual(c_cred.exception.code, "inline_url_credentials_forbidden")

        # Token file custody: 0600 passes; 0644 refused.
        with tempfile.TemporaryDirectory(prefix="fg-zy8q72-tok-") as tmp:
            good = Path(tmp) / "good.tok"
            bad = Path(tmp) / "bad.tok"
            pw._write_private_file(good, "ghp_ValidOwnerOnlyToken123456\n")
            bad.write_text("ghp_WorldReadableToken123456\n", encoding="utf-8")
            os.chmod(bad, 0o644)
            self.assertEqual(pgc.read_private_token_file(good), "ghp_ValidOwnerOnlyToken123456")
            with self.assertRaises(pgc.GitHubCompareGuardError) as c_perm:
                pgc.read_private_token_file(bad)
            self.assertEqual(c_perm.exception.code, "token_file_permissions_too_wide")

        # Artifact labeling: valid summary passes; missing non-claim / stop_on_throttle=False refused.
        good_doc = {
            "schema": pw.ARTIFACT_SCHEMA,
            "comparison_label": pgc.COMPARISON_LABEL,
            "rate_cap_offered_per_min": 20.0,
            "stop_on_throttle": True,
            "non_claim": "Capped comparison at 20/min; not GitHub's capacity.",
        }
        pgc.validate_github_comparison_artifact(good_doc)
        for bad_patch, expected_code in (
            ({"comparison_label": "github_capacity"}, "missing_comparison_label"),
            ({"stop_on_throttle": False}, "stop_on_throttle_required"),
            ({"non_claim": "benchmark results"}, "missing_non_claim_wording"),
            ({"rate_cap_offered_per_min": 999.0}, "invalid_artifact_rate_cap"),
        ):
            bad_doc = dict(good_doc, **bad_patch)
            with self.assertRaises(pgc.GitHubCompareGuardError) as c_art:
                pgc.validate_github_comparison_artifact(bad_doc)
            self.assertEqual(c_art.exception.code, expected_code)


if __name__ == "__main__":
    unittest.main()
