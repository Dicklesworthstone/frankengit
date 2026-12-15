#!/usr/bin/env python3
"""Unit tests for scripts/e2e/suites/benchmark/perf_targets.py (x2mv.4.63)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import perf_targets as pt
import perf_transport as transport


REPO_ROOT = Path(__file__).resolve().parents[4]


class PerfTargetsUnitTests(unittest.TestCase):
    def test_cancelled_client_drains_without_a_sample(self):
        def unreachable(*args):
            self.fail("incomplete request must not reach either Git service")

        with self.assertRaisesRegex(transport.Incomplete, "short clone request"):
            with transport.CloneMeter(unreachable) as meter:
                with socket.create_connection(meter.listener.getsockname(), timeout=2) as conn:
                    conn.sendall(b"POST /repo.git/git-upload-pack HTTP/1.1\r\nContent-Length: 50\r\n\r\npart")
                    conn.shutdown(socket.SHUT_WR)
                    self.assertEqual(conn.recv(1), b"")
        self.assertFalse(meter.thread.is_alive())
        self.assertFalse(meter.messages)

    def test_refuses_stale_client_destination_before_network(self):
        with tempfile.TemporaryDirectory() as dst:
            with self.assertRaisesRegex(transport.Incomplete, "not fresh"):
                pt.clone_observation(None, Path(dst), None, None, set())

    def test_replay_requires_complete_ordered_request_sequence(self):
        def unreachable(*args):
            self.fail("wrong method must not reach backend")

        with self.assertRaisesRegex(transport.Incomplete, "different clone request sequence"):
            with transport.CloneMeter(unreachable, replay=[("POST", "/git-upload-pack", "", b"")]) as meter:
                with socket.create_connection(meter.listener.getsockname(), timeout=2) as conn:
                    conn.sendall(b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\r\n")
                    self.assertEqual(conn.recv(1), b"")

    def test_missing_pin_and_custom_override_refuse_before_any_candidate_command(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            report = root / "report"
            samples = root / "samples"
            for custom in ("", "/usr/bin/git"):
                report.write_text('{"oracle_failures":0}')
                samples.write_text("stale data")
                with patch.dict(os.environ, FGIT_ORACLE_ROOT=str(root / "absent"),
                                GIT_ORACLE_BIN=custom):
                    rc = pt.main(["--repo-root", str(REPO_ROOT), "--fg", __file__,
                                  "--out-json", str(report), "--out-ndjson", str(samples)])
                self.assertEqual(rc, 1)
                result = json.loads(report.read_text())
                self.assertEqual(result["rows_measured"], 0)
                self.assertEqual(result["oracle_failures"], 10)
                self.assertEqual(result["rows"], [json.loads(s) for s in samples.read_text().splitlines()])
                self.assertTrue(all(r["verdict"] == "INCOMPLETE" for r in result["rows"]))
                self.assertIn("custom Git" if custom else "pin verification", result["rows"][0]["reason"])

    def test_multiple_responses_count_actual_framing_and_repeated_requests(self):
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        direct = header + b"PACK"
        framed = chunked + b"2\r\nPA\r\n2\r\nCK\r\n0\r\n\r\n"
        a = transport.response_counts(direct)
        b = transport.response_counts(framed)
        self.assertEqual(a["body_bytes"], b["body_bytes"])
        self.assertEqual(b["transfer_framing_bytes"], 15)
        self.assertNotEqual(a["http_bytes"], b["http_bytes"])
        totals = transport.response_totals([a, b, b])
        self.assertEqual(totals["requests"], 3)
        self.assertEqual(totals["body_bytes"], 12)
        self.assertEqual(totals["http_bytes"], len(direct) + 2 * len(framed))
        self.assertEqual(totals["header_bytes"], len(header) + 2 * len(chunked))

    def test_incomplete_ambiguous_or_unbounded_response_never_earns_credit(self):
        for response in [b"Content-Length: 4\r\n\r\nPAC",
                         b"Content-Length: 1\r\n\r\nPACK",
                         b"Content-Length: 0\r\nContent-Length: 0\r\n\r\n",
                         b"Transfer-Encoding: chunked\r\n\r\n4\r\nPACK\r\n",
                         b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
                         b"Content-Length: 18446744073709551616\r\n\r\n"]:
            with self.subTest(response=response), self.assertRaises(transport.Incomplete):
                transport.response_counts(b"HTTP/1.1 200 OK\r\n" + response)
        with self.assertRaises(transport.Incomplete):
            transport.response_totals([])
        with self.assertRaises(transport.Incomplete):
            transport.checked_add(2**64 - 1, 1)

    def test_pack_is_not_an_objects_directory_fallback_and_blocks_are_separate(self):
        with tempfile.TemporaryDirectory() as root:
            objects = Path(root)
            large = objects / "loose"
            with large.open("wb") as out:
                out.truncate(409600)
            self.assertIsNone(transport.pack_bytes(objects))
            (objects / "pack").mkdir()
            (objects / "pack/a.pack").write_bytes(b"packet")
            self.assertEqual(transport.pack_bytes(objects), 6)
            sizes = transport.storage_counts(objects)
            self.assertEqual(sizes["logical_bytes"], 409606)
            self.assertEqual(sizes["allocated_bytes"], sum(
                p.stat().st_blocks * 512 for p in (large, objects / "pack/a.pack")))

    def test_helper_substitution_or_missing_build_refuses(self):
        with tempfile.TemporaryDirectory() as root:
            name = Path(root) / "git-remote-http"
            built = Path(root) / "built"
            for p in (name, built):
                p.write_bytes(b"original")
                p.chmod(0o700)
            transport.compare_tool(name, built)
            name.write_bytes(b"different")
            with self.assertRaises(transport.Incomplete):
                transport.compare_tool(name, built)
            with self.assertRaises(transport.Incomplete):
                transport.compare_tool(name, Path(root) / "absent")

    def test_deadline_drains_the_executing_process(self):
        with tempfile.TemporaryDirectory() as root:
            pid = Path(root) / "pid"
            with self.assertRaises(subprocess.TimeoutExpired):
                transport.capture([sys.executable, "-c",
                    "import os,sys,time,pathlib; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)",
                    str(pid)], timeout=1)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)

    def test_live_registry_loads_and_covers_minimum_rows(self) -> None:
        rows = pt.load_performance_targets(REPO_ROOT / "registries/performance_targets.tsv")
        self.assertGreaterEqual(len(rows), 10)
        ids = [r.row_id for r in rows]
        self.assertEqual(ids, sorted(ids))
        self.assertTrue(any(r.object_format == "sha256" for r in rows))
        self.assertTrue(
            any(
                "writer_throughput" in r.metric
                and r.owner_bead == "frankengit-root-doctrine-x2mv.4.9"
                for r in rows
            )
        )
        for r in rows:
            self.assertEqual(r.claim_class, "CLAIM-006")

    def test_rejects_inflated_claim_class(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "performance_targets.tsv"
            bad.write_text(
                "# franken-registry-v1\n"
                + "\t".join(pt.REQUIRED_COLUMNS)
                + "\n"
                + "\t".join(
                    [
                        "PERF-001",
                        "clone_latency_ms",
                        "clone",
                        "corpus",
                        "sha1",
                        "linux_x86_64",
                        "cold",
                        "p95",
                        "<= 5000 ms",
                        "CLAIM-001",
                        "git fsck",
                        "frankengit-root-doctrine-x2mv.4.63",
                        "scripts/e2e/suites/benchmark/perf_targets.sh",
                        "specified",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "exceeds benchmark/SLO ceiling"):
                pt.load_performance_targets(bad)

    def test_percentiles_and_aa_noise_math(self) -> None:
        stats = pt.summarize_samples([100, 200, 300, 400, 500])
        self.assertEqual(stats["min"], 100)
        self.assertEqual(stats["p50"], 300)
        self.assertEqual(stats["p95"], 500)
        self.assertEqual(stats["p99"], 500)
        self.assertEqual(stats["max"], 500)
        aa = pt.compute_aa_noise([100, 110, 120], [105, 115, 125])
        self.assertEqual(aa["spread_p50"], 5)

    def test_single_and_compound_threshold_evaluation(self) -> None:
        def make_row(threshold: str, percentile: str = "p95") -> pt.TargetRow:
            return pt.TargetRow(
                row_id="PERF-999",
                metric="test",
                workload="w",
                corpus="c",
                object_format="sha1",
                hardware_class="hw",
                hot_cold_state="warm",
                percentile=percentile,
                threshold=threshold,
                claim_class="CLAIM-006",
                equivalence_oracle="oracle",
                owner_bead="frankengit-root-doctrine-x2mv.4.63",
                owning_suite="scripts/e2e/suites/benchmark/perf_targets.sh",
                status="specified",
            )

        ok, _ = pt.evaluate_threshold(make_row("<= 5000 ms", "p95"), {"p95": 4200}, {})
        self.assertTrue(ok)
        bad, _ = pt.evaluate_threshold(make_row("<= 5000 ms", "p95"), {"p95": 5200}, {})
        self.assertFalse(bad)

        w_row = make_row(">= 12 pushes/min and p99 <= 15000 ms", "p99")
        self.assertTrue(pt.evaluate_threshold(w_row, {"p99": 3000}, {"accepted_pushes_per_min": 40})[0])
        self.assertFalse(pt.evaluate_threshold(w_row, {"p99": 3000}, {"accepted_pushes_per_min": 5})[0])
        self.assertFalse(pt.evaluate_threshold(w_row, {"p99": 20000}, {"accepted_pushes_per_min": 40})[0])

        s_row = make_row("<= 2500 ms index lag and <= 1000 ms query", "p95")
        self.assertTrue(pt.evaluate_threshold(s_row, {"p95": 400}, {"index_freshness_lag_p95_ms": 900})[0])
        self.assertFalse(pt.evaluate_threshold(s_row, {"p95": 400}, {"index_freshness_lag_p95_ms": 3000})[0])


if __name__ == "__main__":
    unittest.main()
