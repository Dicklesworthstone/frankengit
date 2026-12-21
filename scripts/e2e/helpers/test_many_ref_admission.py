#!/usr/bin/env python3
"""Unit tests for scripts/e2e/helpers/many_ref_admission.py (frankengit-p9b5)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

HELPERS_DIR = Path(__file__).resolve().parent
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

import many_ref_admission as mra  # noqa: E402
from stock_transport_capabilities import Git  # noqa: E402


class RefComparisonTests(unittest.TestCase):
    def test_exact_match_including_peeled_tags_passes(self) -> None:
        expected = {
            "refs/heads/main": "a" * 40,
            "refs/tags/annotated-00001": "b" * 40,
            "refs/tags/light-00002": "a" * 40,
        }
        fg_raw = {
            "HEAD": "a" * 40,
            **expected,
            "refs/tags/annotated-00001^{}": "a" * 40,
        }
        oracle_raw = {
            "HEAD": "a" * 40,
            **expected,
            "refs/tags/annotated-00001^{}": "a" * 40,
        }
        cmp = mra.compare_ref_maps(fg_raw, oracle_raw, expected)
        self.assertTrue(cmp["refs_equal"])
        self.assertTrue(cmp["oracle_refs_equal"])
        self.assertTrue(cmp["oracle_peeled_equal"])
        self.assertTrue(cmp["oracle_head_equal"])
        self.assertEqual(cmp["discrepancy"], "")

    def test_mismatched_head_fails_oracle_head_parity(self) -> None:
        expected = {"refs/heads/main": "a" * 40}
        fg_raw = {"HEAD": "b" * 40, "refs/heads/main": "a" * 40}
        oracle_raw = {"HEAD": "a" * 40, "refs/heads/main": "a" * 40}
        cmp = mra.compare_ref_maps(fg_raw, oracle_raw, expected)
        self.assertTrue(cmp["refs_equal"])
        self.assertTrue(cmp["oracle_refs_equal"])
        self.assertFalse(cmp["oracle_head_equal"])
        self.assertIn("head=", str(cmp["discrepancy"]))

    def test_swapped_oids_with_identical_count_fail_both_expected_and_oracle(self) -> None:
        expected = {
            "refs/heads/main": "a" * 40,
            "refs/heads/branch-00001": "b" * 40,
        }
        swapped = {
            "refs/heads/main": "b" * 40,
            "refs/heads/branch-00001": "a" * 40,
        }
        cmp = mra.compare_ref_maps(swapped, expected, expected)
        self.assertFalse(cmp["refs_equal"])
        self.assertFalse(cmp["oracle_refs_equal"])
        self.assertIn("mismatched", str(cmp["discrepancy"]))

    def test_oracle_divergence_fails_even_if_expected_was_forged(self) -> None:
        fg_raw = {"refs/tags/light-00000": "a" * 40, "refs/heads/main": "a" * 40}
        oracle_raw = {"refs/tags/light-00000": "a" * 40}
        cmp = mra.compare_ref_maps(fg_raw, oracle_raw, fg_raw)
        self.assertTrue(cmp["refs_equal"])
        self.assertFalse(cmp["oracle_refs_equal"])
        self.assertIn("refs/heads/main", str(cmp["discrepancy"]))

    def test_missing_peeled_tag_fails_oracle_peeled_parity(self) -> None:
        expected = {"refs/tags/annotated-00001": "b" * 40}
        fg_raw = {"refs/tags/annotated-00001": "b" * 40}
        oracle_raw = {
            "refs/tags/annotated-00001": "b" * 40,
            "refs/tags/annotated-00001^{}": "a" * 40,
        }
        cmp = mra.compare_ref_maps(fg_raw, oracle_raw, expected)
        self.assertTrue(cmp["refs_equal"])
        self.assertTrue(cmp["oracle_refs_equal"])
        self.assertFalse(cmp["oracle_peeled_equal"])
        self.assertIn("annotated-00001^{}", str(cmp["discrepancy"]))


class RefusalAndProcParsingTests(unittest.TestCase):
    def test_expected_command_limit_refusal_matches_rust_wire_diagnostic(self) -> None:
        self.assertEqual(
            mra.expected_command_limit_refusal(4096),
            "fatal: remote error: receive command count exceeded: "
            "observed at least 4097; maximum 4096; "
            "split the push into batches of at most 4096 commands; "
            "this invocation stopped before admission",
        )
        self.assertEqual(
            mra.expected_command_limit_refusal(16384),
            "fatal: remote error: receive command count exceeded: "
            "observed at least 16385; maximum 16384; "
            "split the push into batches of at most 16384 commands; "
            "this invocation stopped before admission",
        )

    def test_parse_proc_stat_handles_spaces_and_parens_in_comm(self) -> None:
        # Field 1=pid, 2=(comm with spaces (parens)), 3=S, 4..13=0, 14=utime=150, 15=stime=50
        stat = "12345 (fg serve (test)) S 1 1 1 0 -1 4194304 0 0 0 0 150 50 0 0 20 0 1 0 100"
        self.assertAlmostEqual(mra.parse_proc_stat_cpu_seconds(stat, 100), 2.0)
        self.assertIsNone(mra.parse_proc_stat_cpu_seconds(stat, 0))
        self.assertIsNone(mra.parse_proc_stat_cpu_seconds("malformed", 100))

    def test_parse_proc_status_vmhwm_kib(self) -> None:
        status = "Name:\tfg\nVmPeak:\t  123456 kB\nVmHWM:\t   98764 kB\nVmRSS:\t   50000 kB\n"
        self.assertEqual(mra.parse_proc_status_vmhwm_kib(status), 98764)
        self.assertIsNone(mra.parse_proc_status_vmhwm_kib("Name:\tfg\nVmRSS:\t10 kB\n"))

    def test_summarize_aa_control_groups_repeats(self) -> None:
        rows = [
            {
                "format": "sha1",
                "commands": 64,
                "operation": "atomic",
                "transport": "git",
                "ok": True,
                "seconds": 0.12,
                "fg_cpu_seconds": 0.05,
                "fg_max_rss_kib": 40000,
            },
            {
                "format": "sha1",
                "commands": 64,
                "operation": "atomic",
                "transport": "git",
                "ok": True,
                "seconds": 0.11,
                "fg_cpu_seconds": 0.04,
                "fg_max_rss_kib": 40100,
            },
        ]
        summary = mra.summarize_aa_control(rows)
        self.assertEqual(len(summary), 1)
        self.assertTrue(summary[0]["all_ok"])
        self.assertEqual(summary[0]["seconds"], [0.12, 0.11])
        self.assertEqual(summary[0]["fg_cpu_seconds"], [0.05, 0.04])
        self.assertEqual(summary[0]["fg_max_rss_kib"], [40000, 40100])

    def test_non_atomic_default_tracks_the_selected_limit(self) -> None:
        required = ["--fg", "fg", "--summary", "report.json"]
        for args, expected in (([], 16384), (["--non-atomic-limit", "100"], 100),
                               (["--non-atomic-twin-count", "64"], 64)):
            with self.subTest(args=args):
                options = mra.parse_options(required + args)
                self.assertEqual(options.non_atomic_twin_count, expected)

    def test_boundary_pair_rejects_changed_refs_and_missing_extra_command(self) -> None:
        common = {"refs/heads/main": "a" * 40}
        over = {**common, "refs/tags/v1": "b" * 40}
        mra.check_boundary_refs(common, over, 1, 1)
        for wrong in (common, {**over, "refs/heads/main": "b" * 40},
                      {**over, "refs/tags/v2": "c" * 40}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "boundary"):
                mra.check_boundary_refs(common, wrong, 1, 1)

    def test_validate_options_bounds_and_permitted_twins(self) -> None:
        self.assertIsNone(
            mra.validate_options(
                [64, 256, 1024, 4096],
                ["sha1", "sha256"],
                ["git", "http", "ssh"],
                ["import", "atomic", "mirror", "tags", "atomic-bound", "non-atomic-over-bound"],
                500,
                4096,
                16384,
                64,
                2,
                600,
            )
        )
        self.assertIsNotNone(
            mra.validate_options([4097], ["sha1"], ["git"], ["atomic"], 500, 4096, 16384, 64, 1, 600)
        )
        self.assertIsNotNone(
            mra.validate_options([64], ["sha1"], ["git"], ["unknown"], 500, 4096, 16384, 64, 1, 600)
        )
        self.assertIsNotNone(
            mra.validate_options([64], ["sha1"], ["git"], ["atomic"], 500, 4096, 16384, 16385, 1, 600)
        )


class OracleDaemonLiveTests(unittest.TestCase):
    def test_tags_corpus_and_oracle_daemon_push_only_tags_in_sha1_and_sha256(self) -> None:
        oracle_root = os.environ.get("FGIT_ORACLE_ROOT")
        git_bin = None
        exec_path = None
        if oracle_root:
            pinned = Path(oracle_root) / "installs" / "git-2.54.0"
            if (pinned / "bin" / "git").is_file():
                git_bin = str(pinned / "bin")
                exec_path = str(pinned / "libexec" / "git-core")
        with tempfile.TemporaryDirectory(prefix="fg-mra-unit-") as tmp:
            root = Path(tmp)
            git = Git(root / "git-home", git_bin, exec_path)
            for fmt in ("sha1", "sha256"):
                src, expected_tags = mra.corpus_tags(git, root, fmt, 10)
                self.assertEqual(len(expected_tags), 10)
                oracle_raw = mra.oracle_ls_remote(git, root, f"u-{fmt}", fmt, src, "tags")
                norm = mra.strip_head_and_peeled(oracle_raw)
                peeled = mra.peeled_tags(oracle_raw)
                self.assertEqual(norm, expected_tags)
                self.assertNotIn("refs/heads/main", norm)
                self.assertEqual(len(peeled), 5)


if __name__ == "__main__":
    unittest.main()
