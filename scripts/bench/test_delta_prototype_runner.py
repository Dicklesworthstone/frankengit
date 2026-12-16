"""Storage evidence checks on the original ADR-0004 measurements."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import amplification_ladder as al
import delta_prototype_runner as runner


class DeltaRunnerTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(__file__).resolve().parents[2]
        self.raw = self.repo / "docs/evidence/delta-storage-prototype-2026-12-10.ndjson"
        self.data = al.read_samples(self.raw)
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.path = Path(self.work.name) / "result.ndjson"

    def summarize(self, rows):
        self.path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return runner.summarize_ndjson(self.path)

    def test_historical_corpus_and_sampled_reconstruction_tails(self):
        report = runner.summarize_ndjson(self.raw)
        self.assertEqual(report["total_rows"], 108)
        self.assertEqual(len(report["candidates"]), 9)
        self.assertTrue(all(c["repos"] == 12 for c in report["candidates"]))
        selected, = [c for c in report["candidates"]
                     if c["params"] == "depth=50,window=10,compression=fgit-deflate"]
        self.assertEqual(round(selected["median_a_obj_all"], 2), 1.48)
        self.assertEqual(len(selected["median_a_obj_by_class"]), 4)
        self.assertTrue(any(r["cold_timed_objects"] < r["verified_objects"] for r in self.data))

    def test_duplicate_or_clipped_population_cannot_move_a_median(self):
        for rows in ([], self.data[:-1], self.data + self.data[:1], self.data[:-1] + self.data[:1]):
            with self.subTest(count=len(rows)), self.assertRaises(al.LadderError):
                self.summarize(rows)

    def test_requires_the_exact_corpus_and_complete_native_receipts(self):
        original = self.data[0]
        for key, value in {
            "commit": "f" * 40, "corpus_class": "binary_heavy", "params": "unrecognized",
            "sha": "a" * 40, "objects": True, "oid_mismatches": 1, "outcome": "fail",
            "verified_objects": original["objects"] - 1, "expanded_bytes": 3, "packed_bytes": 4,
            "stored_bytes": 5, "a_obj": 0, "a_obj_ppm": 1, "direct_delta_reuse_pct": 1.0,
            "aa_passes": 1, "aa_bytes_exact": False, "aa_encode_ms_samples": [],
            "aa_reconstruct_p99_ms_samples": [0, float("nan")], "reconstruct_ms_p99": -1,
        }.items():
            with self.subTest(key=key), self.assertRaises(al.LadderError):
                self.summarize([dict(original, **{key: value}), *self.data[1:]])

    def test_partial_progress_is_not_a_completed_selection(self):
        group = [dict(r, source_kind="git-mirror", source_sha256="1" * 64, pack_sha256="2" * 64,
                      bench_sha256="3" * 64, git_provenance={"pin": "git-2.54.0"}, git_version="git version 2.54.0",
                      driver_sha=r["sha"], threads=2, host="unit") for r in self.data[:9]]
        for complete in (False, True):
            al.write_snapshot(self.path, group, "a" * 32, 2, complete=complete)
            with self.assertRaises(al.LadderError):
                runner.summarize_ndjson(self.path)
        al.write_snapshot(self.path, group, "a" * 32, 1, complete=True)
        self.assertEqual(runner.summarize_ndjson(self.path)["run_id"], "a" * 32)
        complete_rows = al.read_samples(self.path)
        for field in ("run_id", "bench_sha256", "pack_sha256", "source_sha256", "git_provenance"):
            with self.subTest(field=field), self.assertRaises(al.LadderError):
                self.summarize([dict(complete_rows[0], **{field: "c" * 64}), *complete_rows[1:]])

    def test_root_requires_verified_tip_graph_counts_and_apparent_bytes(self):
        r = self.data[0]
        audit = dict(tip=r["commit"], objects_verified=r["objects"], payload_bytes_verified=r["expanded_bytes"],
                     object_graph_verified=True, snapshot_token="alg:2:" + "a" * 64,
                     selected_closure_root="alg:2:" + "b" * 64)
        root = dict(r, source_kind="fg-root", pack_sha256="1" * 64, source_sha256="2" * 64, fg_sha256="3" * 64,
                    source_audit=audit, live_object_bytes=1000, live_total_bytes=1300)
        self.assertEqual(runner.source_summary([root])["live_total_bytes"], 1300)
        for key, value in (("tip", "0" * 40), ("objects_verified", 0), ("payload_bytes_verified", 0),
                           ("object_graph_verified", False), ("snapshot_token", "missing")):
            with self.subTest(key=key), self.assertRaises(al.LadderError):
                runner.source_summary([dict(root, source_audit=dict(audit, **{key: value}))])
        with self.assertRaises(al.LadderError):
            runner.source_summary([dict(root, live_total_bytes=1)])

    def test_byte_digest_and_read_only_paths(self):
        self.path.write_bytes(b"abc")
        before = runner.recursive_digest(self.path.parent)
        self.path.write_bytes(b"def")
        self.assertNotEqual(before, runner.recursive_digest(self.path.parent))
        (self.path.parent / "alias").symlink_to(self.path)
        with self.assertRaises(al.LadderError):
            runner.recursive_digest(self.path.parent)
        for child in ("repo.bare/log", "repo.git/log", "repo.stats.json", ".fg-prepare-tmp/out"):
            with self.subTest(child=child), self.assertRaises(al.LadderError):
                al.check_output(self.path.parent / child, self.path.parent)
        row = al.load_manifest(runner.DEFAULT_LADDER_TSV)[0]
        with self.assertRaises(al.LadderError):
            al.existing_roots([f"{row.repo}={self.path.parent}"], [row], [self.path])

    def test_preflight_rejects_typos_custom_git_and_overlapping_outputs(self):
        base = [sys.executable, "-B", str(Path(runner.__file__)), "run",
                "--bench-bin", sys.executable, "--mirror-root", self.work.name]
        self.path.write_text("previous result\n")
        for args in (["--repos", "thiserror,no-such-corpus"], ["--git", sys.executable],
                     ["--summary", str(self.path)], ["--aa-passes", "1"]):
            p = subprocess.run([*base, "--output", str(self.path), *args],
                               capture_output=True, text=True, timeout=15)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn("arguments are required", p.stderr)
            self.assertEqual(self.path.read_text(), "previous result\n")


if __name__ == "__main__":
    unittest.main()
