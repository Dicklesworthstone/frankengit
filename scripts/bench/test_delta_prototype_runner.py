"""Storage evidence checks on the original ADR-0004 measurements."""

import json
import os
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

    def mirror_group(self, start=0):
        identity = dict(pin="git-2.54.0", commit="94f057755b7941b321fd11fec1b2e3ca5313a4e0",
                        source_sha256="f689162364c10de79ef89aa8dbf48731eb057e34edbbd20aca510ce0154681a3",
                        build_flags="unit", receipt_sha256="4" * 64, git_sha256="5" * 64)
        identity.update({"git-http-backend_sha256": "6" * 64, "git-remote-http_sha256": "7" * 64})
        return [dict(r, source_kind="git-mirror", source_sha256="1" * 64, pack_sha256="2" * 64,
                     bench_sha256="3" * 64, git_provenance=identity, git_version="git version 2.54.0",
                     driver_sha=r["sha"], dirty=False, threads=2, host="unit") for r in self.data[start:start + 9]]

    def test_partial_progress_is_not_a_completed_selection(self):
        group = self.mirror_group()
        for complete in (False, True):
            al.write_snapshot(self.path, group, "a" * 32, 2, complete=complete)
            with self.assertRaises(al.LadderError):
                runner.summarize_ndjson(self.path)
        al.write_snapshot(self.path, group, "a" * 32, 1, complete=True)
        self.assertEqual(runner.summarize_ndjson(self.path)["run_id"], "a" * 32)
        complete_rows = al.read_samples(self.path)
        for field in ("run_id", "bench_sha256", "pack_sha256", "source_sha256", "git_provenance", "dirty"):
            with self.subTest(field=field), self.assertRaises(al.LadderError):
                self.summarize([dict(complete_rows[0], **{field: "c" * 64}), *complete_rows[1:]])

    def test_recount_keeps_build_identity_and_rejects_stripped_or_inconsistent_receipts(self):
        group = self.mirror_group()
        with self.assertRaises(al.LadderError):
            self.summarize(group)
        al.write_snapshot(self.path, group, "a" * 32, 1, complete=True)
        rows = al.read_samples(self.path)
        report = runner.summarize_ndjson(self.path)
        for key in ("bench_sha256", "git_provenance", "git_version", "driver_sha", "dirty", "host", "threads"):
            self.assertEqual(report[key], rows[0][key])
        with self.assertRaises(al.LadderError):
            self.summarize([dict(rows[0], dirty=True), *rows[1:]])
        identity = rows[0]["git_provenance"]
        for change in (dict(bench_sha256="unknown"), dict(threads=True), dict(dirty=0),
                       dict(git_version="git version 2.46.4"), dict(driver_sha="unknown"),
                       dict(git_provenance=dict(identity, source_sha256="0" * 64)),
                       dict(git_provenance=dict(identity, commit="0" * 40)),
                       dict(git_provenance=dict(identity, git_sha256="")),
                       dict(git_provenance={k: v for k, v in identity.items() if k != "git-http-backend_sha256"})):
            with self.subTest(change=change), self.assertRaises(al.LadderError):
                self.summarize([dict(r, **change) for r in rows])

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

    def paired_inputs(self, start=0):
        mirror = self.mirror_group(start)
        row = mirror[0]
        receipt = dict(tip=row["commit"], object_graph_verified=True, objects_verified=row["objects"],
                       payload_bytes_verified=row["expanded_bytes"], snapshot_token="alg:2:" + "a" * 64,
                       selected_closure_root="alg:2:" + "b" * 64)
        root = [dict(r, source_kind="fg-root", source_sha256="e" * 64, fg_sha256="f" * 64,
                     live_object_bytes=row["stored_bytes"], live_total_bytes=row["stored_bytes"] + 123,
                     source_audit=receipt) for r in mirror]
        other = self.path.with_name(f"mirror-{start}.ndjson")
        al.write_snapshot(other, mirror, f"{start:032x}", 1, complete=True)
        return root, other

    def test_pairing_compares_candidates_by_key_and_reports_size_and_reuse_drift(self):
        root, other = self.paired_inputs()

        def grow(row):
            stored = row["stored_bytes"] + 1
            ppm = stored * 1_000_000 // row["packed_bytes"]
            row.update(stored_bytes=stored, index_and_envelope_bytes=row["index_and_envelope_bytes"] + 1,
                       a_obj_ppm=ppm, a_obj=ppm / 1_000_000)

        grow(root[0])  # A different whole-object envelope is expected for a real import.
        for row in root:
            row["live_object_bytes"] += 1
        al.write_snapshot(self.path, root[::-1], "a" * 32, 1, complete=True)
        result = runner.compare_sources([self.path], [other])
        self.assertEqual(result["comparisons"], 8)
        self.assertEqual(result["mismatches"], [])
        source = result["sources"][root[0]["repo"]]
        self.assertEqual(source["root_baseline_bytes"] - source["mirror_baseline_bytes"], 1)
        self.assertEqual(source["live_total_bytes"], root[0]["live_total_bytes"])
        grow(root[1])
        delta = root[2]
        reuse = delta["direct_delta_reusable_entries"] - 1
        ppm = reuse * 1_000_000 // delta["objects"]
        delta.update(direct_delta_reusable_entries=reuse, new_delta_needed_entries=delta["objects"] - reuse,
                     direct_delta_reuse_ppm=ppm, direct_delta_reuse_pct=(ppm // 100) / 100)
        al.write_snapshot(self.path, root, "a" * 32, 1, complete=True)
        cmd = [sys.executable, "-B", runner.__file__, "compare-sources", "--roots", self.path, "--mirrors", other]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 3, result.stderr)
        changes = {m["params"]: m["differences"] for m in json.loads(result.stdout)["mismatches"]}
        self.assertEqual(set(changes), {root[1]["params"], root[2]["params"]})
        self.assertEqual(changes[root[1]["params"]]["stored_bytes"]["root"], root[1]["stored_bytes"])
        self.assertEqual(changes[root[2]["params"]]["direct_delta_reusable_entries"]["mirror"], reuse + 1)

    def test_pairing_refuses_incomparable_or_incomplete_runs(self):
        root, other = self.paired_inputs()
        al.write_snapshot(self.path, root, "a" * 32, 1, complete=True)
        for roots, mirrors in (([self.path], [self.raw]), ([other], [self.path]), ([self.path], []),
                               ([self.path, self.path], [other]), ([self.path], [other, other])):
            with self.subTest(roots=roots, mirrors=mirrors), self.assertRaises(al.LadderError):
                runner.compare_sources(roots, mirrors)
        for key, value in (("pack_sha256", "8" * 64), ("bench_sha256", "4" * 64), ("host", "other"),
                           ("driver_sha", "7" * 40), ("sha", "other"), ("dirty", True), ("threads", 3)):
            al.write_snapshot(self.path, [dict(r, **{key: value}) for r in root], "a" * 32, 1, complete=True)
            with self.subTest(field=key), self.assertRaises(al.LadderError):
                runner.compare_sources([self.path], [other])
        for run_id, complete in (("0" * 32, True), ("a" * 32, False)):
            al.write_snapshot(self.path, root, run_id, 1, complete=complete)
            with self.assertRaises(al.LadderError):
                runner.compare_sources([self.path], [other])
        for idx, change in ((1, dict(chain_depth_max=True)), (5, dict(unique_blocks=None)),
                            (8, dict(total_chunk_refs=0)), (0, dict(live_total_bytes=1.5)),
                            (4, dict(source_audit=dict(root[4]["source_audit"], object_graph_verified=1)))):
            bad = root.copy()
            bad[idx] = dict(root[idx], **change)
            al.write_snapshot(self.path, bad, "a" * 32, 1, complete=True)
            with self.subTest(change=change), self.assertRaises(al.LadderError):
                runner.compare_sources([self.path], [other])

    def test_pairing_matches_disjoint_partitions_and_rejects_overlap(self):
        first, one = self.paired_inputs()
        second, two = self.paired_inputs(9)
        al.write_snapshot(self.path, first + second, "a" * 32, 2, complete=True)
        joined = runner.compare_sources([self.path], [two, one])
        self.assertEqual(joined["comparisons"], 16)
        self.assertEqual(joined, runner.compare_sources([self.path], [one, two]))
        with self.assertRaisesRegex(al.LadderError, "unpaired"):
            runner.compare_sources([self.path], [one])
        extra = self.path.with_name("extra.ndjson")
        al.write_snapshot(extra, first, "e" * 32, 1, complete=True)
        with self.assertRaisesRegex(al.LadderError, "expected one"):
            runner.compare_sources([self.path, extra], [one, two])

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

    @unittest.skipUnless(os.getenv("FG_BIN") and os.getenv("FG_BENCH_BIN"), "requires native fg and fgit-benchmark")
    def test_native_comparison_pins_the_corpus_even_when_main_does_not_move(self):
        work = self.path.parent
        oracle, version = al.offline_oracle(self.repo, work)
        source = oracle.work / "tiny"
        source.mkdir()
        git = oracle.file_command(source, readonly=False)

        def command(*args):
            return subprocess.check_output([*git, *args], text=True, timeout=30).strip()

        command("init", "-q", "-b", "main")
        for i in range(2):
            (source / "journal").write_text("entry\n" * 1000 + str(i))
            command("add", "journal")
            command("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", str(i))
        tip = command("rev-parse", "HEAD")
        row = al.ManifestRow("tiny", "agent_driven_small_write", "agent_written", tip, "https://example.invalid/tiny", "")
        manifest = work / "test.tsv"
        manifest.write_text("\t".join(al.MANIFEST_COLUMNS) + "\n"
                            + f"tiny\t{row.corpus_class}\t{row.history_kind}\t{tip}\t{row.source_url}\t\n")
        cache = work / "prepared"
        bare, _, stats = al.prepared_source(oracle, version, row, cache, oracle.work, cache)
        root = work / "storage"
        fg = Path(os.environ["FG_BIN"])
        self.assertIsNone(al.import_for_measurement(row, fg, bare, root, 120, 512))
        before = runner.recursive_digest(root)
        cmd = [sys.executable, "-B", str(Path(runner.__file__)), "run", "--manifest", manifest,
               "--mirror-root", cache, "--output", self.path, "--bench-bin", os.environ["FG_BENCH_BIN"],
               "--fg-bin", fg, "--existing-root", f"tiny={root}", "--threads", "2", "--aa-passes", "2"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary, runner.summarize_ndjson(self.path, manifest))
        self.assertEqual(summary["total_rows"], 9)
        self.assertEqual(summary["git_provenance"], oracle.identity)
        self.assertEqual(summary["bench_sha256"], al.digest(Path(os.environ["FG_BENCH_BIN"])))
        self.assertEqual(summary["sources"]["tiny"]["source_audit"]["objects_verified"], stats["objects"])
        mirror_path = work / "mirror.ndjson"
        mirror = cmd[:cmd.index("--fg-bin")] + ["--threads", "2"]
        mirror[mirror.index("--output") + 1] = mirror_path
        result = subprocess.run(mirror, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        comparison = runner.compare_sources([self.path], [mirror_path], manifest)
        self.assertEqual(comparison["comparisons"], 8)
        self.assertEqual(comparison["mismatches"], [])
        self.assertEqual(comparison["sources"]["tiny"]["pack_sha256"], stats["pack_sha256"])
        completed = self.path.read_bytes()
        writable = oracle.file_command(bare, readonly=False)
        subprocess.run([*writable, "hash-object", "-w", "--stdin"], input=b"unreachable", check=True,
                       stdout=subprocess.PIPE, timeout=30)
        self.assertEqual(subprocess.check_output([*writable, "rev-parse", "refs/heads/main"],
                                                 text=True, timeout=30).strip(), tip)
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 1)
        self.assertIn("object set differs from pinned closure", result.stderr)
        self.assertEqual(self.path.read_bytes(), completed)
        self.assertEqual(runner.recursive_digest(root), before)


if __name__ == "__main__":
    unittest.main()
