#!/usr/bin/env python3
"""Unit and real-fg integration tests for scripts/bench/amplification_ladder.py (frankengit-epic-zy8q.49)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import amplification_ladder as al


class AmplificationLadderUnitTests(unittest.TestCase):
    def test_classifier_accepts_every_known_storage_path(self) -> None:
        expected = {
            "objects/abcd/0001/1234": "objects",
            "segments/abcd/deadbeef.seg": "objects",
            "compacted/abcd/segments/deadbeef.seg": "objects",
            "object-publication-v1.lock": "objects",
            "manifests/seg-001": "objects",
            "retention/roots/r1": "objects",
            "authority.fsqlite": "authority_db",
            "authority.fsqlite-wal": "authority_db",
            "authority.fsqlite-shm": "authority_db",
            "authority.fsqlite-journal": "authority_db",
            "authority.fsqlite-wal-cert": "authority_db",
            "authority.fsqlite-wal-cert-head": "authority_db",
            "authority.fsqlite-fsqlite-ns-gate": "authority_db",
            "authority.fsqlite-fsqlite-ns-use": "authority_db",
            "authority.fsqlite.fsqlite-migration-state": "authority_db",
            "derived-index-store/.build.lock": "derived_index",
            "derived-index-store/bodies/04/abc.fgitidx": "derived_index",
            "derived-index-generations/graph-001.fggraph1": "derived_index",
            "received-pack-cache/pack.bin": "received_pack_cache",
            "staging/tmp-1": "staging",
            "staging-owner-v1.lock": "staging",
            "maintenance/scrub.log": "maintenance",
            ".restore-intent": "maintenance",
            ".restore-lock": "maintenance",
        }
        for rel, component in expected.items():
            self.assertEqual(al.classify_storage_path(rel), component, rel)

    def test_restore_files_require_exact_names_and_regular_files(self) -> None:
        for name in (".restore-intent.tmp", ".restore-lock-old", ".restore-unknown"):
            with self.subTest(name=name), self.assertRaises(al.UnknownStoragePathError):
                al.classify_storage_path(name)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".restore-lock").mkdir()
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(root)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.mkfifo(root / ".restore-intent")
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(root)

    def test_linked_directories_cannot_hide_storage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "node"
            (root / "objects").mkdir(parents=True)
            alias = Path(td) / "alias"
            alias.symlink_to(root, target_is_directory=True)
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(alias)
            (root / "maintenance").symlink_to(root / "objects", target_is_directory=True)
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(root)

    def test_planted_unknown_path_fails_next_to_clean_twin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-amp-unit-") as td:
            root = Path(td)
            (root / "objects" / "ns").mkdir(parents=True)
            (root / "objects" / "ns" / "obj1").write_bytes(b"x" * 200)
            (root / "authority.fsqlite").write_bytes(b"a" * 4096)
            (root / "derived-index-store" / "bodies").mkdir(parents=True)
            (root / "derived-index-store" / "bodies" / "idx.fgitidx").write_bytes(b"i" * 512)

            # Clean tree passes with exact component counts.
            clean = al.measure_storage_root(root)
            self.assertEqual(clean["objects"].apparent_bytes, 200)
            self.assertEqual(clean["authority_db"].apparent_bytes, 4096)
            self.assertEqual(clean["derived_index"].apparent_bytes, 512)

            # Planted unknown root file fails closed.
            rogue_file = root / "hidden-state.db"
            rogue_file.write_bytes(b"secret")
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(root)
            rogue_file.unlink()

            # Planted unknown top-level directory fails closed even if empty.
            rogue_dir = root / "untracked-cache"
            rogue_dir.mkdir()
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(root)
            rogue_dir.rmdir()

            # Removing the planted entries restores the passing clean twin.
            self.assertEqual(al.measure_storage_root(root)["objects"].apparent_bytes, 200)

    def test_amplification_arithmetic_with_and_without_index(self) -> None:
        comps = {c: al.ComponentBytes() for c in al.STORAGE_COMPONENTS}
        comps["objects"] = al.ComponentBytes(apparent_bytes=5000, allocated_bytes=8192, file_count=10)
        comps["authority_db"] = al.ComponentBytes(apparent_bytes=1000, allocated_bytes=4096, file_count=1)
        comps["derived_index"] = al.ComponentBytes(apparent_bytes=2000, allocated_bytes=4096, file_count=2)
        ratios = al.compute_amplification(comps, packed_bytes=1000)
        self.assertEqual(ratios["a_obj"], 5.0)
        self.assertEqual(ratios["a_total_without_index"], 6.0)
        self.assertEqual(ratios["a_total_with_index"], 8.0)
        self.assertEqual(ratios["total_apparent_without_index"], 6000)
        self.assertEqual(ratios["total_apparent_with_index"], 8000)

    def test_cat_file_and_verify_pack_histogram_parsers(self) -> None:
        # True reconstructed object sizes come from cat-file --batch-check, NOT verify-pack -v
        # (where delta objects report their raw delta instruction size, e.g. 42 bytes instead of 80000).
        cat_sample = "\n".join(
            [
                "a" * 40 + " commit 220",
                "b" * 40 + " tree 120",
                "c" * 40 + " blob 500",
                "d" * 40 + " blob 2000",
                "e" * 40 + " blob 80000",
            ]
        )
        vpack_sample = "\n".join(
            [
                "a" * 40 + " commit 220 150 12",
                "b" * 40 + " tree   120  90 162",
                "c" * 40 + " blob   500 200 252",
                "d" * 40 + " blob    35  28 452 1 " + "c" * 40,
                "e" * 40 + " blob    42  31 552 7 " + "d" * 40,
                "non delta: 3 objects",
                "chain length = 1: 1 object",
                "pack-123.pack: ok",
            ]
        )
        size_stats = al.parse_cat_file_batch_check(cat_sample)
        depth_stats = al.parse_verify_pack_delta_depths(vpack_sample)
        self.assertEqual(size_stats["objects"], 5)
        self.assertEqual(depth_stats["objects"], 5)
        self.assertEqual(size_stats["expanded_bytes"], 220 + 120 + 500 + 2000 + 80000)
        self.assertEqual(depth_stats["delta_objects"], 2)
        self.assertEqual(depth_stats["max_delta_depth"], 7)
        self.assertEqual(depth_stats["delta_depth_histogram"]["0"], 3)
        self.assertEqual(depth_stats["delta_depth_histogram"]["1"], 1)
        self.assertEqual(depth_stats["delta_depth_histogram"]["6..10"], 1)
        self.assertEqual(size_stats["object_size_histogram"]["65..256"], 2)
        self.assertEqual(size_stats["object_size_histogram"]["257..1024"], 1)
        self.assertEqual(size_stats["object_size_histogram"]["1025..4096"], 1)
        self.assertEqual(size_stats["object_size_histogram"]["65537..262144"], 1)

    def test_checked_in_manifest_covers_all_four_classes_and_required_repos(self) -> None:
        manifest = Path(__file__).resolve().parent / "amplification_ladder.tsv"
        rows = al.load_manifest(manifest)
        self.assertGreaterEqual(len(rows), 10)
        classes = {r.corpus_class for r in rows}
        self.assertEqual(classes, set(al.CORPUS_CLASSES))
        names = {r.repo for r in rows}
        self.assertIn("frankengit", names)
        self.assertIn("asupersync", names)
        histories = {r.history_kind for r in rows}
        self.assertEqual(histories, {"agent_written", "conventional"})

    def test_real_fg_tiny_repo_measurement_aa_and_over_profile_refusal(self) -> None:
        fg_bin_env = os.environ.get("FG_BIN")
        if not fg_bin_env or not Path(fg_bin_env).is_file():
            self.skipTest("FG_BIN not set; skipping real-fg integration test")
        fg_bin = Path(fg_bin_env)
        with tempfile.TemporaryDirectory(prefix="fg-amp-int-") as td:
            tdp = Path(td)
            mirror_root = tdp / "mirrors"
            src = mirror_root / "tiny-delta"
            src.mkdir(parents=True)
            env = {
                "GIT_AUTHOR_NAME": "Amp Test",
                "GIT_AUTHOR_EMAIL": "amp@example.invalid",
                "GIT_COMMITTER_NAME": "Amp Test",
                "GIT_COMMITTER_EMAIL": "amp@example.invalid",
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            }
            subprocess.run(["git", "init", "-b", "main", str(src)], check=True, env=env, stdout=subprocess.DEVNULL)
            base_payload = ("frankengit delta line\n" * 8000)  # ~176 KiB per commit
            for i in range(8):
                (src / "journal.jsonl").write_text(base_payload + f"entry-{i}\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(src), "add", "journal.jsonl"], check=True, env=env)
                subprocess.run(
                    ["git", "-C", str(src), "commit", "-q", "-m", f"tick {i}"],
                    check=True,
                    env=env,
                )
            tip = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"], text=True, env=env).strip()
            row = al.ManifestRow(
                repo="tiny-delta",
                corpus_class="agent_driven_small_write",
                history_kind="agent_written",
                pinned_commit=tip,
                source_url="https://example.invalid/tiny-delta",
                notes="synthetic integration fixture",
            )
            # Run A and Run B must produce exact same objects apparent bytes (A-A control).
            out_a = tdp / "run_a.ndjson"
            out_b = tdp / "run_b.ndjson"
            rec_a = al.measure_manifest_row(
                row,
                fg_bin=fg_bin,
                fg_sha="testsha",
                git_bin="git",
                git_version="git test",
                oracle_pin_matched=False,
                host_desc="test-host",
                work_dir=tdp / "work-a",
                local_mirror_dir=mirror_root,
                mirror_cache_dir=tdp / "cache",
                existing_root=None,
                max_expanded_mib=64,
                import_timeout_secs=120,
                skip_index=False,
            )
            rec_b = al.measure_manifest_row(
                row,
                fg_bin=fg_bin,
                fg_sha="testsha",
                git_bin="git",
                git_version="git test",
                oracle_pin_matched=False,
                host_desc="test-host",
                work_dir=tdp / "work-b",
                local_mirror_dir=mirror_root,
                mirror_cache_dir=tdp / "cache",
                existing_root=None,
                max_expanded_mib=64,
                import_timeout_secs=120,
                skip_index=False,
            )
            self.assertEqual(rec_a["mode"], "measured")
            self.assertEqual(rec_a["outcome"], "pass")
            # Every SHA-1 FGOB file in FrankenGit is payload + exact 187-byte envelope framing.
            expected_exact_objects_bytes = rec_a["expanded_bytes"] + (
                rec_a["objects"] * al.PREDICTED_FGOB_ENVELOPE_BYTES_PER_OBJECT
            )
            self.assertEqual(
                rec_a["components"]["objects"]["apparent_bytes"],
                expected_exact_objects_bytes,
            )
            self.assertGreater(rec_a["a_obj"], 1.0)
            self.assertGreater(rec_a["a_total_with_index"], rec_a["a_total_without_index"])
            out_a.write_text(json.dumps(rec_a) + "\n", encoding="utf-8")
            out_b.write_text(json.dumps(rec_b) + "\n", encoding="utf-8")
            aa = al.compare_aa_runs(out_a, out_b)
            self.assertTrue(aa["objects_exact_match"])
            self.assertTrue(aa["packed_exact_match"])

            # Over-profile refusal test (max_expanded_mib=1 MiB against ~1.4 MiB expanded repo):
            # must record typed refusal cause and mode="predicted".
            rec_refused = al.measure_manifest_row(
                row,
                fg_bin=fg_bin,
                fg_sha="testsha",
                git_bin="git",
                git_version="git test",
                oracle_pin_matched=False,
                host_desc="test-host",
                work_dir=tdp / "work-refused",
                local_mirror_dir=mirror_root,
                mirror_cache_dir=tdp / "cache",
                existing_root=None,
                max_expanded_mib=1,
                import_timeout_secs=120,
                skip_index=False,
            )
            self.assertEqual(rec_refused["mode"], "predicted")
            self.assertEqual(rec_refused["outcome"], "refused")
            self.assertTrue(rec_refused["refusal_cause"])
            self.assertGreater(rec_refused["a_obj"], 1.0)

    def test_compare_aa_rejects_index_outcome_mismatch_and_accepts_refused_pair(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-amp-aa-") as td:
            tdp = Path(td)
            base_row = {
                "repo": "sample",
                "fg_sha": "abc123",
                "mode": "measured",
                "outcome": "pass",
                "index_outcome": "refused",
                "index_refusal_cause": 'SourceIndex(Lexical(Limit("segment bytes")))',
                "packed_bytes": 1000,
                "components": {
                    c: {"apparent_bytes": 5000 if c == "objects" else 100, "allocated_bytes": 4096, "file_count": 1}
                    for c in al.STORAGE_COMPONENTS
                },
            }
            p_a = tdp / "a.ndjson"
            p_b = tdp / "b.ndjson"
            p_c = tdp / "c.ndjson"
            p_a.write_text(json.dumps(base_row) + "\n", encoding="utf-8")
            p_b.write_text(json.dumps(base_row) + "\n", encoding="utf-8")
            mismatched = dict(base_row, index_outcome="pass")
            p_c.write_text(json.dumps(mismatched) + "\n", encoding="utf-8")

            report = al.compare_aa_runs(p_a, p_b)
            self.assertTrue(report["objects_exact_match"])
            self.assertEqual(report["max_non_object_diff_pct"], 0.0)
            with self.assertRaises(al.LadderError):
                al.compare_aa_runs(p_a, p_c)


if __name__ == "__main__":
    unittest.main()
