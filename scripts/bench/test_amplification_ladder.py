#!/usr/bin/env python3
"""Unit and real-fg integration tests for scripts/bench/amplification_ladder.py (frankengit-epic-zy8q.49)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
            "authority.fsqlite-wal-fec": "authority_db",
            "authority.fsqlite-wal-fec.lock": "authority_db",
            "authority.fsqlite-lock-shared": "authority_db",
            "authority.fsqlite-lock-reserved": "authority_db",
            "authority.fsqlite-lock-pending": "authority_db",
            "authority.fsqlite-shm-guard.lock": "authority_db",
            "authority.fsqlite-write-gate.lock": "authority_db",
            "authority.fsqlite-write-queue.lock": "authority_db",
            "authority.fsqlite.fsqlite-shm": "authority_db",
            "authority.fsqlite-fsqlite-ns-gate": "authority_db",
            "authority.fsqlite-fsqlite-ns-use": "authority_db",
            "authority.fsqlite.fsqlite-migration-state": "authority_db",
            "derived-index-store/.build.lock": "derived_index",
            "derived-index-store/bodies/04/abc.fgitidx": "derived_index",
            "derived-index-generations/graph-001.fggraph1": "derived_index",
            "projections/forge_read_model.fsqlite": "derived_index",
            "projections/inbox/inbox.fsqlite": "derived_index",
            "received-pack-cache/pack.bin": "received_pack_cache",
            "staging/tmp-1": "staging",
            "staging-owner-v1.lock": "staging",
            "maintenance/scrub.log": "maintenance",
            ".restore-intent": "maintenance",
            ".restore-lock": "maintenance",
            "storage-features.v1": "maintenance",
            ".storage-features.lock": "maintenance",
        }
        for rel, component in expected.items():
            self.assertEqual(al.classify_storage_path(rel), component, rel)

    def test_native_authority_companions_are_counted_by_exact_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in al.AUTHORITY_EXACT_ROOT_FILES:
                (root / name).write_bytes(b"data")
            authority = al.measure_storage_root(root)["authority_db"]
            self.assertEqual((authority.file_count, authority.apparent_bytes), (18, 72))
            (root / "authority.fsqlite-wal-fec.tmp").touch()
            with self.assertRaises(al.UnknownStoragePathError):
                al.measure_storage_root(root)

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

    def test_storage_feature_files_require_exact_names_and_regular_files(self) -> None:
        for name in ("storage-features.v2", "storage-features.v1.tmp", ".storage-features.lock.old", ".storage-features"):
            with self.subTest(name=name), self.assertRaises(al.UnknownStoragePathError):
                al.classify_storage_path(name)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "storage-features.v1").write_bytes(b"12345")
            (root / ".storage-features.lock").touch()
            maintenance = al.measure_stable_storage_root(root)["maintenance"]
            self.assertEqual((maintenance.file_count, maintenance.apparent_bytes), (2, 5))
        for name in ("storage-features.v1", ".storage-features.lock"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / name).mkdir()
                with self.assertRaises(al.UnknownStoragePathError):
                    al.measure_storage_root(root)
            with self.subTest(link=name), tempfile.TemporaryDirectory() as td:
                root = Path(td) / "node"
                root.mkdir()
                (Path(td) / "elsewhere").write_bytes(b"data")
                (root / name).symlink_to(Path(td) / "elsewhere")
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

    def test_path_costs_reconcile_the_pack_and_rank_distinct_blobs(self) -> None:
        ids = [bytes([ch]) * 40 for ch in b"abcdef"]
        paths = [b"", b"x", b"b", b"x", b"a", b"line\n|\xff%"]
        traversal = b"".join(oid + b"\0" + (b"path=" + path + b"\0" if path else b"")
                             for oid, path in zip(ids, paths, strict=True))
        entries = [b"commit 130 90", b"blob 80 75", b"blob 90 12", b"blob 90 13", b"blob 90 11", b"blob 0 9"]
        sizes = b"".join(oid + b" " + spec + b"\n" for oid, spec in reversed(list(zip(ids, entries, strict=True))))
        stats = dict(objects=6, by_kind=dict(commit=1, blob=5, tree=0, tag=0), expanded_bytes=480)
        packed = 32 + 90 + 75 + 12 + 13 + 11 + 9
        top = al.rank_blob_paths(traversal, sizes, packed, stats, 4)
        self.assertEqual([item["path"] for item in top], ["x", "a", "b", "line%0A%7C%FF%25"])
        self.assertEqual(top[0], dict(path="x", blobs=2, expanded_bytes=170, packed_bytes=88))
        self.assertEqual(al.rank_blob_paths(traversal, sizes, packed, stats, 2), top[:2])
        for names, listing, size in [
            (traversal[:-1], sizes, packed), (traversal + ids[0] + b"\0", sizes, packed),
            (traversal.replace(b"path=b\0", b""), sizes, packed),
            (traversal.replace(b"path=b\0", b"path=b\0path=c\0"), sizes, packed),
            (traversal, sizes.replace(ids[2], ids[1]), packed), (traversal, sizes, packed + 1),
            (traversal, sizes.replace(b"90 13", b"91 13"), packed),
            (traversal, sizes.replace(b"90 13", b"90 -1"), packed),
        ]:
            with self.subTest(names=names, size=size, listing=listing), self.assertRaises(al.LadderError):
                al.rank_blob_paths(names, listing, size, stats, 4)

    def test_cold_cache_interruption_and_competing_fill(self) -> None:
        fg = os.getenv("FG_BIN")
        if not fg or not Path(fg).is_file():
            self.skipTest("FG_BIN not set")
        with tempfile.TemporaryDirectory(prefix="fg-cache-fill-") as directory:
            git = al.PinnedGit(Path(__file__).resolve().parents[2], Path(directory), "")
            mirrors = git.work / "sources"
            source = mirrors / "one"
            source.mkdir(parents=True)
            command = git.file_command(source, readonly=False)

            def run(*args):
                return subprocess.check_output([*command, *args], text=True, timeout=30).strip()

            run("init", "-q", "-b", "main")
            (source / "data").write_bytes(b"one\n")
            run("add", "data")
            run("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "one")
            tip = run("rev-parse", "HEAD")
            row = al.ManifestRow("one", "many_small_repositories", "conventional", tip, "https://example.invalid/one", "")
            cache = git.work / "prepared"
            bare = cache / f"one-{tip[:12]}.bare"
            sidecar = cache / f"one-{tip[:12]}.stats.json"
            version = run("--version")

            def forecast():
                return al.measure_manifest_row(
                    row, fg_bin=Path(fg), fg_sha="test", git_bin=git, git_version=version,
                    oracle_pin_matched=True, host_desc=al.host_description(), work_dir=git.work,
                    local_mirror_dir=mirrors, mirror_cache_dir=mirrors, bare_cache_dir=cache, estimate_only=True,
                )

            # Interrupt after Git has actually fetched, repacked and verified the data.
            inspect = al.inspect_bare_repo

            def stop(*args):
                inspect(*args)
                raise KeyboardInterrupt

            with patch.object(al, "inspect_bare_repo", stop), self.assertRaises(KeyboardInterrupt):
                forecast()
            self.assertEqual(list(cache.iterdir()), [])

            # Finish a second real preparation between inspection and publication.
            inspected = []
            winner = []

            def interleave(*args):
                result = inspect(*args)
                inspected.append(args[-1])
                if len(inspected) == 1:
                    self.assertFalse(bare.exists())
                    winner.append(forecast())
                    winner.append(bare.stat().st_ino)
                return result

            with patch.object(al, "inspect_bare_repo", interleave):
                other = forecast()
            self.assertEqual(inspected[-1], bare)
            self.assertEqual(len(inspected), 3)
            self.assertEqual(bare.stat().st_ino, winner[1])
            self.assertEqual(other["prediction"], winner[0]["prediction"])
            self.assertEqual(other["pack_sha256"], winner[0]["pack_sha256"])
            self.assertEqual(list(cache.iterdir()), [bare])
            metadata = bare / "fg-amplification.stats.json"
            original = metadata.read_bytes()
            digest_free = json.loads(original)
            del digest_free["pack_stats"]["pack_sha256"]
            metadata.write_text(json.dumps(digest_free))
            with self.assertRaisesRegex(al.LadderError, "cache entry mismatch"):
                forecast()
            metadata.write_bytes(original)
            sidecar.write_bytes(original)
            with self.assertRaisesRegex(al.LadderError, "ambiguous"):
                forecast()
            metadata.rename(cache / "saved")
            # Old two-file cache entries remain readable and are never migrated in place.
            self.assertEqual(forecast()["prediction"], other["prediction"])
            self.assertEqual(sidecar.read_bytes(), original)
            self.assertFalse(metadata.exists())
            sidecar.write_text(json.dumps(digest_free))
            self.assertEqual(forecast()["pack_sha256"], other["pack_sha256"])
            self.assertEqual(json.loads(sidecar.read_bytes()), digest_free)
            sidecar.rename(cache / "legacy")
            with self.assertRaisesRegex(al.LadderError, "partial"):
                forecast()
            metadata.symlink_to(cache / "saved")
            with self.assertRaisesRegex(al.LadderError, "symlink"):
                forecast()
            self.assertEqual(bare.stat().st_ino, winner[1])

    def test_real_fg_tiny_repo_measurement_aa_and_over_profile_refusal(self) -> None:
        fg_bin_env = os.environ.get("FG_BIN")
        if not fg_bin_env or not Path(fg_bin_env).is_file():
            self.skipTest("FG_BIN not set; skipping real-fg integration test")
        fg_bin = Path(fg_bin_env)
        repo = Path(__file__).resolve().parents[2]
        sys.path.insert(0, str(repo / "scripts/e2e/suites/benchmark"))
        try:
            from perf_transport import PinnedGit
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory(prefix="fg-amp-int-") as td:
            oracle = PinnedGit(repo, Path(td), "")
            tdp = oracle.work
            mirror_root = tdp / "mirrors"
            src = mirror_root / "tiny-delta"
            src.mkdir(parents=True)
            env = {
                "GIT_AUTHOR_NAME": "Amp Test",
                "GIT_AUTHOR_EMAIL": "amp@example.invalid",
                "GIT_COMMITTER_NAME": "Amp Test",
                "GIT_COMMITTER_EMAIL": "amp@example.invalid",
                "GIT_AUTHOR_DATE": "1734177600 +0000",
                "GIT_COMMITTER_DATE": "1734177600 +0000",
                "GIT_ALLOW_PROTOCOL": "file",
            }
            git = oracle._command(tdp, env=env) + ["/oracle/git"]
            version = subprocess.check_output([*git, "--version"], text=True, timeout=30).strip()

            def source(*args):
                return subprocess.check_output([*git, "-C", str(src), *args], text=True, timeout=30).strip()

            source("init", "-b", "main")
            base_payload = ("frankengit delta line\n" * 8000)  # ~176 KiB per commit
            for i in range(8):
                (src / "journal.jsonl").write_text(base_payload + f"entry-{i}\n", encoding="utf-8")
                source("add", "journal.jsonl")
                source("commit", "-q", "-m", f"tick {i}")
            tip = source("rev-parse", "HEAD")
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
            def measure(fixture, name, limit, *, segmented=False, existing_root=None):
                return al.measure_manifest_row(
                    fixture, fg_bin=fg_bin, fg_sha="testsha", git_bin=oracle, git_version=version,
                    oracle_pin_matched=True, host_desc=al.host_description(), work_dir=tdp / name,
                    local_mirror_dir=mirror_root, mirror_cache_dir=tdp / "cache",
                    bare_cache_dir=tdp / "prepared" if segmented else None,
                    max_expanded_mib=limit, import_timeout_secs=120, skip_index=segmented,
                    existing_root=existing_root,
                )

            rec_a = measure(row, "work-a", 64)
            rec_b = measure(row, "work-b", 64)
            self.assertEqual(rec_a["mode"], "measured")
            self.assertEqual(rec_a["outcome"], "pass")
            self.assertTrue(rec_a["index_coverage"]["complete"])
            complete = dict(rec_a, corpus_class="many_small_repositories")
            skipped = dict(complete, repo="other", index_outcome="skipped", index_coverage=None,
                           a_total_with_index=None, a_total_with_index_allocated=None)
            full = al.aggregate_many_small_tenant([complete])
            self.assertEqual(full["a_total_with_index"], complete["a_total_with_index"])
            self.assertEqual(full["index_outcome"], "pass")
            for rows, expected in [([skipped], "skipped"), ([complete, skipped], "mixed"),
                                   ([dict(skipped, index_outcome="refused")], "refused")]:
                combined = al.aggregate_many_small_tenant(rows)
                self.assertEqual(combined["index_outcome"], expected)
                self.assertIsNone(combined["a_total_with_index"])
                self.assertIsNone(combined["a_total_with_index_allocated"])
                self.assertEqual(combined["pre_index_apparent_bytes"], len(rows) * rec_a["pre_index_apparent_bytes"])
            # This small SHA-1 fixture uses loose FGOB files. Keep an independent
            # framing oracle here, never in the prediction path.
            expected_exact_objects_bytes = rec_a["expanded_bytes"] + rec_a["objects"] * 187
            self.assertEqual(
                rec_a["components"]["objects"]["apparent_bytes"],
                expected_exact_objects_bytes,
            )
            self.assertGreater(rec_a["a_obj"], 1.0)
            self.assertGreater(rec_a["a_total_with_index"], rec_a["a_total_without_index"])
            rec_a.update(run_id="a" * 32, run_rows=1, selected_repositories=1)
            rec_b.update(run_id="b" * 32, run_rows=1, selected_repositories=1)
            out_a.write_text(json.dumps(rec_a) + "\n", encoding="utf-8")
            out_b.write_text(json.dumps(rec_b) + "\n", encoding="utf-8")
            aa = al.compare_aa_runs(out_a, out_b)
            self.assertTrue(aa["objects_exact_match"])
            self.assertTrue(aa["packed_exact_match"])
            for change in ({"selected_closure_root": "alg:2:" + "0" * 64}, {"snapshot_token": ""},
                           {"tip": "a" * 40}, {"objects_verified": 23}, {"object_graph_verified": False}):
                with self.subTest(change=change):
                    bad = dict(rec_b, source_audit=dict(rec_b["source_audit"], **change))
                    out_b.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                    with self.assertRaises(al.LadderError):
                        al.compare_aa_runs(out_a, out_b)
            legacy = rec_b.copy()
            del legacy["source_audit"]
            out_b.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(al.LadderError, "source audit"):
                al.compare_aa_runs(out_a, out_b)

            # Over-profile refusal test (max_expanded_mib=1 MiB against ~1.4 MiB expanded repo):
            # must record typed refusal cause and mode="predicted".
            rec_refused = measure(row, "work-refused", 1)
            self.assertEqual(rec_refused["mode"], "predicted")
            self.assertEqual(rec_refused["outcome"], "refused")
            self.assertTrue(rec_refused["refusal_cause"])
            self.assertGreater(rec_refused["a_obj"], 1.0)
            self.assertEqual(rec_refused["components"]["objects"]["apparent_bytes"], expected_exact_objects_bytes)
            self.assertIsNone(rec_refused["components"]["objects"]["allocated_bytes"])
            self.assertIsNone(rec_refused["components"]["objects"]["file_count"])

            # Cross the native 64-object batching boundary on the same history.
            for i in range(8, 24):
                (src / "journal.jsonl").write_text(base_payload + f"entry-{i}\n", encoding="utf-8")
                source("commit", "-qam", f"tick {i}")
            tip = source("rev-parse", "HEAD")
            batch = al.ManifestRow(row.repo, row.corpus_class, row.history_kind, tip, row.source_url, row.notes)

            measured = measure(batch, "segmented", 64, segmented=True)
            refused = measure(batch, "segmented-refused", 1, segmented=True)
            self.assertEqual(measured["mode"], "measured")
            self.assertEqual(refused["mode"], "predicted")
            self.assertEqual(measured["objects"], 72)
            actual = measured["components"]["objects"]
            self.assertLess(actual["file_count"], measured["objects"])
            self.assertNotEqual(actual["apparent_bytes"], measured["expanded_bytes"] + measured["objects"] * 187)
            self.assertEqual(refused["components"]["objects"]["apparent_bytes"], actual["apparent_bytes"])
            self.assertEqual(refused["prediction"]["components"]["objects"], actual["apparent_bytes"])
            self.assertIsNone(refused["components"]["authority_db"]["apparent_bytes"])
            self.assertIsNone(refused["a_total_with_index"])
            again = measure(batch, "segmented-repeat", 1, segmented=True)
            refused.update(run_id="c" * 32, run_rows=1, selected_repositories=1)
            again.update(run_id="d" * 32, run_rows=1, selected_repositories=1)
            out_a.write_text(json.dumps(refused) + "\n", encoding="utf-8")
            out_b.write_text(json.dumps(again) + "\n", encoding="utf-8")
            report = al.compare_aa_runs(out_a, out_b)
            self.assertIsNone(report["max_non_object_diff_pct"])
            self.assertIsNone(report["per_repo"][0]["non_object_a_bytes"])
            again["prediction"]["model_version"] = "other"
            out_b.write_text(json.dumps(again) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(al.LadderError, "prediction mismatch"):
                al.compare_aa_runs(out_a, out_b)
            with self.assertRaises(al.LadderError):
                measure(batch, "invalid-profile", 0, segmented=True)

            cache = tdp / "prepared"
            key = f"{batch.repo}-{tip[:12]}"
            bare = cache / f"{key}.bare"
            meta = bare / "fg-amplification.stats.json"
            clean = meta.read_bytes()
            for field in ("packed_bytes", "objects", "repo", "pack_sha256"):
                stale = json.loads(clean)
                if field == "objects":
                    stale["pack_stats"]["objects"] += 1
                elif field == "pack_sha256":
                    stale["pack_stats"]["pack_sha256"] = "0" * 64
                else:
                    stale[field] = 1 if field == "packed_bytes" else "other"
                meta.write_text(json.dumps(stale))
                with self.subTest(field=field), self.assertRaisesRegex(al.LadderError, "cache entry mismatch"):
                    measure(batch, field, 64, segmented=True)
                self.assertFalse((tdp / field / "storage-tiny-delta").exists())
            meta.write_bytes(clean)
            # Keep a real commit and intact pack, but point main at the wrong tip.
            def update(*args):
                subprocess.run([*git, "-C", str(bare), "update-ref", *args], check=True, timeout=30)
            update("refs/heads/main", row.pinned_commit)
            with self.assertRaisesRegex(al.LadderError, "pinned ref"):
                measure(batch, "wrong-tip", 64, segmented=True)
            update("refs/heads/main", tip)
            update("refs/heads/extra", tip)
            with self.assertRaisesRegex(al.LadderError, "pinned ref"):
                measure(batch, "extra", 64, segmented=True)
            update("-d", "refs/heads/extra")
            self.assertEqual(measure(batch, "restored", 1, segmented=True)["prediction"], refused["prediction"])
            self.assertEqual(meta.read_bytes(), clean)
            with self.assertRaisesRegex(al.LadderError, "offline"):
                al.prepare_exact_closure_bare_repo(oracle, batch, tdp / "absent", None, tdp / "cache")
            self.assertFalse((tdp / "absent").exists())

            manifest = tdp / "one.tsv"
            manifest.write_text("\t".join(al.MANIFEST_COLUMNS) + "\n" +
                                "\t".join(getattr(batch, col) for col in al.MANIFEST_COLUMNS) + "\n")
            sizing = tdp / "sizing"
            args = ["run", "--manifest", str(manifest), "--fg-bin", str(fg_bin), "--estimate-only",
                    "--bare-cache-dir", str(cache), "--work-dir", str(sizing), "--output", str(out_a)]
            for path in (meta, bare / "HEAD", cache / f"{key}.stats.json"):
                with self.subTest(output=path):
                    self.assertEqual(al.main([*args, "--output", str(path)]), 1)
                    self.assertEqual(meta.read_bytes(), clean)
                    self.assertEqual((bare / "HEAD").read_bytes(), b"ref: refs/heads/main\n")
                    self.assertFalse((cache / f"{key}.stats.json").exists())
            self.assertEqual(al.main(args), 0)
            first = json.loads(out_a.read_text())
            self.assertEqual(first["mode"], "predicted")
            self.assertEqual(first["selected_repositories"], 1)
            self.assertEqual(first["run_rows"], 1)
            self.assertRegex(first["run_id"], r"^[0-9a-f]{32}$")
            self.assertEqual(first["outcome"], "estimated")
            self.assertIsNone(first["refusal_cause"])
            self.assertIsNone(first["allocated_bytes"])
            self.assertEqual(first["prediction"], refused["prediction"])
            self.assertTrue(first["prediction"]["import_admission"]["admitted"])
            self.assertTrue(first["oracle_pin_matched"])
            self.assertEqual(first["git_provenance"], oracle.identity)
            self.assertEqual(first["fg_sha256"], al.digest(fg_bin))
            self.assertEqual(first["pack_sha256"], al.digest(next((bare / "objects/pack").glob("*.pack"))))
            self.assertNotIn("top_blob_paths", first)
            for invalid in ("0", "-1", "101"):
                prior = out_a.read_bytes()
                self.assertEqual(al.main([*args, "--top-paths", invalid]), 1)
                self.assertEqual(out_a.read_bytes(), prior)
            self.assertEqual(al.main([*args, "--top-paths", "5", "--output", str(out_b)]), 0)
            explained = json.loads(out_b.read_bytes())
            self.assertEqual(explained["prediction"], first["prediction"])
            self.assertEqual(explained["pack_sha256"], first["pack_sha256"])
            path, = explained["top_blob_paths"]
            self.assertEqual(path["path"], "journal.jsonl")
            self.assertEqual(path["blobs"], 24)
            self.assertEqual(path["expanded_bytes"], sum(len(base_payload + f"entry-{n}\n") for n in range(24)))
            self.assertLess(path["packed_bytes"], path["expanded_bytes"])
            self.assertEqual(meta.read_bytes(), clean)
            with self.assertRaisesRegex(al.LadderError, "top_blob_paths"):
                al.compare_aa_runs(out_a, out_b)
            self.assertEqual(list(sizing.iterdir()), [])
            root = tdp / "segmented" / "storage-tiny-delta"

            # A different last message keeps the exact tree, parent, object
            # counts and expanded sizes. Only the pinned tip distinguishes it.
            other_tip = source("commit-tree", "HEAD^{tree}", "-p", "HEAD^", "-m", "tick 24")
            other = al.ManifestRow(row.repo, row.corpus_class, row.history_kind, other_tip, row.source_url, row.notes)
            other_sample = measure(other, "other", 64, segmented=True)
            self.assertNotEqual(other_tip, batch.pinned_commit)
            for field in ("objects", "by_kind", "expanded_bytes"):
                self.assertEqual(other_sample[field], measured[field])
            with self.assertRaisesRegex(al.LadderError, "pinned ref"):
                measure(batch, "wrong-store", 64, segmented=True, existing_root=tdp / "other" / root.name)
            with self.assertRaisesRegex(al.LadderError, "changed authority head"):
                al.audited_storage(batch, fg_bin, root, measured["objects"], measured["expanded_bytes"],
                                   120, rec_a["source_audit"]["snapshot_token"])
            for count, payload in [(73, measured["expanded_bytes"]), (72, measured["expanded_bytes"] + 1)]:
                with self.subTest(count=count), self.assertRaisesRegex(al.LadderError, "fg fsck mismatch"):
                    al.audited_storage(batch, fg_bin, root, count, payload, 120)
            damaged = tdp / "damaged"
            shutil.copytree(root, damaged)
            segment = next((damaged / "segments").rglob("*.seg"))
            with segment.open("r+b") as stream:
                stream.seek(-1, os.SEEK_END)
                last = stream.read(1)[0]
                stream.seek(-1, os.SEEK_END)
                stream.write(bytes([last ^ 1]))
            broken_digest = al.digest(segment)
            with self.assertRaisesRegex(al.LadderError, "fg (refs|fsck)"):
                measure(batch, "broken", 64, segmented=True, existing_root=damaged)
            self.assertEqual(al.digest(segment), broken_digest)
            os.link(segment, segment.with_name("alias.seg"))
            with self.assertRaisesRegex(al.LadderError, "linked"):
                measure(batch, "linked", 64, segmented=True, existing_root=damaged)

            def allocations():
                return {p: p.stat().st_blocks * 512 for p in root.rglob("*") if p.is_file()}

            def inventory():
                return {p: (p.stat().st_ino, p.stat().st_ctime_ns, al.digest(p) if p.is_file() else None)
                        for p in [root, *root.rglob("*")]}

            original = inventory()
            reuse = ["run", "--manifest", str(manifest), "--fg-bin", str(fg_bin),
                     "--bare-cache-dir", str(cache), "--output", str(out_b), "--existing-root"]
            binding = f"{batch.repo}={root}"
            previous = out_b.read_bytes()
            for invalid in [["other=" + str(root)], [binding, "--existing-root", binding],
                            [batch.repo + "=."], [batch.repo + "=" + str(sizing)],
                            [binding, "--output", str(root / "report")], [binding, "--work-dir", str(root / "work")],
                            [binding, "--bare-cache-dir", str(root / "cache")], [binding, "--git-bin", "/missing"]]:
                with self.subTest(invalid=invalid):
                    self.assertEqual(al.main([*reuse, *invalid]), 1)
                    self.assertEqual(out_b.read_bytes(), previous)
            self.assertEqual(list(sizing.iterdir()), [])
            before = allocations()
            self.assertEqual(al.main([*reuse, binding]), 0)
            after = allocations()
            self.assertEqual(inventory(), original)
            existing = json.loads(out_b.read_text())
            self.assertTrue(existing["oracle_pin_matched"])
            self.assertEqual(existing["source_audit"], measured["source_audit"])
            for sample in (existing, rec_a, rec_b):
                audit = sample["source_audit"]
                self.assertEqual(audit["tip"], sample["commit"])
                self.assertEqual(audit["objects_verified"], sample["objects"])
                self.assertEqual(audit["payload_bytes_verified"], sample["expanded_bytes"])
                self.assertTrue(audit["object_graph_verified"])
                self.assertRegex(audit["snapshot_token"], r"^alg:2:[0-9a-f]{64}$")
            self.assertNotIn("source_audit", first)
            # ZFS can update st_blocks after close, even for unchanged bytes.
            # Compare logical sizes and counts across time, and reconcile exact
            # allocation against each sample and stable per-file stat readings.
            self.assertEqual(before.keys(), after.keys())
            for name in al.STORAGE_COMPONENTS:
                paths = [p for p in before if al.classify_storage_path(p.relative_to(root).as_posix()) == name]
                logical = sum(p.stat().st_size for p in paths)
                for sample in (measured, existing):
                    component = sample["components"][name]
                    self.assertEqual(component["file_count"], len(paths))
                    self.assertEqual(component["apparent_bytes"], logical)
                if all(before[p] == after[p] for p in paths):
                    self.assertEqual(existing["components"][name]["allocated_bytes"], sum(after[p] for p in paths))
            for sample in (measured, existing):
                sizes = {name: c["allocated_bytes"] for name, c in sample["components"].items()}
                self.assertEqual(sample["allocated_bytes"], sum(sizes.values()))
                self.assertEqual(sample["a_obj_allocated"], round(sizes["objects"] / sample["packed_bytes"], 6))
                self.assertEqual(sample["a_total_without_index_allocated"],
                                 round((sum(sizes.values()) - sizes["derived_index"]) / sample["packed_bytes"], 6))
            self.assertEqual(existing["index_outcome"], "unobserved")
            self.assertIsNone(existing["a_total_with_index"])
            self.assertIsNone(existing["a_total_with_index_allocated"])
            reused = dict(existing, repo="reused", corpus_class="many_small_repositories")
            for samples, outcome in [([reused], "unobserved"), ([complete, reused], "mixed")]:
                total = al.aggregate_many_small_tenant(samples)
                self.assertEqual(total["member_repos"], [sample["repo"] for sample in samples])
                for field in ("objects", "packed_bytes", "expanded_bytes", "apparent_bytes", "allocated_bytes"):
                    self.assertEqual(total[field], sum(sample[field] for sample in samples))
                self.assertEqual(total["index_outcome"], outcome)
                for field in ("a_total_with_index", "a_total_with_index_allocated",
                              "pre_index_apparent_bytes", "a_total_pre_index"):
                    self.assertIsNone(total[field])
            self.assertEqual(al.main(["run", "--manifest", str(manifest), "--fg-bin", str(fg_bin),
                                      "--offline", "--bare-cache-dir", str(cache), "--max-expanded-mib", "1",
                                      "--output", str(out_b)]), 0)
            self.assertEqual(json.loads(out_b.read_text())["outcome"], "refused")
            with self.assertRaisesRegex(al.LadderError, "mode/outcome mismatch"):
                al.compare_aa_runs(out_a, out_b)
            self.assertEqual(al.main([*args, "--git-bin", "/missing"]), 1)
            self.assertEqual(al.main([*args, "--existing-root", f"{batch.repo}={sizing}"]), 1)
            self.assertEqual(al.main([*args, "--max-expanded-mib", "1"]), 1)
            self.assertEqual(json.loads(out_a.read_text()), first)
            subprocess.run([*git, "-C", str(bare), "hash-object", "-w", "--stdin"],
                           input=b"not reachable from the pinned tip", capture_output=True, check=True, timeout=30)
            with self.assertRaisesRegex(al.LadderError, "object set differs from pinned closure"):
                measure(batch, "unreachable", 64, segmented=True)

    def test_index_build_requires_an_activation_or_a_definite_capacity_refusal(self) -> None:
        tip = "a" * 40
        full = dict(type="index_activation", index_token="alg:2:" + "b" * 64, index_number=1,
                    snapshot_token="alg:2:" + "c" * 64, source_commit=tip, root_tree="d" * 40,
                    repository_transaction_created=False)
        partial = dict(full, schema_version=2, coverage_complete=False, omitted_files=2, omitted_source_bytes=456)

        def result(body, code=0, error=""):
            return al.index_result(subprocess.CompletedProcess(["fg", "index"], code, body, error), tip)

        self.assertEqual(result(json.dumps(full))[0], "pass")
        self.assertEqual(result(json.dumps(partial)), (
            "partial", None, {"complete": False, "omitted_files": 2, "omitted_source_bytes": 456}))
        for invalid in ({}, dict(full, source_commit="e" * 40), dict(full, repository_transaction_created=True),
                        dict(full, omitted_files=1), dict(partial, omitted_files=True), dict(partial, omitted_files=0),
                        dict(partial, coverage_complete=True), dict(partial, schema_version=99)):
            with self.assertRaises(al.LadderError):
                result(json.dumps(invalid))
        limit = 'Operation failed: node workspace refused: SourceIndex(Lexical(Limit("segment bytes")))'
        self.assertEqual(result("", 1, limit), ("refused", limit, None))
        token = full["index_token"]
        uncertain = (f"Index publication was not confirmed: Cancelled\nCandidate: {token}\n"
                     "Recover this candidate; this error does not establish rollback.")
        with self.assertRaisesRegex(al.LadderError, f"publication was not confirmed.*Candidate: {token}"):
            result("", 1, uncertain)
        for body, code, error in [("", 0, ""), ("", -9, limit), ("", 2, limit),
                                  ("", 1, "Operation failed: node workspace refused: SourceIndex(Lexical(Cancelled))"),
                                  ("", 1, "Operation failed: node workspace refused: Cancelled"),
                                  ("", 1, limit + "\nNode shutdown failed: timeout"),
                                  (json.dumps(full), 1, limit), ("", 1, "Index publication was not confirmed: " + limit)]:
            with self.assertRaises(al.LadderError):
                result(body, code, error)

    def test_operational_failures_are_never_storage_forecasts(self) -> None:
        suffix = ("; signal observer error: None; shutdown error: None. "
                  "Refused before the import was sealed: nothing was published.")
        valid = "fg: reachable object bytes 1048577 exceed import limit 1048576"
        self.assertEqual(al.import_refusal(subprocess.CompletedProcess([], 2, "", valid + suffix)), valid)
        for code, message in [
            (-9, "killed"),
            (2, "usage error"),
            (2, "An interrupted publication is not proof of non-commit"),
            (2, "timeout" + suffix),
            (2, valid + suffix.replace("shutdown error: None", "shutdown error: Some(failure)")),
            (2, valid.replace("1048577", "1048576") + suffix),
            (2, valid),
            (3, valid + suffix),
            (3, "missing terminal receipt"),
            (0, "missing success receipt"),
        ]:
            with self.subTest(code=code, message=message), self.assertRaises(al.LadderError):
                al.import_refusal(subprocess.CompletedProcess(["fg", "import"], code, "", message))

    def test_native_interruption_requests_shutdown_and_reaps_before_return(self) -> None:
        # This child only exercises process ownership. It emits no Git or fg data.
        child = """
import os, signal, sys
from pathlib import Path
def drain(*_):
    Path(sys.argv[1]).write_text('drained')
    sys.exit(0)
signal.signal(signal.SIGTERM, drain if sys.argv[2] == 'drain' else signal.SIG_IGN)
os.kill(os.getppid(), signal.SIGINT)
signal.pause()
"""
        # Send SIGINT solely to the private worker and check its own wait queue.
        worker = """
import os, signal, sys
import amplification_ladder as al
signal.signal(signal.SIGINT, signal.default_int_handler)
try:
    al.run_native([sys.executable, '-c', *sys.argv[1:]], timeout=10)
except KeyboardInterrupt:
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        sys.exit(0)
sys.exit(1)
"""
        with tempfile.TemporaryDirectory() as td:
            for policy in ("drain", "ignore"):
                marker = Path(td) / policy
                subprocess.run([sys.executable, "-B", "-c", worker, child, str(marker), policy],
                               cwd=Path(__file__).parent, timeout=20, check=True)
                if policy == "drain":
                    self.assertEqual(marker.read_text(), "drained")
                else:
                    self.assertFalse(marker.exists())

    def test_snapshot_preserves_readable_progress_on_failed_replacement_and_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "run.ndjson"
            records = [dict(repo="one", mode="measured")]
            al.write_snapshot(report, records, "a" * 32, 2, complete=False)
            prefix = report.read_bytes()
            self.assertIsNone(json.loads(prefix)["run_rows"])
            self.assertEqual(json.loads(prefix)["selected_repositories"], 2)
            records.append(dict(repo="two", mode="measured", invalid=object()))
            with self.assertRaises(TypeError):
                al.write_snapshot(report, records, "a" * 32, 2, complete=True)
            self.assertEqual(report.read_bytes(), prefix)
            self.assertEqual(list(report.parent.iterdir()), [report])
            del records[1]["invalid"]
            records.append(dict(repo="many_small_repositories_set", mode="measured_aggregate"))
            with report.open("rb") as previous:
                al.write_snapshot(report, records, "b" * 32, 2, complete=True)
                self.assertEqual(previous.read(), prefix)
            rows = al.read_samples(report)
            self.assertEqual(len(rows), 3)
            self.assertEqual(al.completed_run(rows, report), "b" * 32)
            for truncated in (rows[:-1], rows[1:], rows[::2]):
                with self.assertRaises(al.LadderError):
                    al.completed_run(truncated, report)
            alias = report.with_suffix(".alias")
            alias.symlink_to(report)
            with self.assertRaises(al.LadderError):
                al.write_snapshot(alias, records, "c" * 32, 2, complete=True)
            self.assertTrue(alias.is_symlink())
            self.assertEqual(al.read_samples(report), rows)

    def test_aa_requires_distinct_complete_runs_even_when_both_stop_at_the_same_row(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a, b = (Path(td) / name for name in ("a", "b"))
            sample = dict(mode="measured", outcome="pass", fg_sha="abc123", packed_bytes=1000,
                          components={c: {"apparent_bytes": 100} for c in al.STORAGE_COMPONENTS})

            def write_pair(*, names=("one", "two"), selected=2, rows=2):
                for path in (a, b):
                    with path.open("w") as out:
                        for name in names:
                            record = dict(sample, repo=name, run_id=path.name * 32,
                                          selected_repositories=selected, run_rows=rows)
                            print(json.dumps(record), file=out)

            write_pair()
            self.assertEqual(al.compare_aa_runs(a, b)["repos_compared"], 2)
            for opts in (dict(names=("one",), rows=None), dict(names=("one",)), dict(rows=None),
                         dict(rows=3), dict(selected=3), dict(selected=True), dict(rows=2.0)):
                with self.subTest(opts=opts), self.assertRaises(al.LadderError):
                    write_pair(**opts)
                    al.compare_aa_runs(a, b)
            write_pair()
            first, last = b.read_text().splitlines()
            for bad in (a.read_text(), first + "\n" + a.read_text().splitlines()[1], first + "\n" + last[:-1]):
                b.write_text(bad)
                with self.subTest(bad=bad[:60]), self.assertRaises(al.LadderError):
                    al.compare_aa_runs(a, b)
            # A deliberately selected one-repository run remains a useful comparison.
            write_pair(names=("one",), selected=1, rows=1)
            self.assertEqual(al.compare_aa_runs(a, b)["repos_compared"], 1)
            for path in (a, b):
                path.write_text(json.dumps(dict(sample, repo="old")) + "\n")
            with self.assertRaisesRegex(al.LadderError, "completion"):
                al.compare_aa_runs(a, b)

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
            base_row.update(run_id="b" * 32, run_rows=1, selected_repositories=1)
            p_a.write_text(json.dumps(dict(base_row, run_id="a" * 32)) + "\n", encoding="utf-8")
            p_b.write_text(json.dumps(base_row) + "\n", encoding="utf-8")
            mismatched = dict(base_row, index_outcome="pass")
            p_c.write_text(json.dumps(mismatched) + "\n", encoding="utf-8")

            report = al.compare_aa_runs(p_a, p_b)
            self.assertTrue(report["objects_exact_match"])
            self.assertEqual(report["max_non_object_diff_pct"], 0.0)
            for limit in (float("nan"), float("inf"), -1.0):
                with self.subTest(limit=limit), self.assertRaises(al.LadderError):
                    al.compare_aa_runs(p_a, p_b, limit)
            with self.assertRaises(al.LadderError):
                al.compare_aa_runs(p_a, p_c)
            for bad in ("", json.dumps(base_row) + "\n" + json.dumps(base_row),
                        json.dumps(dict(base_row, fg_sha256="f" * 64)),
                        json.dumps(dict(base_row, pack_sha256="f" * 64)),
                        json.dumps(dict(base_row, index_coverage={"omitted_files": 1})),
                        json.dumps(dict(base_row, git_provenance={"git_sha256": "a" * 64})),
                        json.dumps(dict(base_row, commit="f" * 40))):
                p_c.write_text(bad, encoding="utf-8")
                with self.assertRaises(al.LadderError):
                    al.compare_aa_runs(p_a, p_c)


if __name__ == "__main__":
    unittest.main()
