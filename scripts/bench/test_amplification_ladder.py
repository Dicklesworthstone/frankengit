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
            "authority.fsqlite-wal-fec": "authority_db",
            "authority.fsqlite-wal-fec.lock": "authority_db",
            "authority.fsqlite-lock-shared": "authority_db",
            "authority.fsqlite-lock-reserved": "authority_db",
            "authority.fsqlite-lock-pending": "authority_db",
            "authority.fsqlite.fsqlite-shm": "authority_db",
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

    def test_native_authority_companions_are_counted_by_exact_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in al.AUTHORITY_EXACT_ROOT_FILES:
                (root / name).write_bytes(b"data")
            authority = al.measure_storage_root(root)["authority_db"]
            self.assertEqual((authority.file_count, authority.apparent_bytes), (15, 60))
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
            def measure(fixture, name, limit, *, segmented=False):
                return al.measure_manifest_row(
                    fixture, fg_bin=fg_bin, fg_sha="testsha", git_bin=oracle, git_version=version,
                    oracle_pin_matched=True, host_desc=al.host_description(), work_dir=tdp / name,
                    local_mirror_dir=mirror_root, mirror_cache_dir=tdp / "cache",
                    bare_cache_dir=tdp / "prepared" if segmented else None,
                    max_expanded_mib=limit, import_timeout_secs=120, skip_index=segmented,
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
            out_a.write_text(json.dumps(rec_a) + "\n", encoding="utf-8")
            out_b.write_text(json.dumps(rec_b) + "\n", encoding="utf-8")
            aa = al.compare_aa_runs(out_a, out_b)
            self.assertTrue(aa["objects_exact_match"])
            self.assertTrue(aa["packed_exact_match"])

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
            out_a.write_text(json.dumps(refused) + "\n", encoding="utf-8")
            again = measure(batch, "segmented-repeat", 1, segmented=True)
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
            meta = cache / f"{key}.stats.json"
            bare = cache / f"{key}.bare"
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
            self.assertEqual(al.main(args), 0)
            first = json.loads(out_a.read_text())
            self.assertEqual(first["mode"], "predicted")
            self.assertEqual(first["outcome"], "estimated")
            self.assertIsNone(first["refusal_cause"])
            self.assertIsNone(first["allocated_bytes"])
            self.assertEqual(first["prediction"], refused["prediction"])
            self.assertTrue(first["prediction"]["import_admission"]["admitted"])
            self.assertTrue(first["oracle_pin_matched"])
            self.assertEqual(first["git_provenance"], oracle.identity)
            self.assertEqual(first["fg_sha256"], al.digest(fg_bin))
            self.assertEqual(first["pack_sha256"], al.digest(next((bare / "objects/pack").glob("*.pack"))))
            self.assertEqual(list(sizing.iterdir()), [])
            root = tdp / "segmented" / "storage-tiny-delta"

            def allocations():
                return {p: p.stat().st_blocks * 512 for p in root.rglob("*") if p.is_file()}

            before = allocations()
            self.assertEqual(al.main(["run", "--manifest", str(manifest), "--fg-bin", str(fg_bin),
                                      "--offline", "--bare-cache-dir", str(cache), "--existing-root",
                                      f"{batch.repo}={root}", "--output", str(out_b)]), 0)
            after = allocations()
            existing = json.loads(out_b.read_text())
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
