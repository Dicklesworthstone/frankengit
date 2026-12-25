#!/usr/bin/env python3
"""Unit tests for `merge_pinned_git_corpus.py` (`frankengit-merge-pinned-git-corpus-lzcdj`)."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from scripts.e2e.helpers import merge_pinned_git_corpus as corpus


class TestMergePinnedGitCorpus(unittest.TestCase):
    def test_seeded_generator_determinism_and_full_category_coverage(self) -> None:
        c1 = corpus.generate_synthetic_cases(20261225, "sha1")
        c2 = corpus.generate_synthetic_cases(20261225, "sha1")
        self.assertEqual(c1, c2)
        self.assertGreaterEqual(len(c1), 18)

        names = [c["name"] for c in c1]
        self.assertEqual(len(names), len(set(names)))
        required_names = {
            "rename_plus_edit_ours",
            "rename_plus_edit_theirs",
            "same_rename_both_sides_diff_edits",
            "rename_rename_two_names",
            "rename_delete",
            "rename_onto_added_file",
            "dir_rename_plus_new_file",
            "mode_change_plus_edit",
            "symlink_and_gitlink_disjoint",
            "symlink_and_gitlink_conflict",
            "two_merge_bases_clean_ancestors",
            "two_merge_bases_conflicting_ancestors",
            "no_final_newline",
            "crlf_lines",
            "binary_files_disjoint",
            "binary_files_conflict",
            "empty_files",
            "non_utf8_names",
            "non_utf8_names_ascii_twin",
        }
        self.assertTrue(required_names.issubset(set(names)), required_names - set(names))

        # Verify SHA-256 generates 32-byte gitlink OIDs cleanly and materializes non-UTF-8 trees.
        c256 = corpus.generate_synthetic_cases(20261225, "sha256")
        with tempfile.TemporaryDirectory(prefix="lzcdj-unit-") as td:
            root = pathlib.Path(td)
            for case in c256:
                repo = root / case["name"]
                m, t = corpus.materialize_case_repo(repo, "sha256", case)
                self.assertEqual(len(m), 64)
                self.assertEqual(len(t), 64)

    def test_parse_git_merge_tree_z_clean_conflict_and_non_utf8(self) -> None:
        clean = corpus.parse_git_merge_tree_z(0, b"a" * 40 + b"\x00")
        self.assertEqual(clean["status"], "clean")
        self.assertEqual(clean["tree_id"], "a" * 40)
        self.assertEqual(clean["conflicted_paths_hex"], [])

        raw_path = b"raw/caf\xe9_\xff.txt"
        conflict_bytes = (
            b"b" * 40
            + b"\x00"
            + raw_path
            + b"\x00src/a.txt\x00\x001\x00src/a.txt\x00CONFLICT\x00"
        )
        conf = corpus.parse_git_merge_tree_z(1, conflict_bytes)
        self.assertEqual(conf["status"], "conflict")
        self.assertEqual(conf["tree_id"], "b" * 40)
        self.assertEqual(
            conf["conflicted_paths_hex"],
            sorted([raw_path.hex(), b"src/a.txt".hex()]),
        )

    def test_parse_fg_merge_prepare_and_different_clean_tree_fails_closed(self) -> None:
        fg_clean = corpus.parse_fg_merge_prepare(
            0,
            '{"type":"merge_preparation","outcome":"prepared","root_tree":"' + "1" * 40 + '"}\n',
            "",
        )
        self.assertEqual(fg_clean["status"], "clean")

        fg_conflict = corpus.parse_fg_merge_prepare(
            2,
            '{"type":"merge_preparation","outcome":"conflicted","conflicts":[{"path_hex":"612e747874","kind":"ModifyDelete"}]}\n',
            "merge conflicts require explicit resolution",
        )
        self.assertEqual(fg_conflict["status"], "conflict")
        self.assertEqual(fg_conflict["conflicted_paths_hex"], ["612e747874"])
        self.assertEqual(fg_conflict["conflict_kinds"], ["ModifyDelete"])

        fg_refused = corpus.parse_fg_merge_prepare(
            2,
            "",
            "error: merge requires a unique merge base",
        )
        self.assertEqual(fg_refused["status"], "refused")

        git_clean_same = {"status": "clean", "tree_id": "1" * 40, "conflicted_paths_hex": []}
        git_clean_diff = {"status": "clean", "tree_id": "2" * 40, "conflicted_paths_hex": []}
        self.assertEqual(corpus.classify_comparison(git_clean_same, fg_clean)[0], "same_tree")

        # Planted defect: DIFFERENT_CLEAN_TREE must ALWAYS be detected and counted.
        outcome, _ = corpus.classify_comparison(git_clean_diff, fg_clean)
        self.assertEqual(outcome, "DIFFERENT_CLEAN_TREE")

        summary = corpus.summarize_records(
            [
                {
                    "case": "planted_divergent_clean_tree",
                    "object_format": "sha1",
                    "profile": "path-v1",
                    "outcome": outcome,
                    "detail": "git!=fg",
                }
            ],
            ("path-v1",),
        )
        self.assertEqual(summary["different_clean_tree_count"], 1)
        self.assertEqual(
            summary["per_profile"]["path-v1"]["deliver3_four_outcomes"]["DIFFERENT_CLEAN_TREE"], 1
        )

        # Refusal limit classification.
        self.assertEqual(
            corpus.classify_comparison(git_clean_same, fg_refused),
            ("stock_clean_fg_refuses", "multiple_merge_bases"),
        )

    def test_both_sides_file_metrics_and_redaction(self) -> None:
        m = corpus.compute_both_sides_file_metrics(
            b"a\nb\nc\nd\n",
            b"A\nb\nc\nd\n",
            b"a\nb\nc\nD\nE\n",
        )
        self.assertEqual(m["base_lines"], 4)
        self.assertEqual(m["target_lines"], 4)
        self.assertEqual(m["source_lines"], 5)
        self.assertEqual(m["target_changed_lines"], 1)
        self.assertEqual(m["source_changed_lines"], 2)
        self.assertEqual(m["total_changed_lines"], 3)
        self.assertEqual(m["max_bytes"], len(b"a\nb\nc\nD\nE\n"))

        redacted = corpus.redact(f"{corpus.TENANT} {corpus.REPO_ID} {corpus.PRINCIPAL}")
        self.assertNotIn(corpus.TENANT, redacted)
        self.assertNotIn(corpus.REPO_ID, redacted)
        self.assertNotIn(corpus.PRINCIPAL, redacted)


if __name__ == "__main__":
    unittest.main()
