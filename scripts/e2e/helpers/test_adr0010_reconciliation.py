#!/usr/bin/env python3
"""Unit tests for `scripts/e2e/helpers/adr0010_reconciliation.py` (frankengit-root-doctrine-x2mv.4.84)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from scripts.e2e.helpers.adr0010_reconciliation import (
    check_adr0010_text,
    parse_pinned_toolchain,
    run_reconciliation_campaign,
    scan_production_nightly_literals,
)


class TestAdr0010Reconciliation(unittest.TestCase):
    def test_adr0010_checker_accepts_reconciled_and_refuses_branch_mandate(self) -> None:
        clean = (
            "# ADR-0010\n"
            "Amendment 1 (`frankengit-root-doctrine-x2mv.4.84`): zero-branch isolated "
            "qualification via RUSTUP_TOOLCHAIN obeys AGENTS.md Standing Policy and "
            "preserves canonical-byte determinism.\n"
        )
        self.assertEqual(check_adr0010_text(clean), [])

        contradicted = (
            "# ADR-0010\n"
            "The candidate is evaluated in a branch, never on the default branch.\n"
        )
        errs = check_adr0010_text(contradicted)
        self.assertTrue(any("evaluated in a branch" in e for e in errs))
        self.assertTrue(any("zero-branch" in e for e in errs))

    def test_production_literal_scanner_ignores_cfg_test_and_catches_production(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-test-adr0010-") as td:
            root = Path(td)
            src = root / "crates" / "fgit-demo" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                'pub const PIN: &str = "unpinned";\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    const TEST_ONLY: &str = "nightly-2026-08-31";\n'
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_production_nightly_literals(root), [])

            (src / "bad.rs").write_text(
                'pub const STALE: &str = "nightly-2026-08-31";\n',
                encoding="utf-8",
            )
            hits = scan_production_nightly_literals(root)
            self.assertEqual(len(hits), 1)
            self.assertIn("crates/fgit-demo/src/bad.rs:1", hits[0])

            # Scripts scan catches stale dated-nightly literals while ignoring comments
            # and explicitly allowlisted synthetic fixture tests.
            scripts_dir = root / "scripts" / "e2e" / "helpers"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "comment_only.py").write_text(
                "# historical reference to nightly-2026-08-31\n",
                encoding="utf-8",
            )
            (scripts_dir / "test_adr0010_reconciliation.py").write_text(
                'SYNTHETIC_FIXTURE = "nightly-2026-08-31"\n',
                encoding="utf-8",
            )
            self.assertEqual(len(scan_production_nightly_literals(root)), 1)
            (scripts_dir / "stale_script.py").write_text(
                'FALLBACK = "nightly-2026-08-31"\n',
                encoding="utf-8",
            )
            hits_with_script = scan_production_nightly_literals(root)
            self.assertEqual(len(hits_with_script), 2)
            self.assertTrue(any("scripts/e2e/helpers/stale_script.py:1" in h for h in hits_with_script))

    def test_absent_candidate_nightly_emits_typed_refusal(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        pinned = parse_pinned_toolchain(repo_root)
        with tempfile.TemporaryDirectory(prefix="fg-test-absent-cand-") as td:
            report = run_reconciliation_campaign(
                repo_root,
                Path(td) / "out",
                installed_override=[pinned],
            )
            self.assertEqual(report["disposition"], "candidate_toolchain_unavailable_refused")
            self.assertEqual(report["refusal_code"], "candidate_dated_nightly_absent")
            self.assertIsNone(report["candidate_toolchain"])
            self.assertTrue(report["planted_production_hit_detected"])

    def test_parse_pinned_toolchain_refuses_floating_nightly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-test-tc-") as td:
            root = Path(td)
            (root / "rust-toolchain.toml").write_text(
                '[toolchain]\nchannel = "nightly-2026-08-31"\n',
                encoding="utf-8",
            )
            self.assertEqual(parse_pinned_toolchain(root), "nightly-2026-08-31")

            (root / "rust-toolchain.toml").write_text(
                '[toolchain]\nchannel = "nightly"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                parse_pinned_toolchain(root)


if __name__ == "__main__":
    unittest.main()
