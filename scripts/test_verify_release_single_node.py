#!/usr/bin/env python3
"""Unit and integration tests for `scripts/verify_release_single_node.py` (frankengit-epic-zy8q.56).

Exercises:
  - Manifest & release_profiles.tsv parsers and validation errors.
  - Every planted FG-091 owner-graph defect (detached, substituted, tombstoned,
    duplicate, unexpected) failing for its own distinct refusal cause, paired
    with a clean fixture that passes.
  - Full `run_all.sh --profile` integration with real passing scripts (exits 0),
    open kept owner (exits 3 naming the open owner), missing required suite
    (exits 1), and unregistered suite in a claimed area (exits 1).
  - Real repository graph, required owner bindings and profile discovery.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from verify_release_single_node import (
    FG091_BEAD_ID,
    ProfileValidationError,
    derive_suite_id,
    load_beads_jsonl,
    parse_manifest,
    parse_release_profiles,
    verify_owner_graph,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def write_beads_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(json.dumps(rec) + "\n")


def make_passing_suite(path: Path, aid: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${{BASH_SOURCE[0]}}")/../.." && pwd)"
. "${{FGE_LIB:-$E2E_ROOT/lib.sh}}"
fge_init fixture-{aid.lower()}
fge_kind e2e-binary
fge_phase assert
fge_assert_eq {aid} ok ok 'fixture assertion passed'
fge_phase teardown
""",
        encoding="utf-8",
    )
    os.chmod(path, 0o755)


def build_fixture_workspace(root: Path, *, owner_statuses: dict[str, str] | None = None) -> dict[str, Path]:
    """Build a self-contained mini repo with real `scripts/e2e/run_all.sh` and `lib.sh`."""
    owner_statuses = owner_statuses or {
        "frankengit-owner-a": "closed",
        "frankengit-owner-b": "closed",
        "frankengit-owner-excl": "open",
    }
    e2e_dir = root / "scripts" / "e2e"
    e2e_dir.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "scripts" / "e2e" / "run_all.sh", e2e_dir / "run_all.sh")
    shutil.copy2(REPO_ROOT / "scripts" / "e2e" / "lib.sh", e2e_dir / "lib.sh")
    shutil.copy2(
        REPO_ROOT / "scripts" / "e2e" / "build_reuse_campaign.sh",
        e2e_dir / "build_reuse_campaign.sh",
    )
    shutil.copy2(
        REPO_ROOT / "scripts" / "e2e" / "security_program.sh",
        e2e_dir / "security_program.sh",
    )
    os.chmod(e2e_dir / "run_all.sh", 0o755)
    os.chmod(e2e_dir / "build_reuse_campaign.sh", 0o755)
    os.chmod(e2e_dir / "security_program.sh", 0o755)

    suite_a = e2e_dir / "suites" / "alpha" / "check_a.sh"
    suite_b = e2e_dir / "suites" / "beta" / "check_b.sh"
    suite_opt = e2e_dir / "suites" / "alpha" / "optional_note.sh"
    make_passing_suite(suite_a, "FIX-A-001")
    make_passing_suite(suite_b, "FIX-B-001")
    make_passing_suite(suite_opt, "FIX-OPT-001")

    manifest = e2e_dir / "manifests" / "single-node.tsv"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        "\n".join(
            [
                "# fixture manifest",
                "suites-alpha-check_a\tfrankengit-owner-a\tg0\tscripts/e2e/suites/alpha/check_a.sh\tany\trequired\tmechanism\tpass",
                "suites-alpha-optional_note\tfrankengit-owner-opt\tsingle-node\tscripts/e2e/suites/alpha/optional_note.sh\tany\toptional\tmechanism\tpass",
                "suites-beta-check_b\tfrankengit-owner-b\tg0\tscripts/e2e/suites/beta/check_b.sh\tany\trequired\tmechanism\tpass",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    profiles = root / "registries" / "release_profiles.tsv"
    profiles.parent.mkdir(parents=True, exist_ok=True)
    profiles.write_text(
        "\n".join(
            [
                "# franken-registry-v1",
                "profile\towner_bead\tdisposition\tnon_claim",
                "single-node\tfrankengit-owner-a\tkept\t-",
                "single-node\tfrankengit-owner-b\tkept\t-",
                "single-node\tfrankengit-owner-excl\texcluded\tExcluded in fixture non-claim.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    beads_jsonl = root / ".beads" / "issues.jsonl"
    beads = [
        {
            "id": FG091_BEAD_ID,
            "title": "FG-091 release gate",
            "status": "open",
            "dependencies": [
                {"issue_id": FG091_BEAD_ID, "depends_on_id": oid, "type": "blocks"}
                for oid in sorted(owner_statuses)
            ],
        }
    ]
    for oid, status in sorted(owner_statuses.items()):
        beads.append({"id": oid, "title": f"Owner {oid}", "status": status})
    write_beads_jsonl(beads_jsonl, beads)

    return {
        "root": root,
        "manifest": manifest,
        "profiles": profiles,
        "beads": beads_jsonl,
        "run_all": e2e_dir / "run_all.sh",
        "suite_a": suite_a,
        "suite_b": suite_b,
    }


class TestSingleNodeReleaseProfile(unittest.TestCase):
    def test_parsers_and_real_repo_consistency(self) -> None:
        profiles = parse_release_profiles(
            REPO_ROOT / "registries" / "release_profiles.tsv", "single-node"
        )
        manifest = parse_manifest(REPO_ROOT / "scripts" / "e2e" / "manifests" / "single-node.tsv")
        beads = load_beads_jsonl(REPO_ROOT / ".beads" / "issues.jsonl")
        result = verify_owner_graph(profiles, manifest, beads)

        self.assertEqual(result.owners_expected, 45)
        self.assertEqual(result.owners_reached, 45)
        self.assertEqual(len(result.excluded_owners), 4)
        self.assertEqual(
            set(result.excluded_owners),
            {
                "frankengit-fg036b-distributed-faults-3ab",
                "frankengit-fg053-lfs-i3h",
                "frankengit-fg071-cross-tenant-oracle-nrpg",
                "frankengit-root-doctrine-x2mv.4.88",
            },
        )
        # Every excluded owner must appear verbatim in docs/SINGLE_NODE_RELEASE_PROFILE.md
        doc = (REPO_ROOT / "docs" / "SINGLE_NODE_RELEASE_PROFILE.md").read_text(encoding="utf-8")
        for row in profiles:
            if row.disposition == "excluded":
                self.assertIn(row.owner_bead, doc)
                self.assertIn(row.non_claim, doc)

    def test_planted_graph_defects_fail_for_distinct_reasons_with_clean_twin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-snp-defects-") as tmp:
            paths = build_fixture_workspace(Path(tmp))
            base_profiles = parse_release_profiles(paths["profiles"], "single-node")
            base_manifest = parse_manifest(paths["manifest"])
            base_beads = load_beads_jsonl(paths["beads"])

            # Clean twin passes with 2/2 reached and 0 open.
            clean = verify_owner_graph(base_profiles, base_manifest, base_beads)
            self.assertEqual(clean.owners_expected, 2)
            self.assertEqual(clean.owners_reached, 2)
            self.assertEqual(clean.owners_open, [])

            # 1. Detached owner: remove frankengit-owner-b edge from FG-091.
            detached_beads = json.loads(json.dumps(base_beads))
            detached_beads[FG091_BEAD_ID]["dependencies"] = [
                d
                for d in detached_beads[FG091_BEAD_ID]["dependencies"]
                if d["depends_on_id"] != "frankengit-owner-b"
            ]
            with self.assertRaises(ProfileValidationError) as ctx:
                verify_owner_graph(base_profiles, base_manifest, detached_beads)
            self.assertEqual(ctx.exception.cause, "detached_owner")

            # 2. Substituted owner: swap frankengit-owner-b on FG-091 for frankengit-owner-impostor.
            subst_beads = json.loads(json.dumps(base_beads))
            subst_beads["frankengit-owner-impostor"] = {
                "id": "frankengit-owner-impostor",
                "status": "closed",
            }
            for dep in subst_beads[FG091_BEAD_ID]["dependencies"]:
                if dep["depends_on_id"] == "frankengit-owner-b":
                    dep["depends_on_id"] = "frankengit-owner-impostor"
            with self.assertRaises(ProfileValidationError) as ctx:
                verify_owner_graph(base_profiles, base_manifest, subst_beads)
            self.assertEqual(ctx.exception.cause, "substituted_owner")

            # 3. Tombstoned owner: mark kept frankengit-owner-a as tombstone.
            tomb_beads = json.loads(json.dumps(base_beads))
            tomb_beads["frankengit-owner-a"]["status"] = "tombstone"
            with self.assertRaises(ProfileValidationError) as ctx:
                verify_owner_graph(base_profiles, base_manifest, tomb_beads)
            self.assertEqual(ctx.exception.cause, "tombstoned_owner")

            # 4. Duplicate owner: duplicate blocking edge on FG-091 (and also test duplicate registry row).
            dup_beads = json.loads(json.dumps(base_beads))
            dup_beads[FG091_BEAD_ID]["dependencies"].append(
                {
                    "issue_id": FG091_BEAD_ID,
                    "depends_on_id": "frankengit-owner-a",
                    "type": "blocks",
                }
            )
            with self.assertRaises(ProfileValidationError) as ctx:
                verify_owner_graph(base_profiles, base_manifest, dup_beads)
            self.assertEqual(ctx.exception.cause, "duplicate_owner")

            dup_reg = Path(tmp) / "dup_profiles.tsv"
            dup_reg.write_text(
                paths["profiles"].read_text(encoding="utf-8")
                + "single-node\tfrankengit-owner-a\tkept\t-\n",
                encoding="utf-8",
            )
            with self.assertRaises(ProfileValidationError) as ctx:
                parse_release_profiles(dup_reg, "single-node")
            self.assertEqual(ctx.exception.cause, "duplicate_owner")

            # 5. Unexpected owner: add an extra FG-091 blocker not in release_profiles.tsv.
            unexp_beads = json.loads(json.dumps(base_beads))
            unexp_beads["frankengit-owner-extra"] = {
                "id": "frankengit-owner-extra",
                "status": "closed",
            }
            unexp_beads[FG091_BEAD_ID]["dependencies"].append(
                {
                    "issue_id": FG091_BEAD_ID,
                    "depends_on_id": "frankengit-owner-extra",
                    "type": "blocks",
                }
            )
            with self.assertRaises(ProfileValidationError) as ctx:
                verify_owner_graph(base_profiles, base_manifest, unexp_beads)
            self.assertEqual(ctx.exception.cause, "unexpected_owner")

    def test_end_to_end_fixture_clean_open_missing_and_unregistered(self) -> None:
        script = str(REPO_ROOT / "scripts" / "verify_release_single_node.py")

        # 1. Clean fixture (all kept closed, all required suites pass) -> exit 0.
        with tempfile.TemporaryDirectory(prefix="fg-snp-clean-") as tmp:
            paths = build_fixture_workspace(Path(tmp))
            proc = subprocess.run(
                [
                    "python3",
                    script,
                    "--repo-root",
                    str(paths["root"]),
                    "--sha",
                    "deadbeef0001",
                    "--skip-prereqs",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            rec = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(rec["outcome"], "pass")
            self.assertEqual(rec["owners_expected"], 2)
            self.assertEqual(rec["owners_reached"], 2)
            self.assertEqual(rec["owners_open"], [])
            self.assertEqual(rec["suites_required"], 2)
            self.assertEqual(rec["suites_passed"], 2)
            self.assertEqual(rec["suites_missing"], 0)
            for field in (
                "sha",
                "profile",
                "manifest_digest",
                "owners_expected",
                "owners_reached",
                "owners_open",
                "suites_required",
                "suites_passed",
                "suites_missing",
                "outcome",
                "refusal_cause",
                "elapsed_ms",
            ):
                self.assertIn(field, rec)

            # 2. Missing required suite -> exit 1 (manifest_missing).
            paths["suite_b"].unlink()
            proc_missing = subprocess.run(
                [
                    "python3",
                    script,
                    "--repo-root",
                    str(paths["root"]),
                    "--sha",
                    "deadbeef0002",
                    "--skip-prereqs",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_missing.returncode, 1)
            rec_missing = json.loads(proc_missing.stdout.strip().splitlines()[-1])
            self.assertEqual(rec_missing["refusal_cause"], "manifest_missing")
            self.assertEqual(rec_missing["suites_missing"], 1)

            # 3. Restore suite_b, plant unregistered suite in claimed area -> exit 1.
            make_passing_suite(paths["suite_b"], "FIX-B-001")
            unreg = paths["root"] / "scripts" / "e2e" / "suites" / "alpha" / "rogue.sh"
            make_passing_suite(unreg, "FIX-ROGUE-001")
            proc_unreg = subprocess.run(
                [
                    "python3",
                    script,
                    "--repo-root",
                    str(paths["root"]),
                    "--sha",
                    "deadbeef0003",
                    "--skip-prereqs",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_unreg.returncode, 1)
            rec_unreg = json.loads(proc_unreg.stdout.strip().splitlines()[-1])
            self.assertEqual(rec_unreg["refusal_cause"], "manifest_unregistered")

        # 4. Open kept owner -> exit 3 listing the open owner.
        with tempfile.TemporaryDirectory(prefix="fg-snp-open-") as tmp:
            paths = build_fixture_workspace(
                Path(tmp),
                owner_statuses={
                    "frankengit-owner-a": "closed",
                    "frankengit-owner-b": "open",
                    "frankengit-owner-excl": "open",
                },
            )
            proc_open = subprocess.run(
                [
                    "python3",
                    script,
                    "--repo-root",
                    str(paths["root"]),
                    "--sha",
                    "deadbeef0004",
                    "--skip-prereqs",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_open.returncode, 3, msg=proc_open.stderr + proc_open.stdout)
            self.assertIn("frankengit-owner-b", proc_open.stderr)
            rec_open = json.loads(proc_open.stdout.strip().splitlines()[-1])
            self.assertEqual(rec_open["outcome"], "dormant_open_owners")
            self.assertEqual(rec_open["owners_open"], ["frankengit-owner-b"])

    def test_closed_owner_campaigns_are_discovered_once(self) -> None:
        e2e = REPO_ROOT / "scripts/e2e"
        manifest = parse_manifest(e2e / "manifests/single-node.tsv")
        expected = {
            "repair/compaction_e2e": "frankengit-root-doctrine-x2mv.4.87",
            "checker/layer_constitution_gate": "frankengit-fg087-layer-checker-m1fv",
            "constitution/settled_decisions_gate": "frankengit-root-doctrine-x2mv.4.85",
            "obligations/runtime_evidence": "frankengit-fg011b-runtime-evidence-ng0l",
        }
        discovered = subprocess.run(
            [e2e / "run_all.sh", "--list"], cwd=REPO_ROOT, check=True,
            text=True, capture_output=True,
        )
        ids = [line.split("\t")[0] for line in discovered.stdout.splitlines()]
        for name, owner in expected.items():
            path = f"scripts/e2e/suites/{name}.sh"
            sid = derive_suite_id(path)
            rows = [r for r in manifest if r.owning_bead == owner and r.classification == "required"]
            self.assertEqual([(r.suite_id, r.script_path, r.proof_class, r.expected_terminal)
                              for r in rows], [(sid, path, "mechanism", "pass")])
            self.assertEqual(ids.count(sid), 1, sid)
            self.assertTrue(os.access(REPO_ROOT / path, os.X_OK), path)

    def test_repair_discovery_precedes_dormancy_in_either_order(self) -> None:
        for reverse in (False, True):
            with self.subTest(reverse=reverse), tempfile.TemporaryDirectory(prefix="fg-snp-repair-") as tmp:
                root = Path(tmp)
                paths = build_fixture_workspace(root, owner_statuses={
                    "frankengit-owner-a": "closed", "frankengit-owner-b": "open",
                    "frankengit-owner-excl": "open",
                })
                repair = root / "scripts/e2e/suites/repair/compaction_e2e.sh"
                repair.parent.mkdir()
                paths["suite_a"].rename(repair)
                rows = paths["manifest"].read_text().replace(
                    "suites-alpha-check_a", "suites-repair-compaction_e2e"
                ).replace("alpha/check_a.sh", "repair/compaction_e2e.sh").splitlines()
                paths["manifest"].write_text("\n".join(rows[::-1] if reverse else rows) + "\n")

                def run(code, cause, missing, passed):
                    p = subprocess.run(
                        ["python3", REPO_ROOT / "scripts/verify_release_single_node.py",
                         "--repo-root", root, "--sha", "fixture", "--skip-prereqs"],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(p.returncode, code, p.stderr + p.stdout)
                    rec = json.loads(p.stdout.splitlines()[-1])
                    self.assertEqual(rec["refusal_cause"], cause)
                    self.assertEqual(rec["suites_missing"], missing)
                    self.assertEqual(rec["suites_passed"], passed)
                    self.assertEqual(rec["owners_open"], ["frankengit-owner-b"])
                    return p.stderr

                run(3, "open_kept_owners", 0, 2)
                sibling = repair.with_name("other.sh")
                make_passing_suite(sibling, "FIX-OTHER")
                self.assertIn("unregistered:[suites-repair-other]",
                              run(1, "manifest_unregistered", 0, 0))
                sibling.unlink()
                repair.rename(sibling)
                err = run(1, "manifest_unregistered", 1, 0)
                self.assertIn("suites-repair-compaction_e2e appears renamed to suites-repair-other", err)
                sibling.rename(root / "parked.sh")
                for _ in range(2):
                    self.assertIn("missing:[suites-repair-compaction_e2e] unregistered:[]",
                                  run(1, "manifest_missing", 1, 0))
                # A killed suite must not inherit either of the first run's terminals.
                repair.write_text('#!/usr/bin/env bash\nkill -TERM "$$"\n')
                repair.chmod(0o755)
                run(1, "run_all_failed", 0, 1)
                (root / "parked.sh").replace(repair)
                run(3, "open_kept_owners", 0, 2)

    def test_derive_suite_id_matches_run_all(self) -> None:
        self.assertEqual(
            derive_suite_id("scripts/e2e/suites/release/single_node_profile.sh"),
            "suites-release-single_node_profile",
        )


if __name__ == "__main__":
    unittest.main()
