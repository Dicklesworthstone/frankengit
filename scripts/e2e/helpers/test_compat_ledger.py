#!/usr/bin/env python3
"""Unit tests for FG-090 compatibility-ledger generator (`compat_ledger.py`)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from scripts.e2e.helpers import compat_ledger as cl

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
REV_CUR = "a" * 40
REV_OLD = "b" * 40
TOOLCHAIN = "nightly-2026-08-31"
SHA_A = "1" * 64
SHA_B = "2" * 64

MINI_MD = """\
## Git transport, object, and repository semantics

| Surface | V1 target | Required semantics / oracle |
|---|---:|---|
| Smart HTTP `git-upload-pack` | required-v1 | upload |
| Partial clone / filters | required-v1 | filters |
| Archive generation | required-v1 subset | tar/zip |
| Signed push certificates | planned | certs |
| “Protocol v2 push” | explicitly-out-of-scope | none |

## Native ATP-Git transport

| Surface | Status | Boundary |
|---|---:|---|
| Ordinary Git fallback | required-v1 | fallback |

## Forge and ecosystem surfaces

| Surface | V1 target | Required semantics / oracle |
|---|---:|---|
| Git LFS batch API | required-v1 | lfs |
"""

MINI_TSV = """\
# franken-registry-v1
id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus
GCM-001\tgit_semantics\tSmart HTTP `git-upload-pack`\trequired-v1\tupload\tsingle-node,v1-full\tsuite/http_a.sh;suite/http_b.sh\te2e_ndjson\tDIV-TA-001\tfg090\tactive
GCM-002\tgit_semantics\tPartial clone / filters\trequired-v1\tupload\tsingle-node,v1-full\tsuite/filters.sh\te2e_ndjson\tDIV-TA-002\tfg090\tactive
GCM-003\tgit_semantics\tArchive generation\trequired-v1 subset\tobject\tv1-full\tnone\tnone\tnone\tfg090\tactive
GCM-004\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tnone\tnone\tnone\tnone\tfg098\tactive
GCM-005\tgit_semantics\t“Protocol v2 push”\texplicitly-out-of-scope\tout_of_scope\tnone\tnone\tnone\tnone\tfg090\tactive
GCM-006\tatp_git\tOrdinary Git fallback\trequired-v1\tatp\tsingle-node,v1-full\tsuite/atp.sh\te2e_ndjson\tnone\tfg088\tactive
GCM-007\tforge_ecosystem\tGit LFS batch API\trequired-v1\tlfs\tv1-full\tsuite/lfs.sh\te2e_ndjson\tnone\tfg053\tactive
"""


def make_pass(row_id: str, producer: str, sha: str = SHA_A, profile: str = "single-node") -> cl.ProducerVerdict:
    return cl.ProducerVerdict(
        row_id=row_id,
        producer_id=producer,
        verdict_kind="pass",
        revision=REV_CUR,
        toolchain=TOOLCHAIN,
        profile=profile,
        oracle_pin="git-2.54.0",
        client_version="git-2.54.0",
        artifact_path=f"evidence/{row_id}.ndjson",
        artifact_sha256=sha,
        assertions_total=10,
        assertions_passed=10,
        assertions_failed=0,
        assertions_skipped=0,
        assertions_unsupported=0,
    )


class TestCompatLedger(unittest.TestCase):
    def test_tier_a_requires_a_complete_run_and_the_recorded_child_bytes(self):
        """Exercise the receipt reader with a real runner, without claiming a Git comparison."""
        e2e = REPO_ROOT / "scripts/e2e"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            suite = root / "control.sh"
            suite.write_text(
                '#!/usr/bin/env bash\nset -euo pipefail\n. scripts/e2e/lib.sh\n'
                'fge_init tier-reader-control\nfge_phase assert\n'
                'fge_context fg_digest "$(fge_digest_file "$0")"\n'
                'fge_assert_file FG-000A-CTL-001 "$0" "fixture ran"\n'
            )
            suite.chmod(0o700)
            registry = root / "rows.tsv"
            registry.write_text(
                "id\tgcm_surfaces\tservice\ttransport\tprotocol\tobject_format\toperation\toracle_pin\towning_suite\n"
                f"FG-000A-CTL-001\tcontrol\t-\t-\t-\t-\t-\t-\t{suite}\n"
            )
            out = root / "run"
            subprocess.run([e2e / "run_all.sh", "--out", out, suite],
                           check=True, cwd=REPO_ROOT, capture_output=True, timeout=60)
            receipt = out / "receipt.ndjson"
            original = receipt.read_text().splitlines(keepends=True)
            command = [sys.executable, "-IB", e2e / "helpers/tier_a_receipt.py",
                       registry, receipt, suite, registry]

            def grade(expected):
                result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                data = json.loads(result.stdout)
                self.assertEqual(data["verdict"], "pass" if expected == 0 else "fail")
                self.assertEqual(data["rows"][0]["status"] == "pass", expected == 0)

            grade(0)
            binary = suite.read_bytes()
            suite.write_bytes(binary + b"# changed after the run\n")
            grade(1)
            suite.write_bytes(binary)
            receipt.write_text("".join(original[:-1]))
            grade(1)
            receipt.write_text("".join(original)[:-4])
            grade(1)
            for index, change in [(1, {"disposition": "containment"}), (1, {"run_id": "other"}),
                                  (0, {"env": {"revision": REV_OLD}}), (1, {"passed_ids": []}),
                                  (1, {"first_attempt_disposition": "failed"}), (2, {"status": "fail"})]:
                modified = original.copy()
                modified[index] = json.dumps({**json.loads(original[index]), **change}) + "\n"
                receipt.write_text("".join(modified))
                grade(1)
            receipt.write_text("".join(original))
            log = pathlib.Path(json.loads(original[1])["log_path"])
            with log.open("a") as child:
                child.write("\n")
            grade(1)

    def test_live_repo_57_row_three_way_parity(self) -> None:
        parity = cl.verify_three_way_rust_parity(REPO_ROOT)
        self.assertEqual(parity["row_count"], 57)
        self.assertEqual(len(parity["target_row_set_digest"]), 64)

    def test_target_parser_catches_missing_duplicate_orphan_and_bad_claim(self) -> None:
        rows, digest = cl.parse_and_verify_target_matrix(MINI_TSV, MINI_MD)
        self.assertEqual(len(rows), 7)
        self.assertEqual(len(digest), 64)

        missing = "\n".join(line for line in MINI_TSV.splitlines() if not line.startswith("GCM-007\t"))
        with self.assertRaises(cl.StructuralDefect) as ctx:
            cl.parse_and_verify_target_matrix(missing, MINI_MD)
        self.assertEqual(ctx.exception.code, "missing_target_rows")

        dup = MINI_TSV + "GCM-007\tforge_ecosystem\tGit LFS batch API\trequired-v1\tlfs\tv1-full\tsuite/lfs.sh\te2e_ndjson\tnone\tfg053\tactive\n"
        with self.assertRaises(cl.StructuralDefect) as ctx:
            cl.parse_and_verify_target_matrix(dup, MINI_MD)
        self.assertEqual(ctx.exception.code, "duplicate_row_id")

        orphan = MINI_TSV + "GCM-099\tforge_ecosystem\tGhost Surface\tplanned\tforge\tnone\tnone\tnone\tnone\tfg090\tactive\n"
        with self.assertRaises(cl.StructuralDefect) as ctx:
            cl.parse_and_verify_target_matrix(orphan, MINI_MD)
        self.assertEqual(ctx.exception.code, "orphan_ledger_row")

        bad_claim = MINI_TSV.replace(
            "GCM-004\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tnone",
            "GCM-004\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tsingle-node",
        )
        with self.assertRaises(cl.StructuralDefect) as ctx:
            cl.parse_and_verify_target_matrix(bad_claim, MINI_MD)
        self.assertEqual(ctx.exception.code, "non_v1_claimed")

    def test_lattice_demotion_and_all_planted_negatives(self) -> None:
        rows, digest = cl.parse_and_verify_target_matrix(MINI_TSV, MINI_MD)
        mat_sha = cl.sha256_bytes(MINI_MD.encode("utf-8"))

        v_div = make_pass("GCM-002", "suite/filters.sh", SHA_B)
        v_div.verdict_kind = "pass_with_accepted_divergence"
        v_div.observed_divergences = {"DIV-TA-002"}

        verdicts = [
            make_pass("GCM-001", "suite/http_a.sh", SHA_A),
            make_pass("GCM-001", "suite/http_b.sh", SHA_B),
            v_div,
            make_pass("GCM-006", "suite/atp.sh", SHA_A),
        ]
        clean = cl.generate_ledger(
            rows,
            digest,
            expected_revision=REV_CUR,
            expected_toolchain=TOOLCHAIN,
            selected_profile="single-node",
            matrix_sha256=mat_sha,
            verdicts=verdicts,
        )
        self.assertEqual(clean["release_gate"], "pass")
        self.assertEqual(len(clean["fg055_claim_records"]), 3)
        by_id = {r["id"]: r for r in clean["rows"]}
        self.assertEqual(by_id["GCM-001"]["status"], "present")
        self.assertEqual(by_id["GCM-002"]["status"], "accepted_divergence")
        self.assertEqual(by_id["GCM-004"]["status"], "unsupported")
        self.assertFalse(by_id["GCM-004"]["blocking_release"])

        # Permutation invariance.
        rev_clean = cl.generate_ledger(
            rows,
            digest,
            expected_revision=REV_CUR,
            expected_toolchain=TOOLCHAIN,
            selected_profile="single-node",
            matrix_sha256=mat_sha,
            verdicts=list(reversed(verdicts)),
        )
        self.assertEqual(clean["generated_row_set_digest"], rev_clean["generated_row_set_digest"])

        # Planted passing row whose corpus fails + zero-run + stale revision -> demote & block!
        prior = [
            {"id": r["id"], "status": r["status"], "revision": REV_CUR, "profile": "single-node"}
            for r in clean["rows"]
        ]
        v_fail = make_pass("GCM-001", "suite/http_b.sh", SHA_B)
        v_fail.verdict_kind = "fail"
        v_fail.assertions_failed = 1
        v_fail.bead_closed_hint = True

        v_zero = make_pass("GCM-002", "suite/filters.sh", SHA_B)
        v_zero.assertions_total = 0
        v_zero.assertions_passed = 0

        v_stale = make_pass("GCM-006", "suite/atp.sh", SHA_A)
        v_stale.revision = REV_OLD

        reg = cl.generate_ledger(
            rows,
            digest,
            expected_revision=REV_CUR,
            expected_toolchain=TOOLCHAIN,
            selected_profile="single-node",
            matrix_sha256=mat_sha,
            verdicts=[make_pass("GCM-001", "suite/http_a.sh", SHA_A), v_fail, v_zero, v_stale],
            prior_snapshot=prior,
        )
        self.assertEqual(reg["release_gate"], "incomplete")
        reg_by_id = {r["id"]: r for r in reg["rows"]}
        self.assertEqual(reg_by_id["GCM-001"]["status"], "partial")
        self.assertEqual(reg_by_id["GCM-001"]["claim_transition"], "demoted")
        self.assertEqual(reg_by_id["GCM-002"]["status"], "missing")
        self.assertEqual(reg_by_id["GCM-006"]["status"], "missing")

        # Hand-edited optimistic projection caught.
        with self.assertRaises(cl.StructuralDefect) as ctx:
            cl.verify_checked_in_projection(reg, prior)
        self.assertEqual(ctx.exception.code, "hand_edited_optimistic_status")

        # Planned row improperly promoted caught.
        bad_planned = [dict(item) for item in prior]
        for item in bad_planned:
            if item["id"] == "GCM-004":
                item["status"] = "present"
        with self.assertRaises(cl.StructuralDefect) as ctx:
            cl.verify_checked_in_projection(clean, bad_planned)
        self.assertEqual(ctx.exception.code, "planned_row_promoted")

    def test_ndjson_and_tier_a_parsers_plus_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            rows, _ = cl.parse_and_verify_target_matrix(
                (REPO_ROOT / "registries/compatibility_ledger.tsv").read_text(encoding="utf-8"),
                (REPO_ROOT / "docs/GIT_COMPATIBILITY_MATRIX.md").read_text(encoding="utf-8"),
                repo_root=REPO_ROOT,
            )
            # First-attempt fail followed by retry pass MUST preserve first-attempt fail!
            ndjson = td / "e2e.ndjson"
            ndjson.write_text(
                json.dumps(
                    {
                        "kind": "run_begin",
                        "script": "scripts/e2e/suites/node/tag_lifecycle.sh",
                        "env": {"revision": REV_CUR, "toolchain": TOOLCHAIN},
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "kind": "terminal",
                        "script": "scripts/e2e/suites/node/tag_lifecycle.sh",
                        "terminal": {
                            "status": "pass",
                            "first_attempt_status": "fail",
                            "assertions_discovered": 5,
                            "passed": 5,
                            "failed": 0,
                            "skipped": 0,
                            "unsupported": 0,
                            "zero_assertions": False,
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            verdicts = cl.parse_e2e_ndjson_artifact(ndjson, rows, profile="single-node")
            self.assertEqual(len(verdicts), 1)
            self.assertEqual(verdicts[0].verdict_kind, "fail")

            # Real Tier A receipt parser.
            receipt = td / "tier_a_receipt.json"
            receipt.write_text(
                json.dumps(
                    {
                        "schema": "frankengit.tier-a-receipt.v1",
                        "revision": REV_CUR,
                        "dirty": False,
                        "rows": [
                            {
                                "id": "TA-CLONE-SHA256",
                                "gcm_surfaces": "SHA-256 repositories;Annotated and lightweight tags",
                                "oracle_pin": "git-2.54.0",
                                "owning_suite": "scripts/e2e/suites/tier-a/git_daemon_differential.sh",
                                "status": "pass",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ta_verdicts = cl.parse_tier_a_receipt_artifact(
                receipt, rows, toolchain=TOOLCHAIN, profile="single-node"
            )
            self.assertTrue(any(v.row_id == "GCM-009" and v.verdict_kind == "pass" for v in ta_verdicts))

            # CLI exit code on partial input (no verdicts) -> EXIT_INCOMPLETE (2), NOT 0 and NOT 1.
            out_json = td / "ledger.json"
            rc = cl.main(["generate", "--repo-root", str(REPO_ROOT), "--out", str(out_json)])
            self.assertEqual(rc, cl.EXIT_INCOMPLETE)
            doc = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(doc["row_count"], 57)
            self.assertEqual(doc["release_gate"], "incomplete")


if __name__ == "__main__":
    unittest.main()
