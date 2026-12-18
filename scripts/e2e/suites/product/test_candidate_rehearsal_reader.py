#!/usr/bin/env python3
"""Unit tests for the independent candidate rehearsal oracle (frankengit-fxol)."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import candidate_rehearsal_reader as reader  # noqa: E402


def _write_child_log(
    path: Path,
    script_path: str,
    fg_sha: str,
    target: str,
    assertion_ids: list[str],
    *,
    attempt: int = 1,
    first_attempt_status: str = "pass",
    containment: str = "ok",
    cleanup_state: str = "ok",
    orphans: list[str] | None = None,
    cleanup_failures: list[str] | None = None,
    obligations_outstanding: int = 0,
    include_terminal: bool = True,
    extra_terminal: bool = False,
) -> str:
    records: list[dict] = [
        {
            "schema": "frankengit.e2e.v1",
            "kind": "run_begin",
            "attempt": attempt,
            "script": script_path,
            "env": {"target": target},
            "fields": {"fg_digest": fg_sha},
        }
    ]
    for aid in assertion_ids:
        records.append(
            {
                "schema": "frankengit.e2e.v1",
                "kind": "assert",
                "attempt": attempt,
                "script": script_path,
                "acceptance_id": aid,
                "result": {"status": "pass"},
                "env": {"target": target},
                "fields": {"fg_digest": fg_sha},
            }
        )
    dup_ids = sorted({a for a in assertion_ids if assertion_ids.count(a) > 1})
    term = {
        "schema": "frankengit.e2e.v1",
        "kind": "terminal",
        "attempt": attempt,
        "script": script_path,
        "env": {"target": target},
        "fields": {"fg_digest": fg_sha, "kind": "e2e-binary"},
        "result": {"status": "pass"},
        "obligations": {"outstanding": obligations_outstanding},
        "terminal": {
            "status": "pass",
            "exit_code": 0,
            "assertions_discovered": len(assertion_ids),
            "passed": len(assertion_ids),
            "failed": 0,
            "passed_ids": list(assertion_ids),
            "duplicate_ids": dup_ids,
            "first_attempt_status": first_attempt_status,
            "containment": containment,
            "cleanup_state": cleanup_state,
            "orphans": orphans or [],
            "cleanup_failures": cleanup_failures or [],
        },
    }
    if include_terminal:
        records.append(term)
    if extra_terminal:
        records.append(copy.deepcopy(term))
    payload = "".join(json.dumps(r) + "\n" for r in records).encode("utf-8")
    path.write_bytes(payload)
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


class CandidateRehearsalReaderTests(unittest.TestCase):
    FG_SHA = "a" * 64
    STALE_SHA = "b" * 64
    TARGET = "x86_64-unknown-linux-gnu"
    SUITES = ["suites-node-first_clone", "suites-repair-compaction_e2e"]

    def _build_bundle(
        self,
        root: Path,
        *,
        suite_specs: list[tuple[str, str, list[str], dict]] | None = None,
        candidate_sha: str | None = None,
        target: str | None = None,
        tamper_receipt_sha: bool = False,
        include_suite_terminal: bool = True,
        script_attempts_override: dict[str, tuple[int, str]] | None = None,
    ) -> tuple[dict, Path, Path, Path, str]:
        t = target or self.TARGET
        logs_dir = root / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        specs = suite_specs or [
            ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001", "CLONE-002"], {}),
            ("suites-repair-compaction_e2e", "scripts/e2e/suites/repair/compaction_e2e.sh", ["COMPACT-001", "COMPACT-002"], {}),
        ]
        s_ids = [sp[0] for sp in specs]
        run_id = "20261218T000000Z-1-deadbeef"
        rows: list[dict] = [
            {
                "schema": "frankengit.e2e.suite.v1",
                "seq": 1,
                "run_id": run_id,
                "kind": "suite_begin",
                "suite_profile": "single-node",
                "env": {"target": t},
            }
        ]
        summary_suites: list[dict] = []
        seq = 2
        for sid, spath, aids, child_kw in specs:
            c_fg = child_kw.pop("fg_sha", self.FG_SHA)
            child_file = logs_dir / f"{sid}.e2e.ndjson"
            ldigest = _write_child_log(child_file, spath, c_fg, t, aids, **child_kw)
            attempts, first_disp = (script_attempts_override or {}).get(sid, (1, "ok"))
            dup_ids = sorted({a for a in aids if aids.count(a) > 1})
            rows.append(
                {
                    "schema": "frankengit.e2e.suite.v1",
                    "seq": seq,
                    "run_id": run_id,
                    "kind": "suite_script",
                    "env": {"target": t},
                    "script_id": sid,
                    "script": spath,
                    "disposition": "ok",
                    "first_attempt_disposition": first_disp,
                    "attempts_run": attempts,
                    "exit_code": 0,
                    "evidence_kind": "e2e-binary",
                    "log_path": str(child_file),
                    "log_digest": ldigest,
                    "assertion_ids": aids,
                    "passed_ids": aids,
                    "failed_ids": [],
                    "duplicate_ids": dup_ids,
                }
            )
            seq += 1
            summary_suites.append(
                {
                    "suite_id": sid,
                    "owning_bead": "bead-" + sid,
                    "gate": "g2",
                    "declared_targets": "linux",
                    "proof_class": "mechanism",
                    "expected_terminal": "pass",
                    "env_target": t,
                    "actual_terminal": "pass",
                    "first_attempt_terminal": "pass",
                    "attempts_run": attempts,
                    "exit_code": 0,
                    "cleanup_state": "ok",
                    "orphans_count": 0,
                    "outstanding_obligations": 0,
                    "fg_digest": self.FG_SHA,
                    "log_path": str(child_file),
                    "log_digest": ldigest,
                }
            )
        if include_suite_terminal:
            rows.append(
                {
                    "schema": "frankengit.e2e.suite.v1",
                    "seq": seq,
                    "run_id": run_id,
                    "kind": "suite_terminal",
                    "env": {"target": t},
                    "status": "pass",
                    "selected": s_ids,
                    "started": s_ids,
                    "passed": s_ids,
                    "manifest_required": s_ids,
                    "failed_count": 0,
                    "missing_terminal_count": 0,
                    "zero_assertion_count": 0,
                    "duplicate_id_count": 0,
                    "containment_failed_count": 0,
                    "cleanup_failed_count": 0,
                    "flaky_count": 0,
                    "exit_mismatch_count": 0,
                    "timed_out_count": 0,
                    "cross_script_duplicate_ids": [],
                }
            )

        receipt = root / "retained-receipt.ndjson"
        receipt.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        rsha = hashlib.sha256(receipt.read_bytes()).hexdigest()
        pkg = root / "frankengit-candidate.tar.gz"
        pkg.write_bytes(b"candidate-archive-bytes")
        psha = hashlib.sha256(pkg.read_bytes()).hexdigest()
        summary = {
            "outcome": "pass",
            "declared_target": t,
            "suites_required": len(s_ids),
            "suites_passed": len(s_ids),
            "suites_missing": 0,
            "campaign": {
                "fg_sha256": candidate_sha or self.FG_SHA,
                "receipt": str(receipt),
                "receipt_sha256": ("f" * 64) if tamper_receipt_sha else rsha,
                "orphans_total": 0,
                "aborted_attempts": 0,
                "suites": summary_suites,
            },
        }
        return summary, receipt, logs_dir, pkg, psha

    def test_clean_bundle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary, receipt, logs_dir, pkg, psha = self._build_bundle(Path(tmp))
            errs = reader.verify_rehearsal_receipt(
                summary,
                receipt,
                suite_logs_dir=logs_dir,
                expected_suite_ids=self.SUITES,
                expected_candidate_sha256=self.FG_SHA,
                expected_target=self.TARGET,
                expected_package_sha256=psha,
                package_path=pkg,
            )
            self.assertEqual(errs, [])

    def test_equal_counts_with_wrong_id_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                Path(tmp),
                suite_specs=[
                    ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001"], {}),
                    ("suites-node-other_suite", "scripts/e2e/suites/node/other_suite.sh", ["OTHER-001"], {}),
                ],
            )
            errs = reader.verify_rehearsal_receipt(
                summary, receipt, suite_logs_dir=logs_dir,
                expected_suite_ids=self.SUITES,
                expected_candidate_sha256=self.FG_SHA,
                expected_target=self.TARGET,
                expected_package_sha256=psha,
                package_path=pkg,
            )
            self.assertTrue(any("suite ID set mismatch" in e for e in errs), errs)

    def test_missing_terminal_refused(self) -> None:
        for case in ("child", "suite"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                if case == "child":
                    summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                        Path(tmp),
                        suite_specs=[
                            ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001"], {"include_terminal": False}),
                            ("suites-repair-compaction_e2e", "scripts/e2e/suites/repair/compaction_e2e.sh", ["COMPACT-001"], {}),
                        ],
                    )
                else:
                    summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                        Path(tmp), include_suite_terminal=False
                    )
                errs = reader.verify_rehearsal_receipt(
                    summary, receipt, suite_logs_dir=logs_dir,
                    expected_suite_ids=self.SUITES,
                    expected_candidate_sha256=self.FG_SHA,
                    expected_target=self.TARGET,
                    expected_package_sha256=psha,
                    package_path=pkg,
                )
                self.assertTrue(any("missing terminal" in e for e in errs), errs)

    def test_stale_tool_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                Path(tmp),
                suite_specs=[
                    ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001"], {"fg_sha": self.STALE_SHA}),
                    ("suites-repair-compaction_e2e", "scripts/e2e/suites/repair/compaction_e2e.sh", ["COMPACT-001"], {}),
                ],
            )
            errs = reader.verify_rehearsal_receipt(
                summary, receipt, suite_logs_dir=logs_dir,
                expected_suite_ids=self.SUITES,
                expected_candidate_sha256=self.FG_SHA,
                expected_target=self.TARGET,
                expected_package_sha256=psha,
                package_path=pkg,
            )
            self.assertTrue(any("stale tool" in e for e in errs), errs)

    def test_duplicate_assertion_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                Path(tmp),
                suite_specs=[
                    ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001", "CLONE-001"], {}),
                    ("suites-repair-compaction_e2e", "scripts/e2e/suites/repair/compaction_e2e.sh", ["COMPACT-001"], {}),
                ],
            )
            errs = reader.verify_rehearsal_receipt(
                summary, receipt, suite_logs_dir=logs_dir,
                expected_suite_ids=self.SUITES,
                expected_candidate_sha256=self.FG_SHA,
                expected_target=self.TARGET,
                expected_package_sha256=psha,
                package_path=pkg,
            )
            self.assertTrue(any("duplicate assertions" in e for e in errs), errs)

    def test_interrupted_cleanup_refused(self) -> None:
        cases = [
            {"containment": "failed"},
            {"cleanup_state": "failed"},
            {"orphans": ["fg-orphan-99999"]},
            {"cleanup_failures": ["tmp_unlink_failed"]},
            {"obligations_outstanding": 1},
        ]
        for kw in cases:
            with self.subTest(case=kw), tempfile.TemporaryDirectory() as tmp:
                summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                    Path(tmp),
                    suite_specs=[
                        ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001"], dict(kw)),
                        ("suites-repair-compaction_e2e", "scripts/e2e/suites/repair/compaction_e2e.sh", ["COMPACT-001"], {}),
                    ],
                )
                errs = reader.verify_rehearsal_receipt(
                    summary, receipt, suite_logs_dir=logs_dir,
                    expected_suite_ids=self.SUITES,
                    expected_candidate_sha256=self.FG_SHA,
                    expected_target=self.TARGET,
                    expected_package_sha256=psha,
                    package_path=pkg,
                )
                self.assertTrue(len(errs) > 0, f"expected failure for {kw}")

    def test_late_retry_refused(self) -> None:
        for mode in ("attempt2", "first_fail", "extra_terminal", "suite_attempts"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                child_kw = {}
                script_ov = None
                if mode == "attempt2":
                    child_kw = {"attempt": 2}
                elif mode == "first_fail":
                    child_kw = {"first_attempt_status": "fail"}
                elif mode == "extra_terminal":
                    child_kw = {"extra_terminal": True}
                elif mode == "suite_attempts":
                    script_ov = {"suites-node-first_clone": (2, "failed")}
                summary, receipt, logs_dir, pkg, psha = self._build_bundle(
                    Path(tmp),
                    suite_specs=[
                        ("suites-node-first_clone", "scripts/e2e/suites/node/first_clone.sh", ["CLONE-001"], child_kw),
                        ("suites-repair-compaction_e2e", "scripts/e2e/suites/repair/compaction_e2e.sh", ["COMPACT-001"], {}),
                    ],
                    script_attempts_override=script_ov,
                )
                errs = reader.verify_rehearsal_receipt(
                    summary, receipt, suite_logs_dir=logs_dir,
                    expected_suite_ids=self.SUITES,
                    expected_candidate_sha256=self.FG_SHA,
                    expected_target=self.TARGET,
                    expected_package_sha256=psha,
                    package_path=pkg,
                )
                self.assertTrue(any("late retry" in e or "late-retry" in e for e in errs), errs)

    def test_package_target_and_receipt_tampering_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary, receipt, logs_dir, pkg, psha = self._build_bundle(Path(tmp), tamper_receipt_sha=True)
            errs = reader.verify_rehearsal_receipt(
                summary, receipt, suite_logs_dir=logs_dir,
                expected_suite_ids=self.SUITES,
                expected_candidate_sha256=self.FG_SHA,
                expected_target="aarch64-unknown-linux-gnu",
                expected_package_sha256="c" * 64,
                package_path=pkg,
            )
            self.assertTrue(any("receipt_sha256 mismatch" in e for e in errs), errs)
            self.assertTrue(any("declared_target mismatch" in e for e in errs), errs)
            self.assertTrue(any("package digest mismatch" in e for e in errs), errs)
            self.assertNotEqual(psha, "c" * 64)

    def test_registered_tuple_mismatch_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary, receipt, logs_dir, pkg, psha = self._build_bundle(root)
            manifest = root / "single-node.tsv"
            manifest.write_text(
                "# manifest\n"
                "suites-node-first_clone\tbead-suites-node-first_clone\tg2\tscripts/e2e/suites/node/first_clone.sh\tlinux\trequired\tmechanism\tpass\n"
                "suites-repair-compaction_e2e\tbead-suites-repair-compaction_e2e\tg3\tscripts/e2e/suites/repair/compaction_e2e.sh\tlinux\trequired\tmechanism\tpass\n",
                encoding="utf-8",
            )
            errs = reader.verify_rehearsal_receipt(
                summary,
                receipt,
                suite_logs_dir=logs_dir,
                manifest_path=manifest,
                expected_suite_ids=self.SUITES,
                expected_candidate_sha256=self.FG_SHA,
                expected_target=self.TARGET,
                expected_package_sha256=psha,
                package_path=pkg,
            )
            self.assertTrue(any("registered tuple mismatch" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
