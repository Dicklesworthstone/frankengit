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

import hashlib
import json
import os
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from single_node_campaign import NATIVE_SUITES
from verify_release_single_node import (
    BINDINGS_COLUMNS,
    BINDINGS_HEADER,
    DEFAULT_SUITE_TIMEOUT,
    FG091_BEAD_ID,
    ProfileValidationError,
    _scan_script_metadata,
    derive_suite_id,
    detect_host_target,
    load_beads_jsonl,
    parse_manifest,
    parse_release_profiles,
    parse_suite_bindings,
    resolve_oracle_receipt,
    resolve_oracle_root,
    sha256_file,
    verify_owner_graph,
    verify_suite_bindings,
    verify_target_applicability,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def write_beads_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(json.dumps(rec) + "\n")


def make_passing_suite(
    path: Path,
    aid: str,
    *,
    kind: str = "e2e-binary",
    bead: str | None = None,
    extra_setup: str = "",
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bead_line = f"fge_context bead {bead}\n" if bead else ""
    extra_block = f"{extra_setup}\n" if extra_setup else ""
    exec_line = "" if kind == "static-check" else "python3 -c 'import sys; sys.exit(0)'\n"
    path.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${{BASH_SOURCE[0]}}")/../.." && pwd)"
. "${{FGE_LIB:-$E2E_ROOT/lib.sh}}"
fge_init fixture-{aid.lower()}
fge_kind {kind}
{bead_line}{extra_block}{exec_line}fge_phase assert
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
    for name in (
        "build_reuse_campaign.sh",
        "security_program.sh",
        "search_generation_campaign.sh",
        "distributed_fault_matrix.sh",
        "cross_tenant_structural.sh",
        "cross_tenant_timing.sh",
    ):
        shutil.copy2(REPO_ROOT / "scripts" / "e2e" / name, e2e_dir / name)
    os.chmod(e2e_dir / "run_all.sh", 0o755)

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

    bindings = e2e_dir / "manifests" / "single-node.bindings.tsv"
    bindings.write_text(
        "\n".join(
            [
                BINDINGS_HEADER,
                "\t".join(BINDINGS_COLUMNS),
                "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary\t-\tdirect_script_unannotated\t-\t-",
                "suites-beta-check_b\tfrankengit-owner-b\tg0\tany\tmechanism\te2e-binary\t-\tdirect_script_unannotated\t-\t-",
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
        "bindings": bindings,
        "profiles": profiles,
        "beads": beads_jsonl,
        "run_all": e2e_dir / "run_all.sh",
        "suite_a": suite_a,
        "suite_b": suite_b,
    }


class TestSingleNodeReleaseProfile(unittest.TestCase):
    def diagnostic(self, root, *args, code=1):
        proc = subprocess.run(
            ["python3", REPO_ROOT / "scripts/verify_release_single_node.py",
             "--skip-prereqs", "--repo-root", root, "--sha", "fixture", *args],
            env={**os.environ, "FG_BIN": "/ambient/never-selected",
                 "VERIFY_ARTIFACT_DIR": str(root / "audit")},
            capture_output=True, text=True, timeout=40,
        )
        self.assertEqual(proc.returncode, code, proc.stderr[-1500:] + proc.stdout[-1500:])
        return json.loads(proc.stdout.splitlines()[-1])

    def test_graph_only_cannot_claim_suite_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            rec = self.diagnostic(root, "--graph-only", code=0)
            self.assertEqual(rec["outcome"], "graph_checked")

        # 5. All nine hollow bypass forms identified in frankengit-esdx rework audit MUST refuse fail-closed:
        hollow_cases = [
            (
                "readonly-fn-grep",
                "e2e-binary",
                [
                    "readonly T=crates/fgit-policy/tests/rollout_tests.rs",
                    'if grep -qF "fn some_test" "$T"; then fge_assert_eq HOLLOW-1 1 1 ok; fi',
                ],
            ),
            (
                "cargo-test-py-list",
                "cargo-test-wrapper",
                [
                    'python3 "$E2E_ROOT/helpers/cargo_test.py" -p fgit-identity --lib reauth:: -- --list',
                ],
            ),
            (
                "list-in-variable",
                "cargo-test-wrapper",
                [
                    'FLAGS="-- --list"',
                    "cargo test --locked -p fgit-identity --lib $FLAGS",
                ],
            ),
            (
                "cargo-test-no-run",
                "cargo-test-wrapper",
                [
                    "cargo test --locked --no-run -p fgit-identity --lib",
                ],
            ),
            (
                "rg-instead-of-grep",
                "e2e-binary",
                [
                    'if rg -q "fn some_test" crates/fgit-policy/tests/rollout_tests.rs; then fge_pass RG-1 ok; fi',
                ],
            ),
            (
                "grep-inside-function",
                "e2e-binary",
                [
                    "check_it() {",
                    '  grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs',
                    "}",
                    "check_it",
                ],
            ),
            (
                "constant-assertion-only",
                "e2e-binary",
                [
                    "fge_assert_eq CONST-1 ok ok 'pretended to run'",
                ],
            ),
            (
                "grep-plus-cargo-test-in-message",
                "e2e-binary",
                [
                    'if grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs; then',
                    '  fge_assert_eq MSG-1 ok ok "cargo test ran cleanly"',
                    "fi",
                ],
            ),
            (
                "grep-plus-fg-version",
                "e2e-binary",
                [
                    '"$FG_BIN" --version >/dev/null',
                    'grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs',
                ],
            ),
        ]
        for case_name, kind, body_lines in hollow_cases:
            with self.subTest(hollow_case=case_name):
                with tempfile.TemporaryDirectory(prefix=f"fg-esdx-{case_name}-") as tmp:
                    root = Path(tmp)
                    paths = build_fixture_workspace(root)
                    paths["suite_a"].write_text(
                        "\n".join(
                            [
                                "#!/usr/bin/env bash",
                                "set -euo pipefail",
                                "fge_init suites-alpha-check_a",
                                f"fge_kind {kind}",
                                "fge_context bead frankengit-owner-a",
                                *body_lines,
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    paths["bindings"].write_text(
                        paths["bindings"].read_text(encoding="utf-8").replace(
                            "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                            f"suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\t{kind}",
                        ),
                        encoding="utf-8",
                    )
                    rec = self.diagnostic(root, "--graph-only", code=1)
                    self.assertEqual(rec["outcome"], "refused", f"{case_name} should be refused")
                    self.assertEqual(rec["refusal_cause"], "vacuous_suite_theater", f"{case_name}: {rec}")

        # 6. Permitted twins: real `fg` subcommand, `cargo_test.py` without --list/--no-run,
        # `fge_smoke_campaign`, and legitimate `static-check` without Rust test-fn grep all pass!
        permitted_cases = [
            (
                "real-fg-subcommand",
                "e2e-binary",
                ['"$FG_BIN" doctor /tmp/store 00 00'],
            ),
            (
                "real-cargo-test-py",
                "cargo-test-wrapper",
                ['python3 "$E2E_ROOT/helpers/cargo_test.py" -p fgit-identity --lib reauth::'],
            ),
            (
                "smoke-campaign",
                "e2e-binary",
                ["fge_smoke_campaign source_review_smoke SMOKE-1 'runs real binary'"],
            ),
            (
                "legit-static-check",
                "static-check",
                ['grep -qF "LicenseRef-MIT" LICENSE'],
            ),
        ]
        for case_name, kind, body_lines in permitted_cases:
            with self.subTest(permitted_case=case_name):
                with tempfile.TemporaryDirectory(prefix=f"fg-esdx-ok-{case_name}-") as tmp:
                    root = Path(tmp)
                    paths = build_fixture_workspace(root)
                    paths["suite_a"].write_text(
                        "\n".join(
                            [
                                "#!/usr/bin/env bash",
                                "set -euo pipefail",
                                "fge_init suites-alpha-check_a",
                                f"fge_kind {kind}",
                                "fge_context bead frankengit-owner-a",
                                *body_lines,
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    paths["bindings"].write_text(
                        paths["bindings"].read_text(encoding="utf-8").replace(
                            "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                            f"suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\t{kind}",
                        ),
                        encoding="utf-8",
                    )
                    rec = self.diagnostic(root, "--graph-only", code=0)
                    self.assertEqual(rec["outcome"], "graph_checked", f"{case_name}: {rec}")
            self.assertEqual(rec["suites_passed"], 0)
            self.assertFalse(rec["release_evidence"])
            self.assertFalse((root / "audit").exists())

    def test_source_identity_and_resource_limits(self):
        from single_node_campaign import CampaignError, read_records, verify_source
        from verify_release_single_node import git_head_sha
        self.assertEqual(git_head_sha(REPO_ROOT), subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip())
        with self.assertRaisesRegex(CampaignError, "candidate_source_changed"):
            verify_source(REPO_ROOT, "0" * 40)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            self.assertEqual(self.diagnostic(root, "--timeout", "0")["refusal_cause"], "invalid_timeout")
            path = root / "test.ndjson"
            path.write_bytes(b'{"test":1}\n')
            self.assertEqual(read_records(path, 11)[0], [{"test": 1}])
            with self.assertRaisesRegex(CampaignError, "log_budget"):
                read_records(path, 10)

    def test_first_clone_requires_an_explicit_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "FG_BIN": "", "FGE_RUN_DIR": tmp}
            run = subprocess.run([REPO_ROOT / "scripts/e2e/suites/node/first_clone.sh"],
                                 capture_output=True, text=True, env=env, timeout=15)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("FG_BIN must name a prebuilt executable", run.stderr + run.stdout)

    def test_stock_suites_refuse_missing_receipt_before_launch(self):
        root = REPO_ROOT / "scripts/e2e"
        # Keep the original failures explicit. Also cover future users of
        # the launcher, without letting removal of a call erase its test.
        drivers = {root / "suites" / (name + ".sh") for name in (
            "admission/import_recovery", "benchmark/multicell_slo",
            "benchmark/perf_baseline", "node/command_time_policy",
            "node/first_clone", "node/first_push", "node/time_travel",
            "operator/entitlement_display", "recovery/source_backup_preflight",
            "release/install_single_node", "storage/stored_object_ceiling",
            "transport/second_push_url", "transport/ssh_git_compat",
            "transport/ssh_large_transfer", "transport/ssh_transport_security",
        )}
        drivers.add(root / "distributed_fault_matrix.sh")
        for script in root.rglob("*.sh"):
            if re.search(r'^\.\s+.*[/]oracle/suite\.sh"', script.read_text(), re.M):
                drivers.add(script)
        with tempfile.TemporaryDirectory() as tmp:
            for driver in sorted(drivers):
                with self.subTest(driver=driver.relative_to(root)):
                    run_dir = Path(tmp) / driver.stem
                    env = {**os.environ, "FGIT_ORACLE_ROOT": str(Path(tmp) / "absent"),
                           "FGE_RUN_DIR": str(run_dir), "FG_BIN": "",
                           "CARGO_TARGET_DIR": str(Path(tmp) / "private")}
                    run = subprocess.run(["bash", driver], env=env, capture_output=True,
                                         text=True, timeout=15)
                    self.assertEqual(run.returncode, 69, run.stderr)
                    self.assertIn("FGIT_ORACLE_UNAVAILABLE", run.stderr)
                    self.assertFalse(run_dir.exists(), "setup began without a receipt")

    def test_runtime_terminals_may_use_either_stream_but_must_be_unique(self):
        reader = REPO_ROOT / "scripts/e2e/helpers/runtime_lifecycle.awk"
        name = "live_ledger_service_drains_before_its_long_work_completes"
        ok = f"test {name} ... ok\n"
        with tempfile.TemporaryDirectory() as tmp:
            out, err = Path(tmp) / "stdout", Path(tmp) / "stderr"
            for stdout, stderr, expected in (
                (ok, "remote progress\n", 1), ("", ok, 1), (ok, ok, 2), ("", "", 0),
                (ok.replace("... ok", "... ignored"), "", 0),
                (ok.replace(name, name + "_other"), "test result: ok. 1 passed\n", 0),
                ("", "prefix: " + ok, 0),
            ):
                with self.subTest(stdout=stdout, stderr=stderr):
                    out.write_text(stdout)
                    err.write_text(stderr)
                    count = subprocess.check_output(
                        ["awk", "-v", f"name={name}", "-f", reader, out, err], text=True)
                    self.assertEqual(int(count), expected)
                    actual = subprocess.check_output([
                        "bash", "-euc", '. "$1"; shift; fge_count_libtest_successes "$@"',
                        "libtest", REPO_ROOT / "scripts/e2e/lib.sh", name, out, err,
                    ], text=True)
                    self.assertEqual(int(actual), expected)

    def test_receipt_storage_and_candidate_refusals_precede_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            (root / "audit").write_text("occupied")
            self.assertEqual(self.diagnostic(root)["refusal_cause"], "receipt_storage")
            (root / "audit").unlink()
            for path, cause in ((root / "missing", "candidate_missing"),
                                (paths["suite_a"], "candidate_digest_mismatch")):
                rec = self.diagnostic(root, "--diagnostic-fg", path,
                                      "--diagnostic-sha256", "1" * 64)
                self.assertEqual(rec["refusal_cause"], cause)
                self.assertEqual(rec["suites_passed"], 0)
            paths["suite_b"].unlink()
            rec = self.diagnostic(root, "--diagnostic-fg", root / "absent")
            self.assertEqual(rec["refusal_cause"], "manifest_missing")

    def test_retained_real_receipt_detects_corruption_and_stale_candidate(self):
        from single_node_campaign import CampaignError, validate_receipt
        with tempfile.TemporaryDirectory() as tmp:
            # Match the driver's canonical repo_root even under a symlinked TMPDIR.
            root = Path(tmp).resolve()
            paths = build_fixture_workspace(root)
            candidate = root / "fg"
            candidate.write_text("#!/bin/sh\nexit 17\n")
            candidate.chmod(0o700)
            args = ("--diagnostic-fg", candidate, "--diagnostic-sha256", sha256_file(candidate))
            rec = self.diagnostic(root, *args, code=0)
            self.assertFalse(rec["release_evidence"])
            self.assertEqual(rec["campaign"]["fg_sha256"], sha256_file(candidate))
            receipt = Path(rec["campaign"]["receipt"])
            self.assertEqual(rec["campaign"]["receipt_sha256"], sha256_file(receipt))
            manifest = parse_manifest(paths["manifest"])
            self.assertEqual(validate_receipt(receipt, root, manifest, "single-node"),
                             rec["campaign"]["receipt_sha256"])
            original = [json.loads(line) for line in receipt.read_text().splitlines()]
            planted = receipt.with_name("corrupt.ndjson")
            self.assertEqual(original[-1]["manifest_optional"], ["suites-alpha-optional_note"])
            self.assertIn("suites-alpha-optional_note", original[-1]["filtered"])
            for defect, cause in (
                ("selected", "receipt_selected"),
                ("started", "receipt_started"),
                ("passed", "receipt_passed"),
                ("manifest_required", "receipt_manifest_required"),
                ("duplicate", "receipt_terminal"),
                ("omitted", "receipt_terminal"),
                ("script", "receipt_scripts"),
                ("log", "child_log_digest"),
                ("zero", "receipt_passed"),
            ):
                rows = json.loads(json.dumps(original))
                if defect == "duplicate":
                    rows.append(rows[-1])
                elif defect == "omitted":
                    rows.pop()
                elif defect == "script":
                    rows[1]["script_id"] = rows[2]["script_id"]
                elif defect == "log":
                    rows[1]["log_digest"] = "sha256:" + "0" * 64
                elif defect == "zero":
                    rows[-1]["passed"] = []
                else:
                    rows[-1][defect][0] = "suites-alpha-optional_note"
                planted.write_text("".join(json.dumps(r) + "\n" for r in rows))
                with self.subTest(defect=defect), self.assertRaisesRegex(CampaignError, f"^{cause}$"):
                    validate_receipt(planted, root, manifest, "single-node")
            suite = paths["suite_a"]
            suite.write_text(suite.read_text().replace("fge_phase assert",
                'printf "changed" >> "$FG_BIN"\nfge_phase assert'))
            changed = self.diagnostic(root, *args)
            self.assertEqual(changed["refusal_cause"], "candidate_changed")
            self.assertNotEqual(changed["campaign"]["receipt"], str(receipt))
            self.assertEqual(sha256_file(receipt), rec["campaign"]["receipt_sha256"])

    def test_stop_request_prevents_retry_and_later_suites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            make_passing_suite(paths["suite_a"], "STOP-A", extra_setup=(
                'touch "$FGE_STOP_FILE"\nfge_fail STOP-REQUEST "draining this attempt"'
            ))
            out = root / "run"
            run = subprocess.run(
                [paths["run_all"], "--out", out, "--attempts", "2", paths["suite_a"], paths["suite_b"]],
                cwd=root, env={**os.environ, "FGE_STOP_FILE": str(root / "stop")},
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(run.returncode, 1, run.stderr)
            _, first, second, end = map(json.loads, (out / "receipt.ndjson").read_text().splitlines())
            self.assertEqual((first["attempts_run"], first["disposition"]), (1, "failed"))
            self.assertEqual(second["disposition"], "cancelled_before_start")
            self.assertEqual(end["status"], "fail")

    @unittest.skipUnless(shutil.which("setsid"), "process group assertions require setsid")
    def test_interrupting_runner_drains_the_active_group_and_writes_a_terminal(self):
        # A shell starts `command &` with SIGINT ignored, and Bash can't trap a signal it inherited that way.
        inherited = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, inherited)
        for sig, seconds in ((signal.SIGINT, 0), (signal.SIGTERM, 30)):
            with self.subTest(sig=sig), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = build_fixture_workspace(root)
                make_passing_suite(paths["suite_a"], "INT-A", extra_setup=(
                    'echo "$$" > leader\ntouch ready\nsleep 5'
                ))
                out = root / "run"
                with subprocess.Popen(
                    [paths["run_all"], "--out", out, "--timeout", str(seconds), "--attempts", "2",
                     paths["suite_a"], paths["suite_b"]],
                    cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True, text=True,
                ) as runner:
                    for _ in range(250):
                        if (root / "ready").exists() or runner.poll() is not None:
                            break
                        time.sleep(0.04)
                    self.assertTrue((root / "ready").exists())
                    leader = int((root / "leader").read_text())
                    runner.send_signal(sig)
                    _, err = runner.communicate(timeout=20)
                self.assertEqual(runner.returncode, 128 + sig, err[-500:])
                with self.assertRaises(ProcessLookupError):
                    os.killpg(leader, 0)
                _, first, second, end = map(json.loads, (out / "receipt.ndjson").read_text().splitlines())
                self.assertEqual(first["attempts_run"], 1)
                self.assertNotEqual(first["disposition"], "ok")
                self.assertEqual(second["disposition"], "cancelled_before_start")
                self.assertEqual((end["kind"], end["status"]), ("suite_terminal", "fail"))

    def test_cancelled_driver_retains_first_disposition_and_retry_is_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            suite = paths["suite_a"]
            original = suite.read_text()
            suite.write_text(original.replace("fge_phase assert",
                "touch ready\nfor i in {1..100}; do [[ -e continue ]] && break; sleep 0.05; done\nfge_phase assert"))
            env = {**os.environ, "VERIFY_ARTIFACT_DIR": str(root / "audit")}
            with subprocess.Popen(
                ["python3", REPO_ROOT / "scripts/verify_release_single_node.py",
                 "--skip-prereqs", "--repo-root", root, "--sha", "fixture"],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as driver:
                for _ in range(250):
                    if (root / "ready").exists() or driver.poll() is not None:
                        break
                    time.sleep(0.04)
                self.assertTrue((root / "ready").exists())
                driver.send_signal(signal.SIGTERM)
                (root / "continue").touch()
                out, err = driver.communicate(timeout=20)
            self.assertEqual(driver.returncode, 1, err[-500:])
            interrupted = json.loads(out.splitlines()[-1])
            self.assertEqual(interrupted["refusal_cause"], "campaign_cancelled")
            receipt = Path(interrupted["campaign"]["receipt"])
            before = receipt.read_bytes()
            self.assertNotIn("suites-beta-check_b", json.loads(before.splitlines()[-1])["started"])
            retry = self.diagnostic(root, code=0)
            self.assertEqual(retry["manifest_digest"], interrupted["manifest_digest"])
            self.assertEqual(retry["suites_passed"], 2)
            self.assertEqual(receipt.read_bytes(), before)

    def test_parsers_and_real_repo_consistency(self) -> None:
        profiles = parse_release_profiles(
            REPO_ROOT / "registries" / "release_profiles.tsv", "single-node"
        )
        manifest = parse_manifest(REPO_ROOT / "scripts" / "e2e" / "manifests" / "single-node.tsv")
        beads = load_beads_jsonl(REPO_ROOT / ".beads" / "issues.jsonl")
        bindings = parse_suite_bindings(
            REPO_ROOT / "scripts" / "e2e" / "manifests" / "single-node.bindings.tsv"
        )
        result = verify_owner_graph(profiles, manifest, beads)
        verify_suite_bindings(manifest, bindings, beads, REPO_ROOT)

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
        required = [r for r in manifest if r.classification == "required"]
        self.assertEqual(len(bindings), len(required))
        shared = {sid: b for sid, b in bindings.items() if b.attribution_kind == "shared"}
        fxol_shared = {
            "suites-release-dsr_release_contract",
            "suites-repair-storage_maintenance_e2e",
            "suites-security-resource_ceilings",
            "suites-treefs-export_crash",
        }
        p1rs_shared = {
            "suites-forge-issues_notifications",
            "suites-forge-pr_workflow_gaps",
            "suites-forge-release_attachment_records",
            "suites-forge-webhook_delivery",
            "suites-git-object-object_differential",
            "suites-pack-pack_differential",
            "suites-pack-pack_writer_roundtrip",
            "suites-smokes-candidate_review",
            "suites-smokes-source_review",
            "suites-tier-a-git_daemon_differential",
            "suites-transport-atp_transfer_e2e",
            "suites-transport-capability_parity",
            "suites-transport-smart_http_smoke",
            "suites-transport-ssh_git_compat",
            "suites-transport-stock_http_push_faults",
            "suites-transport-stock_push_verdicts",
            "suites-transport-stock_transport_capabilities",
            "suites-wire-shallow_partial_corpus",
            "suites-wire-submodule_gitlink",
            "suites-wire-uploadpack_differential",
        }
        self.assertEqual(set(shared), fxol_shared | p1rs_shared)
        for sid, b in shared.items():
            expected_consumer = "frankengit-fxol" if sid in fxol_shared else "frankengit-p1rs"
            self.assertEqual(b.consumer, expected_consumer, sid)
            self.assertNotEqual(b.attribution_reason, "-")
            self.assertNotEqual(b.script_bead, b.owning_bead)

        # Target applicability checks on real single-node manifest.
        host_linux = "x86_64-unknown-linux-gnu"
        t_triple = verify_target_applicability(manifest, host_linux, host_linux)
        self.assertEqual(t_triple.target_class, "linux")
        t_os = verify_target_applicability(manifest, "linux", host_linux)
        self.assertEqual(t_os.target_class, "linux")
        with self.assertRaises(ProfileValidationError) as ctx_mac:
            verify_target_applicability(manifest, "macos", "aarch64-apple-darwin")
        self.assertEqual(ctx_mac.exception.cause, "inapplicable_target")
        with self.assertRaises(ProfileValidationError) as ctx_host:
            verify_target_applicability(manifest, "aarch64-unknown-linux-gnu", host_linux)
        self.assertEqual(ctx_host.exception.cause, "incompatible_host_target")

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

    def test_search_generation_campaign_is_required_only_in_default_discovery(self) -> None:
        e2e = REPO_ROOT / "scripts/e2e"
        campaign = "search_generation_campaign"
        default = subprocess.run([e2e / "run_all.sh", "--list"], check=True,
                                 capture_output=True, text=True)
        self.assertEqual(default.stdout.splitlines().count(f"{campaign}\t{e2e}/{campaign}.sh"), 1)
        with tempfile.TemporaryDirectory(prefix="fg-search-discovery-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            fixture = root / "scripts/e2e"
            runner = fixture / "run_all.sh"
            isolated = subprocess.run([runner, "--list", "--dir", fixture / "suites/alpha"],
                                      check=True, capture_output=True, text=True)
            self.assertEqual([s.split("\t")[0] for s in isolated.stdout.splitlines()],
                             ["check_a", "optional_note"])
            selected = subprocess.run([runner, "--list", "--profile", "single-node"],
                                      check=True, capture_output=True, text=True)
            self.assertNotIn(campaign, selected.stdout)
            out = root / "receipts"
            subprocess.run([runner, "--profile", "single-node", "--out", out],
                           check=True, capture_output=True, text=True)
            terminal = json.loads((out / "receipt.ndjson").read_text().splitlines()[-1])
            for sid in (
                "build_reuse_campaign",
                "security_program",
                campaign,
                "distributed_fault_matrix",
                "cross_tenant_structural",
                "cross_tenant_timing",
            ):
                self.assertEqual(terminal["discovered"].count(sid), 1)
                self.assertIn(sid, terminal["filtered"])
                self.assertNotIn(sid, terminal["started"])
            (fixture / f"{campaign}.sh").chmod(0o644)
            missing = subprocess.run([runner, "--list"], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertIn(f"{campaign}.sh", missing.stderr)

    def test_distributed_fault_matrix_is_discovered_once_and_excluded_from_single_node(self) -> None:
        e2e = REPO_ROOT / "scripts/e2e"
        campaign = "distributed_fault_matrix"
        default = subprocess.run([e2e / "run_all.sh", "--list"], check=True,
                                 capture_output=True, text=True)
        self.assertEqual(default.stdout.splitlines().count(f"{campaign}\t{e2e}/{campaign}.sh"), 1)
        with tempfile.TemporaryDirectory(prefix="fg-dfm-discovery-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            fixture = root / "scripts/e2e"
            runner = fixture / "run_all.sh"
            selected = subprocess.run([runner, "--list", "--profile", "single-node"],
                                      check=True, capture_output=True, text=True)
            self.assertNotIn(campaign, selected.stdout)
            (fixture / f"{campaign}.sh").chmod(0o644)
            missing = subprocess.run([runner, "--list"], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertIn(f"{campaign}.sh", missing.stderr)

    def test_cross_tenant_campaigns_are_discovered_once_and_excluded_from_single_node(self) -> None:
        e2e = REPO_ROOT / "scripts/e2e"
        default = subprocess.run([e2e / "run_all.sh", "--list"], check=True,
                                 capture_output=True, text=True)
        cross_profile = subprocess.run(
            [e2e / "run_all.sh", "--list", "--profile", "cross_tenant"],
            check=True,
            capture_output=True,
            text=True,
        )
        for campaign in ("cross_tenant_structural", "cross_tenant_timing"):
            expected_line = f"{campaign}\t{e2e}/{campaign}.sh"
            self.assertEqual(default.stdout.splitlines().count(expected_line), 1)
            self.assertEqual(cross_profile.stdout.splitlines().count(expected_line), 1)
        with tempfile.TemporaryDirectory(prefix="fg-ct-discovery-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            fixture = root / "scripts/e2e"
            runner = fixture / "run_all.sh"
            selected = subprocess.run([runner, "--list", "--profile", "single-node"],
                                      check=True, capture_output=True, text=True)
            self.assertNotIn("cross_tenant_structural", selected.stdout)
            self.assertNotIn("cross_tenant_timing", selected.stdout)
            (fixture / "cross_tenant_structural.sh").chmod(0o644)
            missing = subprocess.run([runner, "--list"], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertIn("cross_tenant_structural.sh", missing.stderr)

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
                # Exercise the native-path digest handshake in this fixture
                # with an explicitly pinned interpreter, never ambient fg.
                repair.write_text(repair.read_text().replace("fge_phase assert",
                    'fge_context fg_digest "$(fge_digest_file "$FG_BIN")"\n'
                    'fge_phase assert\nfge_assert_cmd FIX-INTERPRETER "run the supplied interpreter" "$FG_BIN" -V'))
                rows = paths["manifest"].read_text().replace(
                    "suites-alpha-check_a", "suites-repair-compaction_e2e"
                ).replace("alpha/check_a.sh", "repair/compaction_e2e.sh").splitlines()
                paths["manifest"].write_text("\n".join(rows[::-1] if reverse else rows) + "\n")
                paths["bindings"].write_text(
                    paths["bindings"].read_text().replace(
                        "suites-alpha-check_a", "suites-repair-compaction_e2e"
                    )
                )

                def run(code, cause, missing, passed):
                    p = subprocess.run(
                        ["python3", REPO_ROOT / "scripts/verify_release_single_node.py",
                         "--repo-root", root, "--sha", "fixture", "--skip-prereqs",
                         "--diagnostic-fg", sys.executable,
                         "--diagnostic-sha256", sha256_file(Path(sys.executable))],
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

    def test_seven_reproduced_controls_plus_gate_target_and_equal_size_substitution(self) -> None:
        """Exercise all 7 December 11 fixture controls + unknown gate, inapplicable/incompatible targets,
        and equal-size owner substitution via the real CLI driver and real shell runner."""
        # 1. Clean baseline -> pass with 2/2 suites and preserved per-suite claim/method/target records.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-clean-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            rec = self.diagnostic(root, code=0)
            self.assertEqual(rec["outcome"], "pass")
            self.assertIsNone(rec["refusal_cause"])
            self.assertEqual(rec["suites_passed"], 2)
            self.assertEqual(rec["bindings_digest"], sha256_file(paths["bindings"]))
            suites = {s["suite_id"]: s for s in rec["campaign"]["suites"]}
            self.assertEqual(set(suites), {"suites-alpha-check_a", "suites-beta-check_b"})
            self.assertEqual(suites["suites-alpha-check_a"]["owning_bead"], "frankengit-owner-a")
            self.assertEqual(suites["suites-alpha-check_a"]["proof_class"], "mechanism")
            self.assertEqual(suites["suites-alpha-check_a"]["actual_evidence_kind"], "e2e-binary")
            self.assertEqual(suites["suites-alpha-check_a"]["expected_evidence_kinds"], ["e2e-binary"])
            self.assertEqual(suites["suites-alpha-check_a"]["declared_targets"], "any")
            self.assertEqual(suites["suites-alpha-check_a"]["passed_assertions"], 1)
            self.assertEqual(suites["suites-alpha-check_a"]["orphans_count"], 0)
            self.assertEqual(suites["suites-alpha-check_a"]["outstanding_obligations"], 0)

        # 2. Swap both retained owners across their required rows -> owner_binding_mismatch, 0 suites.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-swap-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            text = paths["manifest"].read_text(encoding="utf-8")
            swapped = (
                text.replace("frankengit-owner-a", "__TMP_OWNER__")
                .replace("frankengit-owner-b", "frankengit-owner-a")
                .replace("__TMP_OWNER__", "frankengit-owner-b")
            )
            paths["manifest"].write_text(swapped, encoding="utf-8")
            rec = self.diagnostic(root, code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "owner_binding_mismatch")
            self.assertEqual(rec["suites_passed"], 0)

        # 3. Unknown proof class (and benchmark on required row) -> invalid_proof_class, 0 suites.
        for bad_proof in ("magic_proof", "benchmark"):
            with self.subTest(bad_proof=bad_proof), tempfile.TemporaryDirectory(prefix="fg-d8bn-proof-") as tmp:
                root = Path(tmp)
                paths = build_fixture_workspace(root)
                paths["manifest"].write_text(
                    paths["manifest"].read_text().replace("\tmechanism\tpass", f"\t{bad_proof}\tpass", 1),
                    encoding="utf-8",
                )
                rec = self.diagnostic(root, code=1)
                self.assertEqual(rec["outcome"], "refused")
                self.assertEqual(rec["refusal_cause"], "invalid_proof_class")
                self.assertEqual(rec["suites_passed"], 0)

        # 4. Unknown target (and invalid any,linux mix) -> invalid_target, 0 suites.
        for bad_target in ("solaris", "any,linux"):
            with self.subTest(bad_target=bad_target), tempfile.TemporaryDirectory(prefix="fg-d8bn-target-") as tmp:
                root = Path(tmp)
                paths = build_fixture_workspace(root)
                paths["manifest"].write_text(
                    paths["manifest"].read_text().replace("\tany\trequired", f"\t{bad_target}\trequired", 1),
                    encoding="utf-8",
                )
                rec = self.diagnostic(root, code=1)
                self.assertEqual(rec["outcome"], "refused")
                self.assertEqual(rec["refusal_cause"], "invalid_target")
                self.assertEqual(rec["suites_passed"], 0)

        # 5. Unattainable expected terminal on required row vs unknown terminal -> refused before execution.
        for bad_term, expected_cause in (
            ("unsupported", "unattainable_expected_terminal"),
            ("fail", "unattainable_expected_terminal"),
            ("bogus_term", "invalid_expected_terminal"),
        ):
            with self.subTest(bad_term=bad_term), tempfile.TemporaryDirectory(prefix="fg-d8bn-term-") as tmp:
                root = Path(tmp)
                paths = build_fixture_workspace(root)
                paths["manifest"].write_text(
                    paths["manifest"].read_text().replace("\tmechanism\tpass", f"\tmechanism\t{bad_term}", 1),
                    encoding="utf-8",
                )
                rec = self.diagnostic(root, code=1)
                self.assertEqual(rec["outcome"], "refused")
                self.assertEqual(rec["refusal_cause"], expected_cause)
                self.assertEqual(rec["suites_passed"], 0)

        # 6. Duplicate suite ID -> duplicate_suite_id, 0 suites.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-dup-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            lines = paths["manifest"].read_text().splitlines()
            lines.append(lines[1])
            paths["manifest"].write_text("\n".join(lines) + "\n", encoding="utf-8")
            rec = self.diagnostic(root, code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "duplicate_suite_id")
            self.assertEqual(rec["suites_passed"], 0)

        # 7. Graph only -> graph_checked, 0 suites executed, release_evidence=False.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-graph-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            rec = self.diagnostic(root, "--graph-only", code=0)
            self.assertEqual(rec["outcome"], "graph_checked")

        # 5. All nine hollow bypass forms identified in frankengit-esdx rework audit MUST refuse fail-closed:
        hollow_cases = [
            (
                "readonly-fn-grep",
                "e2e-binary",
                [
                    "readonly T=crates/fgit-policy/tests/rollout_tests.rs",
                    'if grep -qF "fn some_test" "$T"; then fge_assert_eq HOLLOW-1 1 1 ok; fi',
                ],
            ),
            (
                "cargo-test-py-list",
                "cargo-test-wrapper",
                [
                    'python3 "$E2E_ROOT/helpers/cargo_test.py" -p fgit-identity --lib reauth:: -- --list',
                ],
            ),
            (
                "list-in-variable",
                "cargo-test-wrapper",
                [
                    'FLAGS="-- --list"',
                    "cargo test --locked -p fgit-identity --lib $FLAGS",
                ],
            ),
            (
                "cargo-test-no-run",
                "cargo-test-wrapper",
                [
                    "cargo test --locked --no-run -p fgit-identity --lib",
                ],
            ),
            (
                "rg-instead-of-grep",
                "e2e-binary",
                [
                    'if rg -q "fn some_test" crates/fgit-policy/tests/rollout_tests.rs; then fge_pass RG-1 ok; fi',
                ],
            ),
            (
                "grep-inside-function",
                "e2e-binary",
                [
                    "check_it() {",
                    '  grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs',
                    "}",
                    "check_it",
                ],
            ),
            (
                "constant-assertion-only",
                "e2e-binary",
                [
                    "fge_assert_eq CONST-1 ok ok 'pretended to run'",
                ],
            ),
            (
                "grep-plus-cargo-test-in-message",
                "e2e-binary",
                [
                    'if grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs; then',
                    '  fge_assert_eq MSG-1 ok ok "cargo test ran cleanly"',
                    "fi",
                ],
            ),
            (
                "grep-plus-fg-version",
                "e2e-binary",
                [
                    '"$FG_BIN" --version >/dev/null',
                    'grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs',
                ],
            ),
        ]
        for case_name, kind, body_lines in hollow_cases:
            with self.subTest(hollow_case=case_name):
                with tempfile.TemporaryDirectory(prefix=f"fg-esdx-{case_name}-") as tmp:
                    root = Path(tmp)
                    paths = build_fixture_workspace(root)
                    paths["suite_a"].write_text(
                        "\n".join(
                            [
                                "#!/usr/bin/env bash",
                                "set -euo pipefail",
                                "fge_init suites-alpha-check_a",
                                f"fge_kind {kind}",
                                "fge_context bead frankengit-owner-a",
                                *body_lines,
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    paths["bindings"].write_text(
                        paths["bindings"].read_text(encoding="utf-8").replace(
                            "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                            f"suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\t{kind}",
                        ),
                        encoding="utf-8",
                    )
                    rec = self.diagnostic(root, "--graph-only", code=1)
                    self.assertEqual(rec["outcome"], "refused", f"{case_name} should be refused")
                    self.assertEqual(rec["refusal_cause"], "vacuous_suite_theater", f"{case_name}: {rec}")

        # 6. Permitted twins: real `fg` subcommand, `cargo_test.py` without --list/--no-run,
        # `fge_smoke_campaign`, and legitimate `static-check` without Rust test-fn grep all pass!
        permitted_cases = [
            (
                "real-fg-subcommand",
                "e2e-binary",
                ['"$FG_BIN" doctor /tmp/store 00 00'],
            ),
            (
                "real-cargo-test-py",
                "cargo-test-wrapper",
                ['python3 "$E2E_ROOT/helpers/cargo_test.py" -p fgit-identity --lib reauth::'],
            ),
            (
                "smoke-campaign",
                "e2e-binary",
                ["fge_smoke_campaign source_review_smoke SMOKE-1 'runs real binary'"],
            ),
            (
                "legit-static-check",
                "static-check",
                ['grep -qF "LicenseRef-MIT" LICENSE'],
            ),
        ]
        for case_name, kind, body_lines in permitted_cases:
            with self.subTest(permitted_case=case_name):
                with tempfile.TemporaryDirectory(prefix=f"fg-esdx-ok-{case_name}-") as tmp:
                    root = Path(tmp)
                    paths = build_fixture_workspace(root)
                    paths["suite_a"].write_text(
                        "\n".join(
                            [
                                "#!/usr/bin/env bash",
                                "set -euo pipefail",
                                "fge_init suites-alpha-check_a",
                                f"fge_kind {kind}",
                                "fge_context bead frankengit-owner-a",
                                *body_lines,
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    paths["bindings"].write_text(
                        paths["bindings"].read_text(encoding="utf-8").replace(
                            "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                            f"suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\t{kind}",
                        ),
                        encoding="utf-8",
                    )
                    rec = self.diagnostic(root, "--graph-only", code=0)
                    self.assertEqual(rec["outcome"], "graph_checked", f"{case_name}: {rec}")
            self.assertEqual(rec["suites_passed"], 0)
            self.assertFalse(rec["release_evidence"])

        # 8. Unknown gate (and optional-only gate 'single-node' on required row) -> invalid_gate.
        for bad_gate in ("g99", "single-node"):
            with self.subTest(bad_gate=bad_gate), tempfile.TemporaryDirectory(prefix="fg-d8bn-gate-") as tmp:
                root = Path(tmp)
                paths = build_fixture_workspace(root)
                paths["manifest"].write_text(
                    paths["manifest"].read_text().replace("\tg0\t", f"\t{bad_gate}\t", 1),
                    encoding="utf-8",
                )
                rec = self.diagnostic(root, code=1)
                self.assertEqual(rec["outcome"], "refused")
                self.assertEqual(rec["refusal_cause"], "invalid_gate")
                self.assertEqual(rec["suites_passed"], 0)

        # 9. Valid but inapplicable target (linux suite targeted at macos / aarch64-apple-darwin).
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-inapp-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            paths["manifest"].write_text(
                paths["manifest"].read_text().replace("\tany\trequired", "\tlinux\trequired", 1),
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text().replace("\tany\tmechanism", "\tlinux\tmechanism", 1),
                encoding="utf-8",
            )
            for target_arg in ("macos", "aarch64-apple-darwin"):
                rec = self.diagnostic(
                    root, "--target", target_arg, "--host-target", "aarch64-apple-darwin", code=1
                )
                self.assertEqual(rec["outcome"], "refused")
                self.assertEqual(rec["refusal_cause"], "inapplicable_target")
                self.assertEqual(rec["suites_passed"], 0)

        # 10. Valid host paired with incompatible target -> incompatible_host_target.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-incompat-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            for target_arg in ("aarch64-unknown-linux-gnu", "macos"):
                rec = self.diagnostic(
                    root,
                    "--target",
                    target_arg,
                    "--host-target",
                    "x86_64-unknown-linux-gnu",
                    code=1,
                )
                self.assertEqual(rec["outcome"], "refused")
                self.assertEqual(rec["refusal_cause"], "incompatible_host_target")
                self.assertEqual(rec["suites_passed"], 0)

        # 11. Equal-size owner substitution (2 owners, 2 suites, one owner swapped for impostor).
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-subst-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            beads = load_beads_jsonl(paths["beads"])
            beads["frankengit-owner-impostor"] = {
                "id": "frankengit-owner-impostor",
                "title": "Impostor",
                "status": "closed",
            }
            write_beads_jsonl(paths["beads"], list(beads.values()))
            # (a) Manifest-only substitution.
            paths["manifest"].write_text(
                paths["manifest"].read_text().replace("frankengit-owner-b", "frankengit-owner-impostor"),
                encoding="utf-8",
            )
            rec = self.diagnostic(root, code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "substituted_owner")
            self.assertEqual(rec["suites_passed"], 0)
            # (b) Manifest + registry + bindings substitution against unchanged FG-091 gate.
            paths["profiles"].write_text(
                paths["profiles"].read_text().replace("frankengit-owner-b", "frankengit-owner-impostor"),
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text().replace("frankengit-owner-b", "frankengit-owner-impostor"),
                encoding="utf-8",
            )
            rec2 = self.diagnostic(root, code=1)
            self.assertEqual(rec2["outcome"], "refused")
            self.assertEqual(rec2["refusal_cause"], "substituted_owner")
            self.assertEqual(rec2["suites_passed"], 0)

    def test_shared_attribution_reviewed_vs_unreviewed_and_evidence_kind_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-shared-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            beads = load_beads_jsonl(paths["beads"])
            beads["frankengit-child-a"] = {"id": "frankengit-child-a", "title": "Child A", "status": "closed"}
            beads["frankengit-fxol"] = {"id": "frankengit-fxol", "title": "Consumer", "status": "open"}
            write_beads_jsonl(paths["beads"], list(beads.values()))

            # Suite A emits child bead frankengit-child-a; Suite B is valid static-check for mechanism.
            make_passing_suite(paths["suite_a"], "FIX-A-001", kind="e2e-binary", bead="frankengit-child-a")
            make_passing_suite(paths["suite_b"], "FIX-B-001", kind="static-check", bead="frankengit-owner-b")

            # (a) Unreviewed shared attribution -> refused statically before execution.
            rec_unrev = self.diagnostic(root, code=1)
            self.assertEqual(rec_unrev["outcome"], "refused")
            self.assertEqual(rec_unrev["refusal_cause"], "unreviewed_shared_attribution")
            self.assertEqual(rec_unrev["suites_passed"], 0)

            # (b) Reviewed shared attribution + valid static-check mechanism -> passes with full metadata.
            paths["bindings"].write_text(
                "\n".join(
                    [
                        BINDINGS_HEADER,
                        "\t".join(BINDINGS_COLUMNS),
                        "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary\tfrankengit-child-a\tshared\tchild_blocker_evidence: child-a covers owner-a\tfrankengit-fxol",
                        "suites-beta-check_b\tfrankengit-owner-b\tg0\tany\tmechanism\tstatic-check\tfrankengit-owner-b\tdirect\t-\t-",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rec_ok = self.diagnostic(root, code=0)
            self.assertEqual(rec_ok["outcome"], "pass")
            self.assertEqual(rec_ok["suites_passed"], 2)
            suites = {s["suite_id"]: s for s in rec_ok["campaign"]["suites"]}
            sa = suites["suites-alpha-check_a"]
            sb = suites["suites-beta-check_b"]
            self.assertEqual(sa["attribution_kind"], "shared")
            self.assertEqual(sa["owning_bead"], "frankengit-owner-a")
            self.assertEqual(sa["script_bead"], "frankengit-child-a")
            self.assertEqual(sa["actual_bead"], "frankengit-child-a")
            self.assertEqual(sa["consumer"], "frankengit-fxol")
            self.assertIn("child_blocker_evidence", sa["attribution_reason"])
            self.assertEqual(sb["actual_evidence_kind"], "static-check")
            self.assertEqual(sb["attribution_kind"], "direct")

            # (c) Incomplete shared attribution (missing reason) -> invalid_shared_attribution.
            paths["bindings"].write_text(
                paths["bindings"].read_text().replace("child_blocker_evidence: child-a covers owner-a", "-"),
                encoding="utf-8",
            )
            rec_inc = self.diagnostic(root, code=1)
            self.assertEqual(rec_inc["refusal_cause"], "invalid_shared_attribution")

            # (d) Restore valid binding, then test runtime dynamic spoofing of fge_context bead.
            paths["bindings"].write_text(
                "\n".join(
                    [
                        BINDINGS_HEADER,
                        "\t".join(BINDINGS_COLUMNS),
                        "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary\tfrankengit-child-a\tshared\tchild_blocker_evidence: child-a covers owner-a\tfrankengit-fxol",
                        "suites-beta-check_b\tfrankengit-owner-b\tg0\tany\tmechanism\tstatic-check\tfrankengit-owner-b\tdirect\t-\t-",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            make_passing_suite(
                paths["suite_a"],
                "FIX-A-001",
                kind="e2e-binary",
                extra_setup='DYN_BEAD="frankengit-rogue-child"\nfge_context bead "$DYN_BEAD"',
            )
            rec_dyn_bead = self.diagnostic(root, code=1)
            self.assertEqual(rec_dyn_bead["refusal_cause"], "unreviewed_shared_attribution")
            self.assertEqual(rec_dyn_bead["suites_passed"], 0)

            # (e) Restore valid bead, then test static AND runtime dynamic evidence_kind mismatch.
            make_passing_suite(paths["suite_a"], "FIX-A-001", kind="static-check", bead="frankengit-child-a")
            rec_static_kind = self.diagnostic(root, code=1)
            self.assertEqual(rec_static_kind["refusal_cause"], "evidence_kind_mismatch")
            self.assertEqual(rec_static_kind["suites_passed"], 0)

            make_passing_suite(
                paths["suite_a"],
                "FIX-A-001",
                kind='"$DYN_KIND"',
                bead="frankengit-child-a",
                extra_setup="",
            )
            paths["suite_a"].write_text(
                paths["suite_a"].read_text().replace(
                    'fge_kind "$DYN_KIND"',
                    'DYN_KIND="static-check"\nfge_kind "$DYN_KIND"',
                ),
                encoding="utf-8",
            )
            rec_dyn_kind = self.diagnostic(root, code=1)
            self.assertEqual(rec_dyn_kind["refusal_cause"], "evidence_kind_mismatch")
            self.assertEqual(rec_dyn_kind["suites_passed"], 0)

            # (f) Invalid proof_class <-> evidence_kind pairing in bindings (static-check for security).
            bad_bind = root / "bad.bindings.tsv"
            bad_bind.write_text(
                "\n".join(
                    [
                        BINDINGS_HEADER,
                        "\t".join(BINDINGS_COLUMNS),
                        "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tsecurity\tstatic-check\t-\tdirect_script_unannotated\t-\t-",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ProfileValidationError) as ctx_map:
                parse_suite_bindings(bad_bind)
            self.assertEqual(ctx_map.exception.cause, "invalid_evidence_mapping")

    def test_two_target_declarations_preserve_per_suite_results(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-targets-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            host = detect_host_target()
            os_class = "linux" if "linux" in host else "macos" if "darwin" in host else "windows"
            records = []
            for target_decl in (host, os_class):
                rec = self.diagnostic(root, "--target", target_decl, code=0)
                self.assertEqual(rec["outcome"], "pass")
                self.assertEqual(rec["declared_target"], target_decl)
                self.assertEqual(rec["target_class"], os_class)
                self.assertEqual(rec["host_target"], host)
                self.assertEqual(rec["suites_passed"], 2)
                for s in rec["campaign"]["suites"]:
                    self.assertEqual(s["env_target"], target_decl)
                    self.assertEqual(s["actual_evidence_kind"], "e2e-binary")
                    self.assertEqual(s["actual_terminal"], "pass")
                records.append(rec)
            self.assertNotEqual(records[0]["campaign"]["receipt"], records[1]["campaign"]["receipt"])
            self.assertEqual(records[0]["manifest_digest"], records[1]["manifest_digest"])
            self.assertEqual(records[0]["bindings_digest"], records[1]["bindings_digest"])
            self.assertEqual(records[0]["bindings_digest"], sha256_file(paths["bindings"]))

    def test_cancellation_between_validation_and_execution_and_retry_distinguishes_changed_bindings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-preexec-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            wrapper = root / "run_all_wrap.sh"
            wrapper.write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  if [[ "$arg" == "--list" ]]; then
    touch "{root}/post_val.ready"
    for i in {{1..200}}; do
      [[ -e "{root}/continue" ]] && break
      sleep 0.02
    done
    break
  fi
done
exec "{paths['run_all']}" "$@"
""",
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
            env = {**os.environ, "VERIFY_ARTIFACT_DIR": str(root / "audit")}
            with subprocess.Popen(
                [
                    "python3",
                    REPO_ROOT / "scripts/verify_release_single_node.py",
                    "--skip-prereqs",
                    "--repo-root",
                    root,
                    "--run-all",
                    wrapper,
                    "--sha",
                    "fixture",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as driver:
                for _ in range(250):
                    if (root / "post_val.ready").exists() or driver.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue((root / "post_val.ready").exists())
                driver.send_signal(signal.SIGTERM)
                (root / "continue").touch()
                out, err = driver.communicate(timeout=20)
            self.assertEqual(driver.returncode, 1, err[-1000:])
            cancelled = json.loads(out.splitlines()[-1])
            self.assertEqual(cancelled["outcome"], "failed")
            self.assertEqual(cancelled["refusal_cause"], "campaign_cancelled")
            self.assertEqual(cancelled["campaign"]["cancelled_stage"], "pre_execution")
            self.assertEqual(cancelled["suites_passed"], 0)
            self.assertFalse((root / "audit").exists())

            # Retry with the exact same manifest and bindings -> clean pass.
            retry = self.diagnostic(root, code=0)
            self.assertEqual(retry["outcome"], "pass")
            self.assertEqual(retry["suites_passed"], 2)
            self.assertEqual(retry["manifest_digest"], cancelled["manifest_digest"])
            self.assertEqual(retry["bindings_digest"], cancelled["bindings_digest"])

            # Distinguish mid-run bindings mutation -> bindings_changed.
            orig_suite_a = paths["suite_a"].read_text(encoding="utf-8")
            orig_bindings = paths["bindings"].read_text(encoding="utf-8")
            paths["suite_a"].write_text(
                orig_suite_a.replace(
                    "fge_phase assert",
                    f'printf "# mutated\\n" >> "{paths["bindings"]}"\nfge_phase assert',
                ),
                encoding="utf-8",
            )
            mutated = self.diagnostic(root, code=1)
            self.assertEqual(mutated["refusal_cause"], "bindings_changed")
            self.assertEqual(mutated["suites_passed"], 0)
            paths["suite_a"].write_text(orig_suite_a, encoding="utf-8")

            # Distinguish changed bindings on retry vs missing bindings vs missing manifest vs missing suite.
            paths["bindings"].write_text(
                orig_bindings.replace("frankengit-owner-a", "frankengit-owner-b", 1),
                encoding="utf-8",
            )
            changed_bind = self.diagnostic(root, code=1)
            self.assertEqual(changed_bind["refusal_cause"], "owner_binding_mismatch")
            self.assertEqual(changed_bind["manifest_digest"], retry["manifest_digest"])
            self.assertNotEqual(changed_bind["bindings_digest"], retry["bindings_digest"])

            paths["bindings"].unlink()
            missing_bind = self.diagnostic(root, code=1)
            self.assertEqual(missing_bind["refusal_cause"], "missing_suite_bindings")
            self.assertEqual(missing_bind["bindings_digest"], "missing")
            self.assertEqual(missing_bind["manifest_digest"], retry["manifest_digest"])

            paths["bindings"].write_text(orig_bindings, encoding="utf-8")
            orig_manifest = paths["manifest"].read_text(encoding="utf-8")
            paths["manifest"].unlink()
            missing_man = self.diagnostic(root, code=1)
            self.assertEqual(missing_man["refusal_cause"], "missing_manifest")
            self.assertEqual(missing_man["manifest_digest"], "missing")

            paths["manifest"].write_text(orig_manifest, encoding="utf-8")
            paths["suite_b"].unlink()
            missing_suite = self.diagnostic(root, code=1)
            self.assertEqual(missing_suite["refusal_cause"], "manifest_missing")
            self.assertEqual(missing_suite["suites_missing"], 1)
            self.assertEqual(missing_suite["bindings_digest"], retry["bindings_digest"])

    def test_finite_log_budget_refusal_end_to_end(self) -> None:
        from single_node_campaign import MAX_LOG
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-budget-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            self.assertEqual(
                self.diagnostic(root, "--max-log-bytes", "0")["refusal_cause"],
                "invalid_log_budget",
            )
            self.assertEqual(
                self.diagnostic(root, "--max-log-bytes", str(MAX_LOG + 1))["refusal_cause"],
                "invalid_log_budget",
            )
            paths["suite_a"].write_text(
                paths["suite_a"].read_text().replace(
                    "fge_phase assert",
                    'python3 -c "print(\'X\' * 4096)" >&2\nfge_phase assert',
                ),
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--max-log-bytes", "512", code=1)
            self.assertEqual(rec["refusal_cause"], "log_budget")
            self.assertEqual(rec["suites_passed"], 0)

    def test_release_mode_retains_prerequisite_failure_and_refuses_input_overrides(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-relguard-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            lic = root / "scripts" / "license_gate.sh"
            lic.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            lic.chmod(0o755)
            # Release mode (no --skip-prereqs) retains prerequisite failure as such.
            proc = subprocess.run(
                [
                    "python3",
                    REPO_ROOT / "scripts/verify_release_single_node.py",
                    "--repo-root",
                    root,
                    "--sha",
                    "fixture",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            rec = json.loads(proc.stdout.splitlines()[-1])
            self.assertEqual(rec["mode"], "release")
            self.assertEqual(rec["outcome"], "failed")
            self.assertEqual(rec["refusal_cause"], "prerequisite_license_gate_failed")
            self.assertEqual(rec["suites_passed"], 0)
            self.assertFalse(rec["release_evidence"])

            # Release mode refuses bindings, host-target, and log-budget overrides before prerequisites.
            for override_args in (
                ("--bindings", str(paths["bindings"])),
                ("--host-target", "x86_64-unknown-linux-gnu"),
                ("--max-log-bytes", "1024"),
            ):
                with self.subTest(override=override_args):
                    p2 = subprocess.run(
                        [
                            "python3",
                            REPO_ROOT / "scripts/verify_release_single_node.py",
                            "--repo-root",
                            root,
                            "--sha",
                            "fixture",
                            *override_args,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(p2.returncode, 1, p2.stderr + p2.stdout)
                    r2 = json.loads(p2.stdout.splitlines()[-1])
                    self.assertEqual(r2["mode"], "release")
                    self.assertEqual(r2["outcome"], "refused")
                    self.assertEqual(r2["refusal_cause"], "release_input_override")
                    self.assertEqual(r2["suites_passed"], 0)
                    self.assertFalse(r2["release_evidence"])

    def test_fresh_eyes_hardening_heredoc_triples_partial_digest_and_child_script(self) -> None:
        from single_node_campaign import CampaignError, _summarize_partial_scripts, validate_receipt
        from verify_release_single_node import parse_declared_target

        # 1. Malformed / bogus triples rejected as invalid_target.
        for bad_triple in (
            "bogus-vendor-linux-gnu",
            "x86_64-apple-darwin-extra",
            "x86_64-unknown-linux-bogus",
            "x86_64-pc-windows-bogus",
            "any",
        ):
            with self.subTest(bad_triple=bad_triple), self.assertRaises(ProfileValidationError) as ctx:
                parse_declared_target(bad_triple)
            self.assertEqual(ctx.exception.cause, "invalid_target")

        # 2. Quoted/commented '<<EOF' cannot spoof heredoc mode to hide a bad fge_kind or bead.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-heredoc-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            paths["suite_a"].write_text(
                """#!/usr/bin/env bash
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
echo "<<FAKE_HEREDOC" >/dev/null # also <<ANOTHER_FAKE
fge_init fixture-spoof
fge_kind static-check
fge_phase assert
fge_assert_eq FIX-A-001 ok ok 'fixture assertion passed'
fge_phase teardown
""",
                encoding="utf-8",
            )
            paths["suite_a"].chmod(0o755)
            rec = self.diagnostic(root, code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "evidence_kind_mismatch")
            self.assertEqual(rec["suites_passed"], 0)

        # 3. target_class is populated accurately on inapplicable_target / incompatible_host_target.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-tclass-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            rec_incompat = self.diagnostic(
                root,
                "--target",
                "aarch64-unknown-linux-gnu",
                "--host-target",
                "x86_64-unknown-linux-gnu",
                code=1,
            )
            self.assertEqual(rec_incompat["refusal_cause"], "incompatible_host_target")
            self.assertEqual(rec_incompat["target_class"], "linux")

        # 4. Partial-receipt summarizer refuses to credit an 'ok' suite with a corrupted child log,
        #    and validate_receipt refuses a swapped child log script path even in diagnostic mode.
        with tempfile.TemporaryDirectory(prefix="fg-d8bn-child-") as tmp:
            root = Path(tmp).resolve()
            paths = build_fixture_workspace(root)
            ok_rec = self.diagnostic(root, code=0)
            receipt = Path(ok_rec["campaign"]["receipt"])
            manifest = parse_manifest(paths["manifest"])
            bindings = parse_suite_bindings(paths["bindings"])
            self.assertEqual(validate_receipt(receipt, root, manifest, "single-node", bindings=bindings),
                             ok_rec["campaign"]["receipt_sha256"])

            # Corrupt suite_a child log -> _summarize_partial_scripts must drop suite_a from passed_ok.
            log_a = receipt.parent / "scripts" / "suites-alpha-check_a" / "attempt-1" / "e2e.ndjson"
            orig_log_a = log_a.read_bytes()
            log_a.write_bytes(b'{"truncated": true')
            passed_ok, _, aborted, _ = _summarize_partial_scripts(receipt, manifest, bindings)
            self.assertNotIn("suites-alpha-check_a", passed_ok)
            self.assertIn("suites-beta-check_b", passed_ok)
            self.assertEqual(aborted, 1)

            # Rewrite suite_a child log with a swapped script path + updated receipt digest -> child_script.
            rows_a = [json.loads(l) for l in orig_log_a.splitlines()]
            rows_a[-1]["script"] = "scripts/e2e/suites/beta/check_b.sh"
            new_log_a = "".join(json.dumps(r) + "\n" for r in rows_a).encode("utf-8")
            log_a.write_bytes(new_log_a)
            new_digest = "sha256:" + hashlib.sha256(new_log_a).hexdigest()
            rec_rows = [json.loads(l) for l in receipt.read_text().splitlines()]
            for rr in rec_rows:
                if rr.get("script_id") == "suites-alpha-check_a":
                    rr["log_digest"] = new_digest
            receipt.write_text("".join(json.dumps(r) + "\n" for r in rec_rows), encoding="utf-8")
            with self.assertRaisesRegex(CampaignError, "child_script"):
                validate_receipt(receipt, root, manifest, "single-node", bindings=bindings)

    def test_raptorq_hardening_reconciliation_and_move_without_binding_update_refused(self) -> None:
        """Verify FG-077.1 reconciliation to repair/raptorq_hardening_e2e.sh and negative controls
        for moving the script without updating its reviewed binding or declaring dual fge_kind."""
        e2e = REPO_ROOT / "scripts/e2e"
        manifest = parse_manifest(e2e / "manifests/single-node.tsv")
        bindings = parse_suite_bindings(e2e / "manifests/single-node.bindings.tsv")
        owner = "frankengit-fg077-raptorq-permeation-2zav.1"
        sid = "suites-repair-raptorq_hardening_e2e"
        rel = "scripts/e2e/suites/repair/raptorq_hardening_e2e.sh"

        rows = [r for r in manifest if r.owning_bead == owner and r.classification == "required"]
        self.assertEqual(
            [(r.suite_id, r.gate, r.script_path, r.targets, r.proof_class, r.expected_terminal) for r in rows],
            [(sid, "g3", rel, "linux", "fault", "pass")],
        )
        self.assertIn(sid, NATIVE_SUITES)
        self.assertIn(sid, bindings)
        binding = bindings[sid]
        self.assertEqual(binding.owning_bead, owner)
        self.assertEqual(binding.expected_evidence_kinds, ("e2e-binary",))
        self.assertEqual(binding.attribution_kind, "direct")
        self.assertEqual(binding.script_bead, owner)

        has_init, lit_kinds, dyn_kind, lit_beads, dyn_bead = _scan_script_metadata(REPO_ROOT / rel)
        self.assertTrue(has_init)
        self.assertEqual(lit_kinds, ["e2e-binary"])
        self.assertFalse(dyn_kind)
        self.assertEqual(lit_beads, [owner])
        self.assertFalse(dyn_bead)

        # Negative control 1: moving the repair script without updating its manifest/binding refuses.
        with tempfile.TemporaryDirectory(prefix="fg-d00k-move-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            repair = root / rel
            repair.parent.mkdir(parents=True, exist_ok=True)
            paths["suite_a"].rename(repair)
            repair.write_text(
                repair.read_text().replace(
                    "fge_context bead frankengit-owner-a",
                    "fge_context bead frankengit-owner-a",
                ).replace(
                    "fge_phase assert",
                    'fge_context fg_digest "$(fge_digest_file "$FG_BIN")"\nfge_phase assert',
                ),
                encoding="utf-8",
            )
            repair.chmod(0o755)
            paths["manifest"].write_text(
                paths["manifest"].read_text().replace("suites-alpha-check_a", sid)
                .replace("alpha/check_a.sh", "repair/raptorq_hardening_e2e.sh")
                .replace("\tmechanism\tpass", "\tfault\tpass", 1),
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text().replace("suites-alpha-check_a", sid)
                .replace("\tmechanism\t", "\tfault\t", 1),
                encoding="utf-8",
            )
            # Because suites-repair-raptorq_hardening_e2e is in NATIVE_SUITES, omitting
            # --diagnostic-fg refuses with candidate_missing before running suites.
            no_fg = self.diagnostic(root, code=1)
            self.assertEqual(no_fg["refusal_cause"], "candidate_missing")
            self.assertEqual(no_fg["suites_passed"], 0)

            diag_args = (
                "--diagnostic-fg",
                sys.executable,
                "--diagnostic-sha256",
                sha256_file(Path(sys.executable)),
            )
            # Clean reconciled fixture with pinned executable passes and records fg_digest.
            ok_rec = self.diagnostic(root, *diag_args, code=0)
            self.assertEqual(ok_rec["outcome"], "pass")
            self.assertEqual(ok_rec["suites_passed"], 2)

            # Move the script inside repair without updating manifest/binding -> refused before execution.
            moved = repair.with_name("raptorq_moved.sh")
            repair.rename(moved)
            moved_rec = self.diagnostic(root, *diag_args, code=1)
            self.assertEqual(moved_rec["refusal_cause"], "manifest_unregistered")
            self.assertEqual(moved_rec["suites_missing"], 1)
            self.assertEqual(moved_rec["suites_passed"], 0)
            moved.rename(repair)

            # Negative control 2: dual fge_kind on a required script refuses with evidence_kind_mismatch.
            repair.write_text(
                repair.read_text().replace(
                    "fge_kind e2e-binary",
                    "fge_kind e2e-binary\nfge_kind cargo-test-wrapper",
                ),
                encoding="utf-8",
            )
            dual_rec = self.diagnostic(root, *diag_args, code=1)
            self.assertEqual(dual_rec["outcome"], "refused")
            self.assertEqual(dual_rec["refusal_cause"], "evidence_kind_mismatch")
            self.assertEqual(dual_rec["suites_passed"], 0)

    def test_single_node_profile_discovery_has_zero_unregistered_and_matches_doc_inventory(self) -> None:
        """Live single-node discovery has zero unregistered and zero absent
        required obligations, and agrees exactly with docs/SINGLE_NODE_RELEASE_PROFILE.md."""
        e2e = REPO_ROOT / "scripts/e2e"
        manifest = parse_manifest(e2e / "manifests/single-node.tsv")
        required = [r for r in manifest if r.classification == "required"]
        optional = [r for r in manifest if r.classification == "optional"]
        self.assertEqual(len(required), 83)
        self.assertEqual(len({r.owning_bead for r in required}), 45)

        proc = subprocess.run(
            [e2e / "run_all.sh", "--profile", "single-node", "--list"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"expected 0 absent/unregistered suites, stderr={proc.stderr!r}")
        listed_ids = {
            line.split("\t", 1)[0].strip()
            for line in proc.stdout.splitlines()
            if line.strip()
        }
        self.assertEqual(listed_ids, {r.suite_id for r in required})
        self.assertIn("suites-adr-adr0010_reconciliation", listed_ids)
        self.assertIn("suites-recovery-doctor_evidence", listed_ids)
        self.assertIn("suites-release-compat_ledger", listed_ids)
        self.assertIn("suites-policy-degradation_matrix", listed_ids)
        self.assertIn("suites-workflow-merge_queue_races", listed_ids)

        claimed = sorted({r.script_path.split("/")[3] for r in required})
        all_dirs = sorted(p.name for p in (e2e / "suites").iterdir() if p.is_dir())
        unclaimed = sorted(set(all_dirs) - set(claimed))
        self.assertNotIn("raptorq", claimed)
        self.assertIn("raptorq", unclaimed)

        doc = (REPO_ROOT / "docs/SINGLE_NODE_RELEASE_PROFILE.md").read_text(encoding="utf-8")
        self.assertIn(
            f"declares {len(required)} required campaigns covering 45 kept owners and records {len(optional)} optional entries.",
            doc,
        )
        m_c = re.search(r"### Claimed Areas \((\d+)\)\n\n([^\n]+)", doc)
        m_u = re.search(r"### Unclaimed Areas \((\d+)\) and Reasons\n(.*?)\n## 5\.", doc, re.S)
        self.assertIsNotNone(m_c)
        self.assertIsNotNone(m_u)
        doc_claimed = sorted(re.findall(r"`([^`]+)`", m_c.group(2)))
        doc_unclaimed = sorted({
            a
            for line in m_u.group(2).splitlines()
            if line.startswith("| `")
            for a in re.findall(r"`([^`]+)`", line.split("|")[1])
        })
        self.assertEqual(int(m_c.group(1)), len(claimed))
        self.assertEqual(doc_claimed, claimed)
        self.assertEqual(int(m_u.group(1)), len(unclaimed))
        self.assertEqual(doc_unclaimed, unclaimed)

    def test_required_suites_have_no_unconditional_nonpass_cell(self) -> None:
        """A required suite that always reports unsupported or skip can never pass.

        Unconditional means at column zero and outside a here-document. Guarded
        calls sit inside a block and are indented.
        """
        def unconditional(text: str) -> list[str]:
            found, terminator = [], None
            for line in text.splitlines():
                if terminator is not None:
                    if line.strip() == terminator:
                        terminator = None
                    continue
                opened = re.search(r"<<-?\s*['\"]?([A-Za-z_]\w*)['\"]?", line)
                if opened and not line.lstrip().startswith("#"):
                    terminator = opened.group(1)
                if re.match(r"(fge_unsupported|fge_skip)\b", line):
                    found.append(line.split()[1] if len(line.split()) > 1 else line)
            return found

        manifest = parse_manifest(REPO_ROOT / "scripts/e2e/manifests/single-node.tsv")
        offenders = {
            row.suite_id: cells
            for row in manifest
            if row.classification == "required"
            and (cells := unconditional((REPO_ROOT / row.script_path).read_text(encoding="utf-8")))
        }
        self.assertEqual(offenders, {})
        self.assertEqual(unconditional("fge_phase assert\nfge_unsupported X-001 'never'\n"), ["X-001"])
        self.assertEqual(unconditional("fge_skip X-002 'never'\n"), ["X-002"])
        self.assertEqual(unconditional("if ! oracle; then\n  fge_unsupported X-003 'no oracle'\nfi\n"), [])
        self.assertEqual(unconditional("cat <<'EOF'\nfge_skip X-004 'text'\nEOF\n"), [])

        optional = {row.suite_id: row for row in manifest if row.classification == "optional"}
        published = {
            "suites-treefs-unclaimed_interruption_points": 4,
            "suites-authority-engine_cancellation_unclaimed": 1,
        }
        for suite_id, count in published.items():
            script = REPO_ROOT / optional[suite_id].script_path
            self.assertEqual(len(unconditional(script.read_text(encoding="utf-8"))), count)

    def test_fgit_ssh_ucr22_declares_wrapper_metadata_distinct_from_live_ssh_suites(self) -> None:
        """UCR-22 consumer script declares lib.sh cargo-test-wrapper metadata under its own owner,
        distinct from live SSH multi-repo routing and required SSH transport security."""
        manifest = parse_manifest(REPO_ROOT / "scripts/e2e/manifests/single-node.tsv")
        by_id = {r.suite_id: r for r in manifest}
        ucr = by_id["suites-transport-fgit_ssh_ucr22"]
        multi = by_id["suites-transport-ssh_multi_repo_routing"]
        sec = by_id["suites-transport-ssh_transport_security"]
        self.assertEqual(ucr.owning_bead, "frankengit-fos-ucr-22-0ht")
        self.assertEqual(ucr.classification, "optional")
        self.assertEqual(multi.owning_bead, "frankengit-root-doctrine-x2mv.1.3")
        self.assertEqual(multi.classification, "optional")
        self.assertEqual(sec.owning_bead, "frankengit-fg047b-ssh-security-m9rr")
        self.assertEqual(sec.classification, "required")

        has_init, lit_kinds, dyn_kind, lit_beads, dyn_bead = _scan_script_metadata(
            REPO_ROOT / ucr.script_path
        )
        self.assertTrue(has_init)
        self.assertEqual(lit_kinds, ["cargo-test-wrapper"])
        self.assertFalse(dyn_kind)
        self.assertEqual(lit_beads, ["frankengit-fos-ucr-22-0ht"])
        self.assertFalse(dyn_bead)

    def test_transitive_scheduling_anomalies_detects_excluded_blocked_cycle_depth_and_clean_twin(self) -> None:
        """B4 (frankengit-retire-stale-od1-fg048c-edges-ffep): transitive blocks walk detects
        excluded-owner blocks, superseded blocked nodes, cycles, and depth bounds deterministically,
        while a clean acyclic graph reports transitive_scheduling_anomalies == []."""
        from verify_release_single_node import detect_transitive_scheduling_anomalies

        # 1. Clean acyclic twin -> empty transitive_scheduling_anomalies and deterministic JSON.
        with tempfile.TemporaryDirectory(prefix="fg-ffep-clean-") as tmp:
            root = Path(tmp)
            build_fixture_workspace(root)
            rec1 = self.diagnostic(root, "--graph-only", code=0)
            rec2 = self.diagnostic(root, "--graph-only", code=0)
            self.assertEqual(rec1["owners_expected"], 2)
            self.assertEqual(rec1["owners_reached"], 2)
            self.assertEqual(rec1["transitive_scheduling_anomalies"], [])
            self.assertEqual(rec1["transitive_scheduling_anomalies"], rec2["transitive_scheduling_anomalies"])

        # 2. Planted excluded-owner transitive block + superseded blocked-node transitive block.
        with tempfile.TemporaryDirectory(prefix="fg-ffep-planted-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            beads = load_beads_jsonl(paths["beads"])
            beads["frankengit-mid-a"] = {
                "id": "frankengit-mid-a",
                "title": "Intermediate A",
                "status": "open",
                "dependencies": [
                    {"type": "blocks", "depends_on_id": "frankengit-owner-excl"},
                    {"type": "blocks", "depends_on_id": "frankengit-stale-od1-blocked"},
                ],
            }
            beads["frankengit-stale-od1-blocked"] = {
                "id": "frankengit-stale-od1-blocked",
                "title": "Superseded OD-1 blocked node",
                "status": "blocked",
            }
            beads["frankengit-owner-excl"]["status"] = "open"
            beads["frankengit-owner-a"]["status"] = "open"
            beads["frankengit-owner-a"]["dependencies"] = [
                {"type": "blocks", "depends_on_id": "frankengit-mid-a"}
            ]
            write_beads_jsonl(paths["beads"], list(beads.values()))

            rec = self.diagnostic(root, "--graph-only", code=3)
            self.assertEqual(rec["outcome"], "dormant_open_owners")
            self.assertEqual(rec["owners_expected"], 2)
            self.assertEqual(rec["owners_reached"], 2)
            anomalies = rec["transitive_scheduling_anomalies"]
            self.assertEqual(len(anomalies), 2)
            # Deterministically sorted by (kept_owner_id, anomaly_kind, blocking_chain).
            self.assertEqual(anomalies[0]["kept_owner_id"], "frankengit-owner-a")
            self.assertEqual(anomalies[0]["anomaly_kind"], "excluded_owner_transitive_block")
            self.assertEqual(
                anomalies[0]["blocking_chain"],
                ["frankengit-owner-a", "frankengit-mid-a", "frankengit-owner-excl"],
            )
            self.assertEqual(anomalies[1]["kept_owner_id"], "frankengit-owner-a")
            self.assertEqual(anomalies[1]["anomaly_kind"], "superseded_blocked_node_transitive_block")
            self.assertEqual(
                anomalies[1]["blocking_chain"],
                ["frankengit-owner-a", "frankengit-mid-a", "frankengit-stale-od1-blocked"],
            )

        # 3. Planted cycle -> terminates fail-closed with transitive_cycle_detected (never hangs!).
        cyclic_beads = {
            "owner-a": {"id": "owner-a", "status": "open", "dependencies": [{"type": "blocks", "depends_on_id": "c1"}]},
            "c1": {"id": "c1", "status": "open", "dependencies": [{"type": "blocks", "depends_on_id": "c2"}]},
            "c2": {"id": "c2", "status": "open", "dependencies": [{"type": "blocks", "depends_on_id": "c1"}]},
        }
        cyc = detect_transitive_scheduling_anomalies(["owner-a"], [], cyclic_beads)
        self.assertEqual(len(cyc), 1)
        self.assertEqual(cyc[0]["anomaly_kind"], "transitive_cycle_detected")
        self.assertEqual(cyc[0]["blocking_chain"], ["owner-a", "c1", "c2", "c1"])

        # 4. Planted depth bound overflow -> terminates fail-closed with transitive_depth_exceeded.
        deep_beads = {
            f"n{i}": {
                "id": f"n{i}",
                "status": "open",
                "dependencies": [{"type": "blocks", "depends_on_id": f"n{i+1}"}],
            }
            for i in range(10)
        }
        deep_beads["n10"] = {"id": "n10", "status": "open", "dependencies": []}
        dep_anom = detect_transitive_scheduling_anomalies(["n0"], [], deep_beads, max_depth=4)
        self.assertEqual(len(dep_anom), 1)
        self.assertEqual(dep_anom[0]["anomaly_kind"], "transitive_depth_exceeded")
        self.assertEqual(len(dep_anom[0]["blocking_chain"]), 5)

    def test_vacuous_suite_theater_refused_fail_closed(self) -> None:
        """frankengit-esdx: required suites that only grep source/test files or invoke
        `cargo test ... -- --list` without executing assertions MUST refuse fail-closed
        with refusal_cause == 'vacuous_suite_theater', while real executed suites pass."""
        # 1. Planted `fge_assert_cmd ... grep -qF` theater (policy_rollout_replay pattern).
        with tempfile.TemporaryDirectory(prefix="fg-esdx-grep-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            paths["suite_a"].write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "fge_init suites-alpha-check_a",
                        "fge_kind static-check",
                        "fge_context bead frankengit-owner-a",
                        "fge_assert_cmd FIX-GREP-1 'hollow grep' \\",
                        "  grep -qF 'some_rust_test_function_name' crates/fgit-policy/tests/rollout_tests.rs",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text(encoding="utf-8").replace(
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\tstatic-check",
                ),
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--graph-only", code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "vacuous_suite_theater")
            self.assertEqual(rec["suites_passed"], 0)

        # 2. Planted `if grep -qF '<snake_case_test_name>'` theater without execution.
        with tempfile.TemporaryDirectory(prefix="fg-esdx-ifgrep-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            paths["suite_a"].write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "fge_init suites-alpha-check_a",
                        "fge_kind static-check",
                        "fge_context bead frankengit-owner-a",
                        "if grep -qF 'break_glass_self_approval_prohibition' crates/fgit-policy/tests/break_glass_evidence.rs; then",
                        "  fge_pass FIX-GREP-2 'pretended to run test'",
                        "fi",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text(encoding="utf-8").replace(
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\tstatic-check",
                ),
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--graph-only", code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "vacuous_suite_theater")
            self.assertEqual(rec["suites_passed"], 0)

        # 3. Planted `cargo test ... -- --list` theater (auth_recovery_races pattern).
        with tempfile.TemporaryDirectory(prefix="fg-esdx-list-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            paths["suite_a"].write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "fge_init suites-alpha-check_a",
                        "fge_kind cargo-test-wrapper",
                        "fge_context bead frankengit-owner-a",
                        "fge_run reauth cargo test --locked -p fgit-identity --lib reauth:: -- --list >/dev/null",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text(encoding="utf-8").replace(
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\tcargo-test-wrapper",
                ),
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--graph-only", code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "vacuous_suite_theater")
            self.assertEqual(rec["suites_passed"], 0)

        # 4. Permitted twin: real executed `cargo test` (no `-- --list`) passes cleanly.
        with tempfile.TemporaryDirectory(prefix="fg-esdx-real-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            paths["suite_a"].write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "fge_init suites-alpha-check_a",
                        "fge_kind cargo-test-wrapper",
                        "fge_context bead frankengit-owner-a",
                        "fge_capture real-test cargo test --locked -p fgit-policy --test rollout_tests -- --nocapture",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            paths["bindings"].write_text(
                paths["bindings"].read_text(encoding="utf-8").replace(
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                    "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\tcargo-test-wrapper",
                ),
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--graph-only", code=0)
            self.assertEqual(rec["outcome"], "graph_checked")

        # 5. All nine hollow bypass forms identified in frankengit-esdx rework audit MUST refuse fail-closed:
        hollow_cases = [
            (
                "readonly-fn-grep",
                "e2e-binary",
                [
                    "readonly T=crates/fgit-policy/tests/rollout_tests.rs",
                    'if grep -qF "fn some_test" "$T"; then fge_assert_eq HOLLOW-1 1 1 ok; fi',
                ],
            ),
            (
                "cargo-test-py-list",
                "cargo-test-wrapper",
                [
                    'python3 "$E2E_ROOT/helpers/cargo_test.py" -p fgit-identity --lib reauth:: -- --list',
                ],
            ),
            (
                "list-in-variable",
                "cargo-test-wrapper",
                [
                    'FLAGS="-- --list"',
                    "cargo test --locked -p fgit-identity --lib $FLAGS",
                ],
            ),
            (
                "cargo-test-no-run",
                "cargo-test-wrapper",
                [
                    "cargo test --locked --no-run -p fgit-identity --lib",
                ],
            ),
            (
                "rg-instead-of-grep",
                "e2e-binary",
                [
                    'if rg -q "fn some_test" crates/fgit-policy/tests/rollout_tests.rs; then fge_pass RG-1 ok; fi',
                ],
            ),
            (
                "grep-inside-function",
                "e2e-binary",
                [
                    "check_it() {",
                    '  grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs',
                    "}",
                    "check_it",
                ],
            ),
            (
                "constant-assertion-only",
                "e2e-binary",
                [
                    "fge_assert_eq CONST-1 ok ok 'pretended to run'",
                ],
            ),
            (
                "grep-plus-cargo-test-in-message",
                "e2e-binary",
                [
                    'if grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs; then',
                    '  fge_assert_eq MSG-1 ok ok "cargo test ran cleanly"',
                    "fi",
                ],
            ),
            (
                "grep-plus-fg-version",
                "e2e-binary",
                [
                    '"$FG_BIN" --version >/dev/null',
                    'grep -qF "fn some_test" crates/fgit-policy/tests/rollout_tests.rs',
                ],
            ),
            # A program built with `fge_cargo_bin` (frankengit-2vpmg) has to be run, and it has to be that program.
            (
                "built-program-not-run",
                "e2e-binary",
                [
                    "fge_cargo_bin tool fgit-schema fgit-workflow || true",
                    "fge_assert_cmd BUILT-1 'program is there' test -x \"$FGE_CARGO_BIN\"",
                ],
            ),
            (
                "built-program-version-only",
                "e2e-binary",
                [
                    "fge_cargo_bin tool fgit-schema fgit-workflow || true",
                    'fge_run version "$FGE_CARGO_BIN" --version',
                ],
            ),
            (
                "program-never-built",
                "e2e-binary",
                ['fge_run tool "$FGE_CARGO_BIN" check a b'],
            ),
            (
                "program-set-by-the-suite",
                "e2e-binary",
                [
                    "fge_cargo_bin tool fgit-schema fgit-workflow || true",
                    "FGE_CARGO_BIN=/bin/true",
                    'fge_run tool "$FGE_CARGO_BIN" check a b',
                ],
            ),
            (
                "program-name-reused",
                "e2e-binary",
                [
                    "fge_cargo_bin tool fgit-schema fgit-workflow || true",
                    "TOOL=$FGE_CARGO_BIN",
                    "TOOL=/bin/true",
                    'fge_run tool "$TOOL" check a b',
                ],
            ),
        ]
        for case_name, kind, body_lines in hollow_cases:
            with self.subTest(hollow_case=case_name):
                with tempfile.TemporaryDirectory(prefix=f"fg-esdx-{case_name}-") as tmp:
                    root = Path(tmp)
                    paths = build_fixture_workspace(root)
                    paths["suite_a"].write_text(
                        "\n".join(
                            [
                                "#!/usr/bin/env bash",
                                "set -euo pipefail",
                                "fge_init suites-alpha-check_a",
                                f"fge_kind {kind}",
                                "fge_context bead frankengit-owner-a",
                                *body_lines,
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    paths["bindings"].write_text(
                        paths["bindings"].read_text(encoding="utf-8").replace(
                            "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                            f"suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\t{kind}",
                        ),
                        encoding="utf-8",
                    )
                    rec = self.diagnostic(root, "--graph-only", code=1)
                    self.assertEqual(rec["outcome"], "refused", f"{case_name} should be refused")
                    self.assertEqual(rec["refusal_cause"], "vacuous_suite_theater", f"{case_name}: {rec}")

        # 6. Permitted twins: real `fg` subcommand, `cargo_test.py` without --list/--no-run,
        # `fge_smoke_campaign`, and legitimate `static-check` without Rust test-fn grep all pass!
        permitted_cases = [
            (
                "real-fg-subcommand",
                "e2e-binary",
                ['"$FG_BIN" doctor /tmp/store 00 00'],
            ),
            (
                "real-cargo-test-py",
                "cargo-test-wrapper",
                ['python3 "$E2E_ROOT/helpers/cargo_test.py" -p fgit-identity --lib reauth::'],
            ),
            (
                "smoke-campaign",
                "e2e-binary",
                ["fge_smoke_campaign source_review_smoke SMOKE-1 'runs real binary'"],
            ),
            (
                "built-program",
                "e2e-binary",
                [
                    "fge_cargo_bin tool fgit-schema fgit-workflow || true",
                    'fge_run tool "$FGE_CARGO_BIN" check a b',
                ],
            ),
            (
                "built-program-under-another-name",
                "e2e-binary",
                [
                    "fge_cargo_bin tool fgit-schema fgit-workflow || true",
                    'readonly TOOL="$FGE_CARGO_BIN"',
                    'found=$("$TOOL" lower a.yml)',
                ],
            ),
            (
                "legit-static-check",
                "static-check",
                ['grep -qF "LicenseRef-MIT" LICENSE'],
            ),
        ]
        for case_name, kind, body_lines in permitted_cases:
            with self.subTest(permitted_case=case_name):
                with tempfile.TemporaryDirectory(prefix=f"fg-esdx-ok-{case_name}-") as tmp:
                    root = Path(tmp)
                    paths = build_fixture_workspace(root)
                    paths["suite_a"].write_text(
                        "\n".join(
                            [
                                "#!/usr/bin/env bash",
                                "set -euo pipefail",
                                "fge_init suites-alpha-check_a",
                                f"fge_kind {kind}",
                                "fge_context bead frankengit-owner-a",
                                *body_lines,
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    paths["bindings"].write_text(
                        paths["bindings"].read_text(encoding="utf-8").replace(
                            "suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\te2e-binary",
                            f"suites-alpha-check_a\tfrankengit-owner-a\tg0\tany\tmechanism\t{kind}",
                        ),
                        encoding="utf-8",
                    )
                    rec = self.diagnostic(root, "--graph-only", code=0)
                    self.assertEqual(rec["outcome"], "graph_checked", f"{case_name}: {rec}")

    def test_compatibility_ledger_coverage_gate_enforces_required_producers_and_blocks_gaps(self) -> None:
        """FG-090 / frankengit-p1rs: live single-node compatibility_ledger.tsv has 0 unbound
        rows and 0 non-required producers; planted `none` or `optional` producers fail closed."""
        from verify_release_single_node import verify_compatibility_ledger_coverage

        live_manifest = parse_manifest(REPO_ROOT / "scripts/e2e/manifests/single-node.tsv")
        live_compat = REPO_ROOT / "registries/compatibility_ledger.tsv"
        claimed = verify_compatibility_ledger_coverage(live_compat, live_manifest, "single-node")
        self.assertEqual(len(claimed), 31)
        self.assertEqual(claimed["GCM-035"], ["scripts/e2e/suites/node/source_tree_archive.sh"])
        self.assertEqual(
            claimed["GCM-053"],
            ["scripts/e2e/suites/forge/release_attachment_records.sh"],
        )

        # Planted unbound producer (producer_suites=none) fails closed.
        with tempfile.TemporaryDirectory(prefix="fg-p1rs-unbound-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            compat = root / "registries" / "compatibility_ledger.tsv"
            compat.write_text(
                "# franken-registry-v1\n"
                "id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\n"
                "GCM-035\tgit_semantics\tArchive generation\trequired-v1 subset\tobject\tsingle-node,v1-full\tnone\tnone\tnone\tfrankengit-owner-a\tactive\n",
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--graph-only", "--compat-registry", str(compat), code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "compat_ledger_unbound_producer")

        # Planted optional-only producer fails closed.
        with tempfile.TemporaryDirectory(prefix="fg-p1rs-optional-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            compat = root / "registries" / "compatibility_ledger.tsv"
            compat.write_text(
                "# franken-registry-v1\n"
                "id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\n"
                "GCM-001\tgit_semantics\tSmart HTTP\trequired-v1\tupload\tsingle-node,v1-full\tscripts/e2e/suites/alpha/optional_note.sh\te2e_ndjson\tnone\tfrankengit-owner-a\tactive\n",
                encoding="utf-8",
            )
            rec = self.diagnostic(root, "--graph-only", "--compat-registry", str(compat), code=1)
            self.assertEqual(rec["outcome"], "refused")
            self.assertEqual(rec["refusal_cause"], "compat_ledger_unrequired_producer")

    def test_runtime_compatibility_ledger_gate_blocks_on_blocked_or_refused_and_passes_admissible(self) -> None:
        """FG-090 / frankengit-p1rs: verify_release_single_node invokes `fg compat-ledger` on
        the campaign's actual receipt.ndjson, failing closed on blocked (exit 1) or refused
        (exit 2) ledgers and passing only when both generate and verify exit 0."""
        with tempfile.TemporaryDirectory(prefix="fg-p1rs-runtime-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            compat = root / "registries" / "compatibility_ledger.tsv"
            compat.write_text(
                "# franken-registry-v1\n"
                "id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\n"
                "GCM-001\tgit_semantics\tAlpha Check\trequired-v1\tupload\tsingle-node,v1-full\tscripts/e2e/suites/alpha/check_a.sh\te2e_ndjson\tnone\tfrankengit-owner-a\tactive\n",
                encoding="utf-8",
            )
            for mode_name, gen_rc, ver_rc, expect_rc, expect_cause in (
                ("blocked", 1, 0, 1, "compat_ledger_blocked"),
                ("refused", 0, 2, 1, "compat_ledger_refused"),
                ("admissible", 0, 0, 0, None),
            ):
                fake_fg = root / f"fake-fg-{mode_name}.sh"
                blocked_json = "true" if gen_rc == 1 else "false"
                fake_fg.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    'if [[ "${1:-}" != "compat-ledger" ]]; then exit 2; fi\n'
                    'op="${2:-}"\n'
                    'out_dir=""\n'
                    'receipts=""\n'
                    'shift 2\n'
                    'while [[ $# -gt 0 ]]; do\n'
                    '  case "$1" in\n'
                    '    --out) out_dir="$2"; shift 2 ;;\n'
                    '    --receipts) receipts="$2"; shift 2 ;;\n'
                    '    *) shift ;;\n'
                    '  esac\n'
                    'done\n'
                    'test -f "$receipts"\n'
                    'if [[ "$op" == "generate" ]]; then\n'
                    '  mkdir -p "$out_dir"\n'
                    f'  printf \'{{"blocked":{blocked_json},"rows":[{{"id":"GCM-001","blocking":{blocked_json}}}]}}\\n\' > "$out_dir/claims.json"\n'
                    f'  exit {gen_rc}\n'
                    'fi\n'
                    f'exit {ver_rc}\n',
                    encoding="utf-8",
                )
                fake_fg.chmod(0o755)
                fg_sha = hashlib.sha256(fake_fg.read_bytes()).hexdigest()
                rec = self.diagnostic(
                    root,
                    "--compat-registry",
                    str(compat),
                    "--diagnostic-fg",
                    str(fake_fg),
                    "--diagnostic-sha256",
                    fg_sha,
                    code=expect_rc,
                )
                self.assertEqual(rec["refusal_cause"], expect_cause, mode_name)
                cl = rec["campaign"].get("compat_ledger")
                self.assertIsNotNone(cl, mode_name)
                if mode_name == "blocked":
                    self.assertEqual(cl["status"], "blocked")
                    self.assertEqual(cl["blocking_rows"], ["GCM-001"])
                elif mode_name == "refused":
                    self.assertEqual(cl["status"], "verify_refused")
                else:
                    self.assertEqual(cl["status"], "admissible")
                    self.assertEqual(cl["blocking_rows"], [])

    def test_oracle_root_default_matches_oracle_sh_and_preflight_refuses_missing_receipt(self):
        # Default oracle root matches scripts/e2e/oracle/oracle.sh (~/.cache/frankengit/git-oracle
        # or $XDG_CACHE_HOME/frankengit/git-oracle) and respects explicit FGIT_ORACLE_ROOT.
        self.assertEqual(
            resolve_oracle_root({"HOME": "/tmp/fakehome"}),
            Path("/tmp/fakehome/.cache/frankengit/git-oracle"),
        )
        self.assertEqual(
            resolve_oracle_root({"HOME": "/tmp/fakehome", "XDG_CACHE_HOME": "/tmp/xdg"}),
            Path("/tmp/xdg/frankengit/git-oracle"),
        )
        self.assertEqual(
            resolve_oracle_root({"HOME": "/tmp/fakehome", "FGIT_ORACLE_ROOT": "/opt/pin"}),
            Path("/opt/pin"),
        )
        self.assertEqual(
            resolve_oracle_receipt({"HOME": "/tmp/fakehome", "FGIT_ORACLE_PIN": "git-2.54.0"}),
            Path("/tmp/fakehome/.cache/frankengit/git-oracle/installs/git-2.54.0/receipt.tsv"),
        )

        # Missing Tier-A oracle receipt must refuse fail-fast BEFORE launching run_all.sh.
        with tempfile.TemporaryDirectory(prefix="fg-olg41-oracle-preflight-") as tmp:
            root = Path(tmp)
            paths = build_fixture_workspace(root)
            marker = root / "suite-ran.marker"
            tier_a_suite = root / "scripts" / "e2e" / "suites" / "tier-a" / "check_tier_a.sh"
            make_passing_suite(
                tier_a_suite,
                "TIER-A-PREFLIGHT-001",
                kind="pinned-oracle",
                bead="frankengit-owner-a",
                extra_setup=f'touch "{marker}"',
            )
            manifest_path = paths["manifest"]
            manifest_path.write_text(
                manifest_path.read_text(encoding="utf-8")
                + "suites-tier-a-check_tier_a\tfrankengit-owner-a\tg0\tscripts/e2e/suites/tier-a/check_tier_a.sh\tany\trequired\tmechanism\tpass\n",
                encoding="utf-8",
            )
            bindings_path = paths["bindings"]
            bindings_path.write_text(
                bindings_path.read_text(encoding="utf-8")
                + "suites-tier-a-check_tier_a\tfrankengit-owner-a\tg0\tany\tmechanism\tpinned-oracle\tfrankengit-owner-a\tdirect\t-\t-\n",
                encoding="utf-8",
            )
            compat = root / "registries" / "compatibility_ledger.tsv"
            compat.write_text(
                "# franken-registry-v1\n"
                "id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\n"
                "GCM-001\tgit_semantics\tTier A Check\trequired-v1\tupload\tsingle-node,v1-full\tscripts/e2e/suites/tier-a/check_tier_a.sh\te2e_ndjson\tnone\tfrankengit-owner-a\tactive\n",
                encoding="utf-8",
            )
            absent_oracle = root / "absent-oracle"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "verify_release_single_node.py"),
                    "--repo-root",
                    str(root),
                    "--skip-prereqs",
                    "--compat-registry",
                    str(compat),
                ],
                cwd=root,
                env={**os.environ, "FGIT_ORACLE_ROOT": str(absent_oracle)},
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            rec = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(rec["refusal_cause"], "compat_ledger_tier_a_failed")
            self.assertEqual(rec["campaign"]["compat_ledger"]["stage"], "pre_execution")
            self.assertEqual(rec["campaign"]["compat_ledger"]["reason"], "tier_a_oracle_receipt_missing")
            self.assertFalse(
                marker.exists(),
                "Tier-A preflight must fail before executing any suite in run_all.sh",
            )

    def test_default_suite_timeout_exceeds_every_required_suite_inner_budget(self):
        # Every required single-node suite's cumulative internal fge_run_timeout
        # budget must fit strictly within DEFAULT_SUITE_TIMEOUT so the driver's
        # outer wall watchdog cannot prematurely kill a valid slow suite.
        manifest_path = REPO_ROOT / "scripts" / "e2e" / "manifests" / "single-node.tsv"
        required = [r for r in parse_manifest(manifest_path) if r.classification == "required"]
        self.assertGreater(len(required), 0)
        for row in required:
            script = REPO_ROOT / row.script_path
            text = script.read_text(encoding="utf-8")
            # Sum literal integer budgets inside fge_run_timeout invocations.
            literal_budgets = [
                int(m.group(1))
                for m in re.finditer(r"^\s*fge_run_timeout\s+(\d+)\b", text, re.M)
            ]
            if not literal_budgets:
                continue
            # stock_transport_capabilities.sh invokes campaign() twice with 3600s each.
            calls = (
                len(re.findall(r"^\s*campaign\s+(?:host|pinned)\b", text, re.M))
                if "campaign()" in text
                else 1
            )
            worst_case = sum(literal_budgets) * max(1, calls)
            self.assertGreater(
                DEFAULT_SUITE_TIMEOUT,
                worst_case,
                f"{row.script_path} worst-case inner timeout ({worst_case}s) "
                f"exceeds DEFAULT_SUITE_TIMEOUT ({DEFAULT_SUITE_TIMEOUT}s)",
            )


if __name__ == "__main__":
    unittest.main()
