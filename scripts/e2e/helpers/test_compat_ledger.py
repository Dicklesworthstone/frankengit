#!/usr/bin/env python3
"""FG-090 black-box controls. Never derive a verdict from producer data here."""

from __future__ import annotations

import csv
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
REGISTRY = REPO_ROOT / "registries/compatibility_ledger.tsv"
REV_OLD = "b" * 40


class TestCompatLedger(unittest.TestCase):
    def test_producer_batch_order_and_drain(self):
        """Real shell controls exercise the collector lifecycle, without grading any output."""
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        try:
            from compat_ledger import BATCH_SIZE, run_batch
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # A serial collector cannot satisfy the rendezvous. The last
            # producer finishes first, but callers must receive input order.
            (root / "first.sh").write_text(
                'touch "$FGE_RUN_DIR/e2e.ndjson"\n'
                'for i in {1..100}; do if [[ -f ready ]]; then exit 0; fi; sleep 0.02; done; exit 9\n')
            (root / "second.sh").write_text('touch "$FGE_RUN_DIR/e2e.ndjson" ready\n')
            items = [(f"{name}.sh", root / name) for name in ("first", "second")]
            fg = pathlib.Path("/bin/false")
            with self.assertRaisesRegex(ValueError, "batch size"):
                run_batch(root, [items[0]] * (BATCH_SIZE + 1), fg, {})
            logs = run_batch(root, items, fg, {})
            self.assertEqual(logs, [(0, area / "e2e.ndjson") for _, area in items])
            (root / "empty.sh").write_text("exit 0\n")
            with self.assertRaisesRegex(RuntimeError, "empty.sh missing e2e.ndjson"):
                run_batch(root, [("empty.sh", root / "empty")], fg, {})

            (root / "bad.sh").write_text(
                'for i in {1..100}; do if [[ -f started ]]; then exit 8; fi; sleep 0.02; done; exit 9\n')
            (root / "sibling.sh").write_text(
                'trap "touch drained; exit 143" TERM\ntouch started\n'
                'for i in {1..100}; do sleep 0.02; done\n')
            with self.assertRaisesRegex(RuntimeError, r"bad.sh failed \(8\)"):
                run_batch(root, [("bad.sh", root / "bad"), ("sibling.sh", root / "sibling")],
                          fg, {})
            self.assertTrue((root / "drained").is_file())

    def test_tier_a_owner_in_a_complete_single_node_campaign(self):
        """Use a real profiled runner with two controls. Neither exercises Git."""
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        try:
            from test_verify_release_single_node import build_fixture_workspace, make_passing_suite
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            fixture = build_fixture_workspace(root)
            # Supply the normal harness root markers and its read-only revision
            # input. The fixture has no object store, index or branch.
            for name in ("AGENTS.md", "Cargo.toml"):
                (root / name).touch()
            revision = subprocess.check_output(
                ["bash", "-c", '. scripts/e2e/lib.sh && fge__git_revision "$PWD"'],
                cwd=REPO_ROOT, text=True, timeout=10)
            (root / ".git").mkdir()
            (root / ".git/HEAD").write_text(revision + "\n")
            helper = root / "scripts/e2e/helpers/tier_a_receipt.py"
            helper.parent.mkdir()
            shutil.copyfile(REPO_ROOT / helper.relative_to(root), helper)
            for name in ("verify_release_single_node.py", "single_node_campaign.py", "prepare_operator_native.py"):
                shutil.copyfile(REPO_ROOT / "scripts" / name, root / "scripts" / name)
            suite = fixture["suite_a"]
            make_passing_suite(suite, "FIX-A-001",
                               extra_setup='fge_context fg_digest "$(fge_digest_file "$0")"')
            registry = root / "rows.tsv"
            registry.write_text(
                "id\tgcm_surfaces\tservice\ttransport\tprotocol\tobject_format\toperation\toracle_pin\towning_suite\n"
                f"FIX-A-001\tcontrol\t-\t-\t-\t-\t-\t-\t{suite.relative_to(root)}\n"
            )
            out = root / "run"
            subprocess.run([fixture["run_all"], "--out", out, "--profile", "single-node"],
                           check=True, cwd=root, capture_output=True, timeout=60)
            receipt = out / "receipt.ndjson"
            original = [json.loads(line) for line in receipt.read_text().splitlines()]
            self.assertEqual({row["script"] for row in original[1:-1]},
                             {str(suite), str(fixture["suite_b"])})

            def grade(expected):
                result = subprocess.run([sys.executable, "-IB", helper, registry, receipt, suite, registry],
                                        cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                row, = json.loads(result.stdout)["rows"]
                self.assertEqual(row["status"] == "pass", expected == 0)
                self.assertEqual(row["owning_suite"], str(suite.relative_to(root)))

            grade(0)
            for index, change in [(0, {"suite_profile": ""}), (0, {"suite_profile": "unknown"}),
                                  (0, {"suite_dir": str(root)}), (0, {"manifest_path": str(registry)}),
                                  (1, {"script": str(fixture["suite_b"])}),
                                  (2, {"first_attempt_disposition": "failed"}),
                                  (-1, {"manifest_required": ["suites-alpha-check_a"]}),
                                  (-1, {"passed": ["suites-alpha-check_a"]})]:
                modified = original.copy()
                modified[index] = {**original[index], **change}
                receipt.write_text("".join(json.dumps(row) + "\n" for row in modified))
                grade(1)
            receipt.write_text("".join(json.dumps(row) + "\n" for row in original))
            peer_log = pathlib.Path(next(row["log_path"] for row in original[1:-1]
                                         if row["script"] == str(fixture["suite_b"])))
            with peer_log.open("a") as child:
                child.write("\n")
            grade(1)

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


class NativeCampaign(unittest.TestCase):
    """Use the exact prebuilt binary, full matrix and retained first attempts."""

    def check_campaign(self, fg: str, work: pathlib.Path, revision: str) -> None:
        self.fg = fg
        self.work = work
        self.revision = revision
        self.receipts = work / "partial"
        self.baseline = work / "ledger-partial"
        self.registry = REGISTRY.read_bytes()
        self.expected = {s.split("\t", 1)[0] for s in self.registry.decode().splitlines()
                         if s.startswith("GCM-")}
        self.assertEqual(len(self.expected), 57)
        self.check_binary_labels()
        self.check_real_rows()
        self.check_runner_receipt()
        self.check_combined_receipts()
        self.check_producer_pins()
        self.check_matrix_and_output()

    def check_binary_labels(self):
        with open(self.fg, "rb") as binary:
            expected = hashlib.file_digest(binary, "sha256").hexdigest()
        logs = sorted(self.receipts.glob("*.ndjson"))
        self.assertEqual(len(logs), 21)
        for log in logs:
            with self.subTest(producer=log.name):
                for event in log.read_bytes().splitlines():
                    record = json.loads(event)
                    fields = record["fields"]
                    if (log.name == "transport_stock_transport_capabilities.ndjson"
                            and record["kind"] == "terminal"):
                        self.assertEqual(fields["focus"], "all")
                    self.assertEqual(fields["fg_sha256"], expected)
                    for alias in ("fg_digest", "binary_sha256"):
                        if alias in fields:
                            self.assertEqual(fields[alias], expected)
                    self.assertEqual(fields["release_profile"], "single-node")

    def run_fg(self, operation, receipts, out, expected, *, profile="single-node",
               revision=None, registry=REGISTRY, reason=""):
        inputs = receipts if isinstance(receipts, list) else [receipts]
        command = [self.fg, "compat-ledger", operation, "--profile", profile,
                   "--revision", revision or self.revision, "--registry", str(registry),
                   *(arg for path in inputs for arg in ("--receipts", str(path))), "--out", str(out)]
        result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
        print(json.dumps({"argv": command, "exit": result.returncode, "error": result.stderr.strip()}))
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        if expected == 1:
            self.assertEqual(json.loads(result.stdout)["result"], "release_gate_blocked")
        else:
            self.assertIn("compat_ledger_refused", result.stderr)
            self.assertIn(reason, result.stderr)

    def read_rows(self, out, revision, profile):
        report = json.loads((out / "claims.json").read_bytes())
        self.assertEqual(report["revision"], revision)
        self.assertEqual(report["profile"], profile)
        self.assertEqual(report["matrix_sha256"], hashlib.sha256(
            (REPO_ROOT / "docs/GIT_COMPATIBILITY_MATRIX.md").read_bytes()).hexdigest())
        self.assertIs(report["blocked"], True)
        self.assertEqual(report["claims"], [])
        self.assertEqual(len(report["rows"]), len(self.expected))
        rows = {row["id"]: row for row in report["rows"]}
        self.assertEqual(set(rows), self.expected)
        with (out / "ledger.tsv").open(encoding="utf-8") as stream:
            next(stream)
            tsv = list(csv.DictReader(stream, delimiter="\t"))
        self.assertEqual([row["id"] for row in tsv], sorted(self.expected))
        for row in tsv:
            self.assertEqual(rows[row["id"]]["status"], row["status"])
            rows[row["id"]]["transition"] = row["claim_transition"]
            rows[row["id"]]["artifacts"] = row["artifacts"].split(";")
        return rows

    def check_real_rows(self):
        for label in ("partial", "regressed", "withdrawn"):
            out = self.work / f"ledger-{label}"
            rows = self.read_rows(out, self.revision, "single-node")
            for rid in ("GCM-007", "GCM-018"):
                self.assertEqual(rows[rid]["status"], "unsupported")
                self.assertIs(rows[rid]["blocking"], False)
            # The fallback evidence must not promote experimental ATP surfaces.
            for rid in ("GCM-037", "GCM-038", "GCM-041"):
                self.assertIs(rows[rid]["claimed"], False)
                self.assertIs(rows[rid]["blocking"], False)
                self.assertEqual(rows[rid]["transition"], "not_claimed")
            self.assertIs(rows["GCM-043"]["claimed"], False)
            self.assertIs(rows["GCM-043"]["blocking"], False)
            self.assertEqual(rows["GCM-035"]["status"], "present")
            self.assertIs(rows["GCM-035"]["blocking"], False)
            self.assertEqual(rows["GCM-035"]["transition"], "promoted")
            for rid in ("GCM-008", "GCM-009", "GCM-022"):
                self.assertEqual(rows[rid]["status"], "partial")
                self.assertIs(rows[rid]["blocking"], True)
            tags = rows["GCM-026"]
            self.assertEqual(tags["status"], "missing" if label == "regressed" else "partial")
            self.assertIs(tags["blocking"], True)
            if label == "regressed":
                self.assertIn("failing assertions", " ".join(tags["demotions"]))
            for rid in ("GCM-001", "GCM-002", "GCM-003", "GCM-004", "GCM-042", "GCM-048",
                        "GCM-049", "GCM-050", "GCM-052", "GCM-053"):
                removed = label == "withdrawn" and rid == "GCM-052"
                self.assertEqual(rows[rid]["status"], "missing" if removed else "present")
                self.assertIs(rows[rid]["blocking"], removed)
                self.assertEqual(rows[rid]["transition"], "demoted" if removed else "promoted")
        # A new selection must invalidate a prior bundle even if both block release.
        self.run_fg("verify", self.work / "withdrawn", self.baseline, 2, reason="projection_mismatch")

        # One successful suite from each multi-producer row cannot promote it.
        subset = self.work / "incomplete"
        subset.mkdir()
        for name in ("node_stock_http_receive", "forge_issues_notifications", "smokes_source_review",
                     "policy_degradation_matrix", "transport_capability_parity"):
            shutil.copyfile(self.receipts / f"{name}.ndjson", subset / f"{name}.ndjson")
        out = self.work / "ledger-incomplete"
        for operation in ("generate", "verify"):
            self.run_fg(operation, subset, out, 1)
        incomplete = self.read_rows(out, self.revision, "single-node")
        self.assertEqual(incomplete["GCM-035"]["status"], "missing")
        self.assertIs(incomplete["GCM-035"]["blocking"], True)
        self.assertEqual(incomplete["GCM-053"]["status"], "missing")
        self.assertIs(incomplete["GCM-053"]["blocking"], True)
        for rid in ("GCM-001", "GCM-002", "GCM-003", "GCM-042", "GCM-049", "GCM-050"):
            self.assertEqual(incomplete[rid]["status"], "partial")
            self.assertIs(incomplete[rid]["blocking"], True)

    def check_runner_receipt(self):
        # The collector resolves --workdir before starting run_all.sh. Match
        # its recorded root even when FGE_RUN_DIR has a symlinked ancestor.
        # Leave the receipt and its children untouched for native validation.
        receipt = self.work.resolve(strict=True) / "runner" / "receipt.ndjson"
        original = receipt.read_bytes()
        out = self.work / "ledger-runner"
        for operation in ("generate", "verify"):
            self.run_fg(operation, receipt, out, 1)
        rows = self.read_rows(out, self.revision, "single-node")
        promoted = {rid for rid, row in rows.items() if row["transition"] == "promoted"}
        self.assertEqual(promoted, {"GCM-049", "GCM-050"})
        pin = f"{receipt}@sha256:{hashlib.sha256(original).hexdigest()}"
        # One pin per producer. Both producers in each pair used the same envelope.
        for rid in promoted:
            self.assertEqual(rows[rid]["artifacts"], [pin, pin])

        # Keep the live receipt and its child logs intact. Only the sibling
        # control's self-reference and the single tested field differ.
        for name, reason in (("retry", "invalid or unsuccessful runner attempt"),
                             ("digest", "runner child log digest mismatch"),
                             ("selected", "runner selected set mismatch"),
                             ("truncated", "truncated runner receipt")):
            sample = receipt.with_name(f"{name}.ndjson")
            records = [json.loads(line) for line in original.splitlines()]
            records[-1]["receipt_path"] = str(sample)
            if name == "retry":
                records[1]["attempts_run"] = 2
            elif name == "digest":
                records[1]["log_digest"] = records[2]["log_digest"]
            elif name == "selected":
                records[-1]["selected"][0] += "-other"
            sample.write_bytes(b"\n".join(json.dumps(row).encode() for row in records)
                               + (b"" if name == "truncated" else b"\n"))
            rejected = self.work / f"runner-{name}-out"
            for operation in ("generate", "verify"):
                self.run_fg(operation, sample, rejected, 2, reason=reason)
                self.assertFalse(rejected.exists())
        self.assertEqual(receipt.read_bytes(), original)

    def check_combined_receipts(self):
        # Join one runner envelope and three independent transport logs.
        # Each promoted row must name exactly its own original bytes.
        runner = (self.work / "runner" / "receipt.ndjson").resolve(strict=True)
        transport = [self.receipts / f"transport_{name}.ndjson" for name in
                     ("smart_http_smoke", "capability_parity", "stock_transport_capabilities")]
        inputs = [runner, *transport]
        out = self.work / "ledger-combined"
        self.run_fg("generate", inputs, out, 1)
        self.run_fg("verify", inputs[::-1], out, 1)
        rows = self.read_rows(out, self.revision, "single-node")
        promoted = {rid for rid, row in rows.items() if row["transition"] == "promoted"}
        self.assertEqual(promoted, {"GCM-001", "GCM-049", "GCM-050"})
        for rid in promoted:
            paths = transport if rid == "GCM-001" else [runner, runner]
            pins = [f"{p}@sha256:{hashlib.sha256(p.read_bytes()).hexdigest()}" for p in paths]
            self.assertCountEqual(rows[rid]["artifacts"], pins)

        self.run_fg("verify", inputs[:-1], out, 2, reason="projection_mismatch")
        overlap = [*inputs, self.receipts / "forge_issues_notifications.ndjson"]
        rejected = self.work / "overlap-out"
        self.run_fg("generate", overlap, rejected, 2, reason="duplicate producer receipt")
        self.assertFalse(rejected.exists())
        self.run_fg("verify", overlap, out, 2, reason="duplicate producer receipt")
        self.run_fg("verify", inputs, out, 1)

        # SSH receive needs both stock suites. SSH upload also needs parity.
        for rid in ("GCM-002", "GCM-004"):
            self.assertEqual(rows[rid]["status"], "partial")
            self.assertIs(rows[rid]["blocking"], True)
        ssh = self.receipts / "transport_ssh_git_compat.ndjson"
        receive = [ssh, self.receipts / "transport_stock_transport_capabilities.ndjson"]
        out = self.work / "ledger-ssh-receive"
        self.run_fg("generate", receive, out, 1)
        self.run_fg("verify", receive[::-1], out, 1)
        rows = self.read_rows(out, self.revision, "single-node")
        self.assertEqual(rows["GCM-004"]["transition"], "promoted")
        self.assertEqual(rows["GCM-002"]["status"], "partial")
        self.assertIs(rows["GCM-002"]["blocking"], True)

    def check_producer_pins(self):
        # Change one condition of a real passing producer. Other scripts are absent.
        source = self.receipts / "workflow_merge_queue_races.ndjson"
        events = [json.loads(line) for line in source.read_bytes().splitlines()]
        self.assertGreater(events[-1]["terminal"]["passed"], 0)
        stale = REV_OLD if self.revision != REV_OLD else "a" * 40
        for name, reason in (("stale", "stale revision"), ("wrong-profile", "profile mismatch"),
                             ("wrong-toolchain", "toolchain mismatch"), ("empty", "zero-run"),
                             ("divergence", "unregistered divergence")):
            out = self.work / f"negative-{name}"
            profile = "v1-full" if name == "wrong-profile" else "single-node"
            revision = stale if name == "stale" else self.revision
            sample = self.work / f"{name}.ndjson"
            rows = json.loads(json.dumps(events))
            if name == "empty":
                rows = [rows[0], rows[-1]]
                rows[-1]["seq"] = 2
                rows[-1]["terminal"].update(assertions_discovered=0, passed=0, record_count=2,
                                            assertion_ids=[], passed_ids=[], zero_assertions=True)
            elif name == "wrong-toolchain":
                for row in rows:
                    row["env"]["toolchain"] = "other-toolchain"
            elif name == "divergence":
                rows[-1]["fields"]["divergences"] = ["DIV-UNREGISTERED"]
            sample.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
            for operation in ("generate", "verify"):
                self.run_fg(operation, sample, out, 1, profile=profile, revision=revision)
            queue = self.read_rows(out, revision, profile)["GCM-052"]
            self.assertEqual(queue["status"], "missing")
            self.assertIs(queue["blocking"], True)
            self.assertEqual(queue["transition"], "demoted")
            self.assertIn(reason, " ".join(queue["demotions"]))
        duplicates = self.work / "duplicates"
        duplicates.mkdir()
        for name in ("first", "second"):
            shutil.copyfile(source, duplicates / f"{name}.ndjson")
        self.run_fg("generate", duplicates, self.work / "duplicate-out", 2,
                    reason="duplicate producer receipt")

        # A consistent label within one run can still disagree with the other
        # passing runs. Preserve the original NDJSON apart from the changed pin.
        mixed = self.work / "mixed-binaries"
        mixed.mkdir()
        peer = self.receipts / "forge_webhook_delivery.ndjson"
        shutil.copyfile(peer, mixed / peer.name)
        pin = events[-1]["fields"]["fg_sha256"].encode()
        other = hashlib.sha256(b"different candidate").hexdigest().encode()
        self.assertNotEqual(pin, other)
        (mixed / source.name).write_bytes(source.read_bytes().replace(pin, other))
        rejected = self.work / "mixed-out"
        for operation in ("generate", "verify"):
            self.run_fg(operation, mixed, rejected, 2, reason="mixed producer binaries")
            self.assertFalse(rejected.exists())

    def check_matrix_and_output(self):
        lines = self.registry.splitlines(keepends=True)
        first = next(line for line in lines if line.startswith(b"GCM-001\t"))
        planned = next(line for line in lines if line.startswith(b"GCM-018\t"))
        invalid = self.work / "invalid.tsv"
        for bad in (self.registry.replace(first, b""), self.registry + first,
                    self.registry + first.replace(b"GCM-001", b"GCM-999"),
                    self.registry.replace(planned, planned.replace(b"\tnone\t", b"\tsingle-node\t", 1))):
            self.assertNotEqual(bad, self.registry)
            invalid.write_bytes(bad)
            out = self.work / "invalid-out"
            self.run_fg("generate", self.receipts, out, 2, registry=invalid, reason="registry differs")
            self.assertFalse(out.exists())
        # Use the subset without the attachment producer for the optimistic
        # edit. Its real verdict in the larger campaign is already present.
        for rid, selection in (("GCM-018", "partial"), ("GCM-042", "incomplete"),
                               ("GCM-053", "incomplete")):
            out = self.work / f"forged-{rid}"
            shutil.copytree(self.work / f"ledger-{selection}", out)
            claims = out / "claims.json"
            data = json.loads(claims.read_bytes())
            row = next(r for r in data["rows"] if r["id"] == rid)
            self.assertNotEqual(row["status"], "present")
            row.update(status="present", claimed=True, blocking=False)
            fake = json.dumps(data, separators=(",", ":"), sort_keys=True).encode() + b"\n"
            self.assertNotEqual(claims.read_bytes(), fake)
            claims.write_bytes(fake)
            self.run_fg("verify", self.work / selection, out, 2, reason="projection_mismatch: claims.json")
            self.assertEqual(claims.read_bytes(), fake)
        repeated = self.work / "repeat"
        self.run_fg("generate", self.receipts, repeated, 1)
        for name in ("ledger.tsv", "claims.json", "claims.md"):
            self.assertEqual((self.baseline / name).read_bytes(), (repeated / name).read_bytes())


if __name__ == "__main__":
    if sys.argv[1:2] == ["--live"]:
        NativeCampaign().check_campaign(sys.argv[2], pathlib.Path(sys.argv[3]), sys.argv[4])
    else:
        unittest.main()
