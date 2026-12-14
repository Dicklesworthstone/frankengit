"""Exercise the real file-only Git runner with and without a usable installation."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from git_capture import GitOracle


class GitCaptureTests(unittest.TestCase):
    def test_absent_install_and_unknown_pin_do_not_run_host_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            for pin, status, reason in [
                ("git-2.54.0", 69, b"FGIT_ORACLE_UNAVAILABLE"),
                ("git-0.0.0", 64, b"FGIT_ORACLE_REFUSED"),
            ]:
                with self.subTest(pin=pin):
                    result = subprocess.run(
                        [sys.executable, "-c",
                         "import sys; from git_capture import GitOracle; "
                         "GitOracle('empty', pin=sys.argv[1]).git('version')", pin],
                        cwd=Path(__file__).resolve().parent,
                        env={**os.environ, "FGIT_ORACLE_ROOT": tmp},
                        capture_output=True, timeout=30,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(reason, result.stderr)
                    self.assertEqual(result.stdout, b"")

    def test_binary_input_and_receipts_for_both_formats(self):
        for fmt in ("sha1", "sha256"):
            with self.subTest(fmt=fmt):
                runner = GitOracle(f"fixture-{fmt}")
                self.assertEqual(runner.git("version"), b"git version 2.54.0\n")
                runner.git("init", "--bare", f"--object-format={fmt}", "fixture.git")
                data = bytes(range(256))
                oid = runner.git("hash-object", "-w", "--stdin", cwd="fixture.git", input_bytes=data)
                self.assertEqual(oid.strip().decode(), hashlib.new(fmt, b"blob 256\0" + data).hexdigest())
                self.assertEqual(runner.git("cat-file", "blob", oid.strip().decode(), cwd="fixture.git"), data)
                receipts = list((runner.work.parent / "transcripts").glob("*/receipt.tsv"))
                self.assertEqual(len(receipts), 4)
                for receipt in receipts:
                    lines = receipt.read_text().splitlines()
                    self.assertIn("oracle_id=git-2.54.0", lines)
                    self.assertIn("exit_code=0", lines)
                    for stream in ("stdout", "stderr"):
                        digest = hashlib.sha256(receipt.with_name(f"{stream}.bin").read_bytes()).hexdigest()
                        self.assertIn(f"{stream}_sha256={digest}", lines)

    def test_git_error_stops_the_caller_and_retains_the_failure(self):
        runner = GitOracle("missing-ref")
        runner.git("init", "--bare", "fixture.git")
        with self.assertRaises(SystemExit) as error:
            runner.git("rev-parse", "--verify", "refs/heads/missing", cwd="fixture.git")
        self.assertEqual(error.exception.code, 128)
        failed = runner.work.parent / "transcripts" / "002-rev-parse"
        self.assertIn("exit_code=128", (failed / "receipt.tsv").read_text().splitlines())
        self.assertTrue((failed / "stderr.bin").read_bytes())


if __name__ == "__main__":
    unittest.main()
