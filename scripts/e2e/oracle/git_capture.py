"""File-only Git differential commands with oracle.sh's per-command transcripts."""

import hashlib
from pathlib import Path
import subprocess
import sys

ORACLE = Path(__file__).resolve().with_name("oracle.sh")


class GitOracle:
    def __init__(self, label: str, *, pin: str = "git-2.54.0"):
        self.pin = pin
        result = subprocess.run(
            [ORACLE, "create-run", pin, label], stdout=subprocess.PIPE, text=True, timeout=30,
        )
        if result.returncode:
            raise SystemExit(result.returncode)
        self.work = Path(result.stdout.rstrip("\n")) / "work"
        self.sequence = 0

    def git(self, *args: str, cwd: str = ".", input_bytes: bytes = b"") -> bytes:
        self.sequence += 1
        label = f"{self.sequence:03d}-{args[0]}"
        transcript = self.work.parent / "transcripts" / label
        result = subprocess.run(
            [ORACLE, "capture", self.pin, self.work.parent, cwd, label, "--", *args],
            input=input_bytes, timeout=60,
        )
        if result.returncode:
            # An early runner refusal can predate creation of the transcript.
            stderr = transcript / "stderr.bin"
            if stderr.is_file():
                sys.stderr.buffer.write(stderr.read_bytes())
            raise SystemExit(result.returncode)
        stdout = (transcript / "stdout.bin").read_bytes()
        stderr = (transcript / "stderr.bin").read_bytes()
        receipt = (transcript / "receipt.tsv").read_text().splitlines()
        if receipt != [
            "schema_version=1", f"oracle_id={self.pin}", "exit_code=0",
            f"stdout_sha256={hashlib.sha256(stdout).hexdigest()}",
            f"stderr_sha256={hashlib.sha256(stderr).hexdigest()}",
        ]:
            raise RuntimeError(f"Git capture receipt mismatch: {label}")
        return stdout
