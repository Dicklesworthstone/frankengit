#!/usr/bin/env python3
"""Verify release security documentation for frankengit-epic-zy8q.74.

Checks that:
1. SECURITY.md contains no stale 'pre-implementation' bootstrap wording.
2. SECURITY.md and docs/SECURITY_OVERVIEW_SINGLE_NODE.md state exact licensing
   (LicenseRef-MIT-OpenAI-Anthropic-Rider, non-OSI), single-node non-claims,
   OD-4 stack-probe carve-out, and DSR/FG-035 verification guidance.
3. Every relative Markdown link in both files resolves to an existing file.

Emits structured JSON log records with: sha, check, path, outcome,
refusal_cause, elapsed_ms.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git_sha() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def emit(sha: str, check: str, path: str, outcome: str, refusal_cause: str | None, elapsed_ms: int) -> None:
    print(
        json.dumps(
            {
                "sha": sha,
                "check": check,
                "path": path,
                "outcome": outcome,
                "refusal_cause": refusal_cause,
                "elapsed_ms": elapsed_ms,
            },
            sort_keys=True,
        ),
        flush=True,
    )


def check_links(sha: str, rel_path: str) -> bool:
    t0 = time.monotonic()
    doc = ROOT / rel_path
    text = doc.read_text(encoding="utf-8")
    broken: list[str] = []
    for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (doc.parent / target).resolve()
        if not resolved.exists():
            broken.append(target)
    ms = int((time.monotonic() - t0) * 1000)
    if broken:
        emit(sha, "markdown_links", rel_path, "fail", f"broken links: {', '.join(broken)}", ms)
        return False
    emit(sha, "markdown_links", rel_path, "pass", None, ms)
    return True


def main() -> int:
    sha = git_sha()
    ok = True

    sec_path = ROOT / "SECURITY.md"
    ovr_path = ROOT / "docs/SECURITY_OVERVIEW_SINGLE_NODE.md"

    t0 = time.monotonic()
    sec_text = sec_path.read_text(encoding="utf-8")
    if "pre-implementation" in sec_text.lower():
        emit(sha, "no_stale_pre_implementation", "SECURITY.md", "fail", "stale pre-implementation wording present", int((time.monotonic() - t0) * 1000))
        ok = False
    else:
        emit(sha, "no_stale_pre_implementation", "SECURITY.md", "pass", None, int((time.monotonic() - t0) * 1000))

    for rel, text, required in [
        (
            "SECURITY.md",
            sec_text,
            [
                "LicenseRef-MIT-OpenAI-Anthropic-Rider",
                "frankengit-fg036b-distributed-faults-3ab",
                "frankengit-root-doctrine-x2mv.4.88",
                "frankengit-fg053-lfs-i3h",
                "frankengit-fg071-cross-tenant-oracle-nrpg",
                "frankengit-fg035-dsr-release-crz",
                "docs/SECURITY_OVERVIEW_SINGLE_NODE.md",
            ],
        ),
        (
            "docs/SECURITY_OVERVIEW_SINGLE_NODE.md",
            ovr_path.read_text(encoding="utf-8"),
            [
                "#![forbid(unsafe_code)]",
                "OD-4",
                "DEP-262",
                "DEP-182",
                "NEG-046",
                "RepositoryAuthorityHead",
                "LicenseRef-MIT-OpenAI-Anthropic-Rider",
                "frankengit-fg035-dsr-release-crz",
                "frankengit-fg036b-distributed-faults-3ab",
                "frankengit-root-doctrine-x2mv.4.88",
                "frankengit-fg053-lfs-i3h",
                "frankengit-fg071-cross-tenant-oracle-nrpg",
            ],
        ),
    ]:
        t0 = time.monotonic()
        missing = [token for token in required if token not in text]
        ms = int((time.monotonic() - t0) * 1000)
        if missing:
            emit(sha, "required_markers", rel, "fail", f"missing: {', '.join(missing)}", ms)
            ok = False
        else:
            emit(sha, "required_markers", rel, "pass", None, ms)
        if not check_links(sha, rel):
            ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
