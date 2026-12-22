#!/usr/bin/env python3
"""Converts bare `fg ` command lines inside Markdown shell code blocks to
`frankengit ` (`frankengit-fg-shell-builtin-second-name-wu1kh`).

Only modifies command lines inside fenced shell blocks (sh, bash, shell, zsh,
dash, fish, console, and untagged code fences) that begin with bare `fg ` (or
`$ fg `). Never modifies prose outside fences, non-shell fences, comments,
output samples (`fg: ...`), or immutable historical logs in the allowlist.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

SHELL_FENCE_LANGS = {"", "sh", "bash", "shell", "zsh", "dash", "fish", "console"}

HISTORICAL_FILES = {
    "docs/FRESH_EYES_AUDIT_2026-08-19.md",
    "docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md",
    "docs/REALITY_CHECK_AND_BRIDGE_PLAN.md",
}
HISTORICAL_PREFIXES = ("docs/changes/", "docs/evidence/")

SKIP_DIRS = {".git", "target", "node", "node_modules"}


def is_allowlisted(rel: str) -> bool:
    return rel in HISTORICAL_FILES or any(rel.startswith(p) for p in HISTORICAL_PREFIXES)


def convert_command_line(line: str) -> tuple[str, bool]:
    """Rewrites a bare `fg` command at the start of a shell line to `frankengit`."""
    idx = 0
    n = len(line)
    while idx < n and line[idx] in (" ", "\t"):
        idx += 1
    prefix_end = idx
    if idx < n and line[idx] == "$" and idx + 1 < n and line[idx + 1] in (" ", "\t"):
        idx += 1
        while idx < n and line[idx] in (" ", "\t"):
            idx += 1
        prefix_end = idx
    rest = line[prefix_end:]
    if rest == "fg" or rest.startswith("fg ") or rest.startswith("fg\t"):
        return line[:prefix_end] + "frankengit" + rest[2:], True
    return line, False


def convert_markdown_text(text: str) -> tuple[str, int]:
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    open_fence: tuple[str, int, bool] | None = None
    changed = 0

    for raw_line in lines:
        if raw_line.endswith("\r\n"):
            line, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            line, eol = raw_line[:-1], "\n"
        else:
            line, eol = raw_line, ""

        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if indent <= 3 and stripped and stripped[0] in ("`", "~"):
            ch = stripped[0]
            run = len(stripped) - len(stripped.lstrip(ch))
            if run >= 3:
                if open_fence is None:
                    info = stripped[run:].strip()
                    lang = info.split()[0].lower() if info else ""
                    open_fence = (ch, run, lang in SHELL_FENCE_LANGS)
                    out.append(raw_line)
                    continue
                if open_fence[0] == ch and run >= open_fence[1]:
                    open_fence = None
                    out.append(raw_line)
                    continue

        if open_fence is not None and open_fence[2]:
            new_line, did_change = convert_command_line(line)
            if did_change:
                changed += 1
                out.append(new_line + eol)
                continue
        out.append(raw_line)

    return "".join(out), changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write converted files in place (default is dry-run check)",
    )
    args = parser.parse_args()

    root = pathlib.Path(args.root).resolve()
    files_changed = 0
    lines_changed = 0

    for path in sorted(root.rglob("*.md")):
        rel = path.relative_to(root).as_posix()
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if is_allowlisted(rel):
            continue
        original = path.read_text(encoding="utf-8")
        converted, count = convert_markdown_text(original)
        if count > 0:
            files_changed += 1
            lines_changed += count
            if args.apply:
                path.write_text(converted, encoding="utf-8")
            else:
                print(f"{rel}: {count} bare fg command line(s)")

    mode = "converted" if args.apply else "found"
    print(f"{mode} {lines_changed} bare fg command line(s) across {files_changed} file(s)")
    if not args.apply and lines_changed > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
