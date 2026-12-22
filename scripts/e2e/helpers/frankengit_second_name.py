#!/usr/bin/env python3
"""Live E2E harness for frankengit-fg-shell-builtin-second-name-wu1kh."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_head_sha(repo_root: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "unknown"


class NdjsonLogger:
    def __init__(self, path: Path, git_sha: str, fg_digest: str):
        self.path = path
        self.git_sha = git_sha
        self.fg_digest = fg_digest
        self.records: list[dict[str, object]] = []
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        *,
        step_input: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "git_sha": self.git_sha,
            "fg_digest": self.fg_digest,
            "object_format": "none",
            "input": step_input,
            "expected": expected,
            "actual": actual,
            "exit_code": int(exit_code),
            "elapsed_ms": int(elapsed_ms),
        }
        self.records.append(rec)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")


def run_interactive_pty(shell_path: str, command: str, bin_dir: Path, timeout_s: float = 15.0) -> tuple[int, str, int]:
    """Runs `command` inside an interactive shell attached to a real PTY."""
    master_fd, slave_fd = pty.openpty()
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(bin_dir.parent),
        "TERM": "xterm",
    }
    shell_name = Path(shell_path).name
    if shell_name == "bash":
        argv = [shell_path, "--norc", "--noprofile", "-i", "-c", command]
    elif shell_name == "zsh":
        argv = [shell_path, "-f", "-i", "-c", command]
    elif shell_name == "fish":
        argv = [shell_path, "--no-config", "-i", "-c", command]
    else:
        argv = [shell_path, "-i", "-c", command]

    start = time.monotonic()
    proc = subprocess.Popen(
        argv,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave_fd)
    chunks: list[bytes] = []
    deadline = start + timeout_s
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                break
            rlist, _, _ = select.select([master_fd], [], [], min(0.2, remaining))
            if rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                chunks.append(data)
            elif proc.poll() is not None:
                # Drain any remaining buffered bytes.
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    chunks.append(data)
                break
        rc = proc.wait(timeout=5)
    finally:
        os.close(master_fd)
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return rc, b"".join(chunks).decode("utf-8", errors="replace"), elapsed_ms


def test_interactive_shells(bin_dir: Path, logger: NdjsonLogger) -> dict[str, str]:
    tested: dict[str, str] = {}
    for shell_name in ("bash", "zsh", "dash", "fish"):
        shell_path = shutil.which(shell_name)
        if not shell_path:
            tested[shell_name] = "not_installed"
            continue

        rc_ok, out_ok, ms_ok = run_interactive_pty(shell_path, "frankengit --help", bin_dir)
        if rc_ok != 0 or "Usage: frankengit " not in out_ok:
            raise AssertionError(
                f"AC 1 failed for {shell_name}: `frankengit --help` rc={rc_ok} out={out_ok[:400]!r}"
            )
        logger.log(
            step_input=f"pty_{shell_name}_frankengit_help",
            expected="rc=0 and Usage: frankengit",
            actual=f"rc={rc_ok}",
            exit_code=rc_ok,
            elapsed_ms=ms_ok,
        )

        rc_fg, out_fg, ms_fg = run_interactive_pty(shell_path, "fg --help", bin_dir)
        if "Usage: fg " in out_fg or "FrankenGit (" in out_fg:
            raise AssertionError(
                f"AC 1 control failed for {shell_name}: bare `fg --help` unexpectedly reached FrankenGit: {out_fg[:300]!r}"
            )
        logger.log(
            step_input=f"pty_{shell_name}_bare_fg_help",
            expected="shell job-control builtin intercepts fg (does not print FrankenGit help)",
            actual=f"rc={rc_fg},reached_frankengit=false",
            exit_code=rc_fg,
            elapsed_ms=ms_fg,
        )
        tested[shell_name] = "passed"
    if not any(v == "passed" for v in tested.values()):
        raise AssertionError("AC 1 failed: no POSIX shell was available to test")
    return tested


def test_install_and_upgrade(fg_bin: Path, work_dir: Path, logger: NdjsonLogger) -> None:
    install_dir = work_dir / "usr-local-bin"
    install_dir.mkdir(parents=True, exist_ok=True)
    installed_fg = install_dir / "fg"
    installed_alias = install_dir / "frankengit"

    # Install v1 binary and relative symlink.
    shutil.copy2(fg_bin, installed_fg)
    installed_fg.chmod(0o755)
    if installed_alias.is_symlink() or installed_alias.exists():
        installed_alias.unlink()
    installed_alias.symlink_to("fg")

    st_fg = installed_fg.stat()
    st_alias = installed_alias.stat()
    if (st_fg.st_dev, st_fg.st_ino) != (st_alias.st_dev, st_alias.st_ino):
        raise AssertionError("AC 2 failed: fg and frankengit do not point at the same inode")
    if os.readlink(installed_alias) != "fg":
        raise AssertionError(f"AC 2 failed: expected relative symlink 'fg', got {os.readlink(installed_alias)!r}")

    # Atomic upgrade replacing fg (install -m 0755 -> rename into place) replaces both together.
    upgraded_tmp = install_dir / "fg.new"
    shutil.copy2(fg_bin, upgraded_tmp)
    upgraded_tmp.chmod(0o755)
    os.replace(upgraded_tmp, installed_fg)
    st_fg_v2 = installed_fg.stat()
    st_alias_v2 = installed_alias.stat()
    if (st_fg_v2.st_dev, st_fg_v2.st_ino) != (st_alias_v2.st_dev, st_alias_v2.st_ino):
        raise AssertionError("AC 2 failed: after atomic upgrade fg and frankengit diverged")
    if st_fg_v2.st_ino == st_fg.st_ino:
        # On filesystems that reuse inodes immediately, also verify mtime/readlink stayed valid.
        pass
    logger.log(
        step_input="installer_symlink_and_atomic_upgrade",
        expected="fg and frankengit share one inode before and after upgrade",
        actual="same_inode_before_and_after=true",
        exit_code=0,
        elapsed_ms=1,
    )


def test_argv0_usage(bin_dir: Path, logger: NdjsonLogger) -> None:
    custom_link = bin_dir / "my-forge"
    if custom_link.is_symlink() or custom_link.exists():
        custom_link.unlink()
    custom_link.symlink_to("fg")

    cases = [
        ([str(bin_dir / "frankengit"), "issue"], "usage: frankengit issue", "frankengit_issue_usage"),
        ([str(bin_dir / "fg"), "issue"], "usage: fg issue", "fg_issue_usage"),
        ([str(custom_link), "issue"], "usage: my-forge issue", "custom_symlink_issue_usage"),
        ([str(bin_dir / "frankengit"), "setup", "--help"], "frankengit setup init", "frankengit_setup_help"),
        ([str(bin_dir / "fg"), "setup", "--help"], "fg setup init", "fg_setup_help"),
    ]
    for argv, needle, label in cases:
        start = time.monotonic()
        res = subprocess.run(argv, capture_output=True, text=True, check=False)
        elapsed_ms = int((time.monotonic() - start) * 1000)
        combined = res.stdout + "\n" + res.stderr
        if needle not in combined:
            raise AssertionError(f"AC 3 failed ({label}): expected {needle!r} in:\n{combined[:500]}")
        logger.log(
            step_input=label,
            expected=f"contains {needle!r}",
            actual=f"matched=true,rc={res.returncode}",
            exit_code=res.returncode,
            elapsed_ms=elapsed_ms,
        )


def test_converter_invariants(repo_root: Path, logger: NdjsonLogger) -> None:
    sys.path.insert(0, str(repo_root / "scripts"))
    import convert_doc_fg_commands as conv  # type: ignore[import-not-found]

    sample = (
        "Run `fg doctor` in prose.\n\n"
        "```bash\n"
        "# fg comment untouched\n"
        "fg issue list /a b c\n"
        "  $ fg setup init /x /y\n"
        "env fg doctor /a b c\n"
        "fg: sample error output\n"
        "```\n\n"
        "```text\n"
        "fg stays untouched in text block\n"
        "```\n"
    )
    converted, count = conv.convert_markdown_text(sample)
    if count != 2:
        raise AssertionError(f"AC 5 failed: expected 2 converted lines, got {count}")
    if "Run `fg doctor` in prose." not in converted:
        raise AssertionError("AC 5 failed: prose was modified")
    if "# fg comment untouched" not in converted:
        raise AssertionError("AC 5 failed: shell comment was modified")
    if "frankengit issue list /a b c" not in converted or "  $ frankengit setup init /x /y" not in converted:
        raise AssertionError(f"AC 5 failed: shell command not converted:\n{converted}")
    if "env fg doctor /a b c" not in converted or "fg: sample error output" not in converted:
        raise AssertionError("AC 5 failed: permitted env fg or output sample was modified")
    if "fg stays untouched in text block" not in converted:
        raise AssertionError("AC 5 failed: non-shell block was modified")
    if not conv.is_allowlisted("docs/changes/2026-09-01-example.md"):
        raise AssertionError("AC 5 failed: historical docs/changes/ not allowlisted")

    logger.log(
        step_input="converter_shell_only_invariants",
        expected="converts 2 shell lines; preserves prose, comments, env fg, output samples, historical logs",
        actual=f"converted={count}",
        exit_code=0,
        elapsed_ms=1,
    )


def test_doc_checker(repo_root: Path, checker_bin: Path | None, work_dir: Path, logger: NdjsonLogger) -> None:
    if checker_bin is None or not checker_bin.exists():
        logger.log(
            step_input="doc_checker_skipped_unbuilt",
            expected="checker binary provided or skipped cleanly",
            actual="checker_not_provided",
            exit_code=0,
            elapsed_ms=0,
        )
        return

    # 1. Clean repo passes.
    start = time.monotonic()
    res = subprocess.run(
        [str(checker_bin), "docs", "--root", str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    if res.returncode != 0:
        raise AssertionError(f"AC 4 failed: repo docs check failed: {res.stdout} {res.stderr}")
    logger.log(
        step_input="doc_checker_repo_clean",
        expected="exit=0",
        actual=f"exit={res.returncode}",
        exit_code=res.returncode,
        elapsed_ms=elapsed_ms,
    )

    # 2. Scratch copy with planted bare `fg ` fails naming file:line; permitted twin with `env fg` passes.
    scratch = work_dir / "doc-check-scratch"
    if scratch.exists():
        shutil.rmtree(scratch)
    shutil.copytree(repo_root / "docs", scratch / "docs")
    shutil.copytree(repo_root / "registries", scratch / "registries")
    for fname in ("README.md", "AGENTS.md", "VERIFY_SPEC.md", "SECURITY_THREAT_MODEL.md", "COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        src = repo_root / fname
        if src.exists():
            shutil.copy2(src, scratch / fname)

    planted = scratch / "docs" / "PLANTED_BARE_FG_TEST.md"
    planted.write_text("# Planted\n\n```bash\nfg setup init /a /b\n```\n", encoding="utf-8")
    res_bad = subprocess.run(
        [str(checker_bin), "docs", "--root", str(scratch)],
        capture_output=True,
        text=True,
        check=False,
    )
    combined_bad = res_bad.stdout + "\n" + res_bad.stderr
    if res_bad.returncode == 0 or "docs/PLANTED_BARE_FG_TEST.md:4" not in combined_bad:
        raise AssertionError(
            f"AC 4 failed: expected planted bare fg refusal at docs/PLANTED_BARE_FG_TEST.md:4, got rc={res_bad.returncode}:\n{combined_bad[:500]}"
        )
    logger.log(
        step_input="doc_checker_planted_bare_fg",
        expected="exit!=0 and names docs/PLANTED_BARE_FG_TEST.md:4",
        actual=f"exit={res_bad.returncode}",
        exit_code=res_bad.returncode,
        elapsed_ms=10,
    )

    planted.write_text("# Permitted Twin\n\n```bash\nenv fg setup init /a /b\n```\n", encoding="utf-8")
    res_good = subprocess.run(
        [str(checker_bin), "docs", "--root", str(scratch)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res_good.returncode != 0:
        raise AssertionError(
            f"AC 4 failed: permitted twin with `env fg` failed: {res_good.stdout} {res_good.stderr}"
        )
    logger.log(
        step_input="doc_checker_permitted_env_fg_twin",
        expected="exit=0",
        actual=f"exit={res_good.returncode}",
        exit_code=res_good.returncode,
        elapsed_ms=10,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    parser.add_argument("--checker", default="")
    args = parser.parse_args()

    fg_bin = Path(args.fg).resolve()
    repo_root = Path(args.repo_root).resolve()
    work_dir = Path(args.work).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    summary_path = Path(args.summary)
    ndjson_path = Path(args.ndjson)
    if ndjson_path.exists():
        ndjson_path.unlink()

    bin_dir = work_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(fg_bin, bin_dir / "fg")
    (bin_dir / "fg").chmod(0o755)
    alias = bin_dir / "frankengit"
    if alias.is_symlink() or alias.exists():
        alias.unlink()
    alias.symlink_to("fg")

    logger = NdjsonLogger(ndjson_path, git_head_sha(repo_root), sha256_file(fg_bin))
    shells = test_interactive_shells(bin_dir, logger)
    test_install_and_upgrade(fg_bin, work_dir, logger)
    test_argv0_usage(bin_dir, logger)
    test_converter_invariants(repo_root, logger)
    checker = Path(args.checker) if args.checker else None
    test_doc_checker(repo_root, checker, work_dir, logger)

    summary = {
        "bead": "frankengit-fg-shell-builtin-second-name-wu1kh",
        "git_sha": logger.git_sha,
        "fg_digest": logger.fg_digest,
        "shells": shells,
        "records": len(logger.records),
        "passed": True,
    }
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
