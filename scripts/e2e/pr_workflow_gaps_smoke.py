#!/usr/bin/env python3
"""Real-binary E2E campaign for frankengit-root-doctrine-x2mv.4.20 (AC1-AC4).

Drives prebuilt `fg` commands against persisted on-disk nodes (reopened on
every invocation) and cross-checks squash and fast-forward merge commit/tree
OIDs byte-for-byte against an isolated upstream Git client in both SHA-1 and
SHA-256 object formats.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

TENANT = "a1" * 16
REPO = "a2" * 16
ADMIN = "11" * 16
SUBMITTER = "22" * 16
REV1 = "33" * 16
REV2 = "44" * 16
REV3 = "55" * 16
SEC_OWNER = "66" * 16

AUTHOR_NAME = "Author"
AUTHOR_EMAIL = "author@example.test"
COMMITTER_NAME = "Committer"
COMMITTER_EMAIL = "committer@example.test"
AUTHOR_SPEC = f"{AUTHOR_NAME} <{AUTHOR_EMAIL}>"
COMMITTER_SPEC = f"{COMMITTER_NAME} <{COMMITTER_EMAIL}>"
MERGE_TS = "1700000000"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


class Runner:
    def __init__(self, fg: Path, work: Path, git_bin: str) -> None:
        self.fg = fg
        self.work = work
        self.git_bin = git_bin
        self.journal = work / "commands.jsonl"
        self.work.mkdir(parents=True, exist_ok=True)

    def _log(self, argv: list[str], rc: int, stdout: str, stderr: str) -> None:
        entry = {
            "argv": argv,
            "exit": rc,
            "stdout_len": len(stdout),
            "stderr_tail": stderr[-400:] if stderr else "",
        }
        with self.journal.open("a", encoding="utf-8") as out:
            out.write(json.dumps(entry) + "\n")

    def fg_run(self, *args: object, expect: int | None = 0) -> subprocess.CompletedProcess[str]:
        argv = [str(self.fg), *(str(a) for a in args)]
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        self._log(argv, proc.returncode, proc.stdout, proc.stderr)
        if expect is not None and proc.returncode != expect:
            raise AssertionError(
                f"fg command exited {proc.returncode}, expected {expect}:\n"
                f"  argv={argv}\n  stdout={proc.stdout}\n  stderr={proc.stderr}"
            )
        return proc

    def fg_json(self, *args: object, expect: int = 0) -> dict:
        proc = self.fg_run(*args, expect=expect)
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"invalid JSON from fg {args}: {exc}\nstdout={proc.stdout}\nstderr={proc.stderr}"
            ) from exc

    def git(self, cwd: Path, *args: str, ts: str = "1700000001") -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.work / "git-home"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": AUTHOR_NAME,
            "GIT_AUTHOR_EMAIL": AUTHOR_EMAIL,
            "GIT_AUTHOR_DATE": f"{ts} +0000",
            "GIT_COMMITTER_NAME": COMMITTER_NAME,
            "GIT_COMMITTER_EMAIL": COMMITTER_EMAIL,
            "GIT_COMMITTER_DATE": f"{ts} +0000",
        }
        (self.work / "git-home").mkdir(exist_ok=True)
        argv = [self.git_bin, *args]
        proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, check=False)
        self._log(argv, proc.returncode, proc.stdout, proc.stderr)
        if proc.returncode != 0:
            raise AssertionError(
                f"git failed ({proc.returncode}) in {cwd}: {argv}\n"
                f"stdout={proc.stdout}\nstderr={proc.stderr}"
            )
        return proc.stdout.strip()


def init_git_worktree(r: Runner, path: Path, fmt: str) -> None:
    path.mkdir(parents=True)
    r.git(path, "init", f"--object-format={fmt}", "-b", "main")
    r.git(path, "config", "core.autocrlf", "false")


def commit_files(r: Runner, repo: Path, files: dict[str, str], msg: str, ts: str) -> str:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        r.git(repo, "add", rel, ts=ts)
    r.git(repo, "commit", "-m", msg, ts=ts)
    return r.git(repo, "rev-parse", "HEAD", ts=ts)


def export_bare_loose(r: Runner, work_repo: Path, bare_dst: Path, fmt: str) -> None:
    r.git(work_repo.parent, "clone", "--bare", "--no-hardlinks", str(work_repo), str(bare_dst))
    # Unpack any packfiles into loose objects so `fg import` can import directly.
    pack_dir = bare_dst / "objects" / "pack"
    if pack_dir.exists():
        for pack in list(pack_dir.glob("*.pack")):
            raw = pack.read_bytes()
            proc = subprocess.run(
                [r.git_bin, "unpack-objects", "-r"],
                cwd=bare_dst,
                input=raw,
                capture_output=True,
                check=False,
            )
            require(proc.returncode == 0, f"git unpack-objects failed: {proc.stderr.decode()}")
            pack.unlink()
        for idx in list(pack_dir.glob("*.idx")) + list(pack_dir.glob("*.rev")):
            idx.unlink()
    # Expand packed-refs if created.
    packed = bare_dst / "packed-refs"
    if packed.exists():
        for line in packed.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#") or line.startswith("^"):
                continue
            oid, ref = line.split(" ", 1)
            ref_path = bare_dst / ref
            ref_path.parent.mkdir(parents=True, exist_ok=True)
            ref_path.write_text(oid + "\n", encoding="ascii")
        packed.unlink()
    # Ensure config matches expected objectformat.
    if fmt == "sha256":
        cfg = (bare_dst / "config").read_text(encoding="utf-8")
        require("sha256" in cfg, f"bare clone missing sha256 config: {cfg}")


def fg_refs(r: Runner, storage: Path) -> dict[str, str]:
    out = r.fg_run("at", storage, TENANT, REPO, "latest", "refs").stdout.splitlines()
    refs: dict[str, str] = {}
    for line in out[1:]:
        m = re.match(r"^\s+(refs/\S+)\s+->\s+([0-9a-f]+)$", line)
        if m:
            refs[m.group(1)] = m.group(2)
    return refs


def run_ac1(r: Runner, case_dir: Path, fmt: str) -> bool:
    """AC1: Reopen, conversation comment, and line-anchored comment survive restart & appear in fg at."""
    git_repo = case_dir / "ac1-git"
    bare = case_dir / "ac1-bare.git"
    storage = case_dir / "ac1-node"
    init_git_worktree(r, git_repo, fmt)
    main_tip = commit_files(r, git_repo, {"lib.rs": "line one\nline two\n"}, "base", "1700000001")
    r.git(git_repo, "checkout", "-b", "topic")
    topic_tip = commit_files(r, git_repo, {"lib.rs": "line one\nline two updated\n"}, "feat", "1700000002")
    after_blob = r.git(git_repo, "rev-parse", f"{topic_tip}:lib.rs")
    after_bytes = "line one\nline two updated\n".encode("utf-8")
    export_bare_loose(r, git_repo, bare, fmt)

    r.fg_run("init", storage, TENANT, REPO, fmt)
    r.fg_run("import", storage, TENANT, REPO, ADMIN, "ac1-import", bare)

    opened = r.fg_json(
        "pr", "open", storage, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac1-open",
        "--expected-version", "0",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
        "--target-ref", "refs/heads/main", "--expected-target", main_tip,
        "--title", "AC1 PR", "--body", "Initial PR body",
        "--object-format", fmt,
    )
    require(opened["command_committed"] is True, f"open failed: {opened}")

    closed = r.fg_json(
        "pr", "close", storage, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac1-close",
        "--expected-version", "1",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
        "--target-ref", "refs/heads/main", "--expected-target", main_tip,
        "--title", "AC1 PR", "--body", "Initial PR body",
        "--object-format", fmt,
    )
    require(closed["command_committed"] is True, f"close failed: {closed}")
    closed_seq = closed["decision_sequence"]

    reopened = r.fg_json(
        "pr", "reopen", storage, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac1-reopen",
        "--expected-version", "2",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
        "--target-ref", "refs/heads/main", "--expected-target", main_tip,
        "--title", "AC1 PR", "--body", "Initial PR body",
        "--object-format", fmt,
    )
    require(reopened["command_committed"] is True, f"reopen failed: {reopened}")

    # Plain conversation comment.
    c1 = r.fg_json(
        "pr", "comment", storage, TENANT, REPO, "1", "--trusted-local",
        "--principal", REV1, "--idempotency-key", "ac1-c1",
        "--expected-version", "0",
        "--body", "Plain conversation note after reopen",
        "--object-format", fmt,
    )
    require(c1["command_committed"] is True, f"plain comment failed: {c1}")
    c1_seq = c1["decision_sequence"]

    # Source-anchored line comment on lib.rs line 1 ("line two updated\n", bytes 9..26).
    c2 = r.fg_json(
        "pr", "comment", storage, TENANT, REPO, "1", "--trusted-local",
        "--principal", REV1, "--idempotency-key", "ac1-c2",
        "--expected-version", "1",
        "--body", "Line comment on line 2 of lib.rs",
        "--anchor-pull-request-version", "3",
        "--anchor-source-ref-hex", b"refs/heads/topic".hex(),
        "--anchor-target-ref-hex", b"refs/heads/main".hex(),
        "--anchor-source-tip", topic_tip,
        "--anchor-target-tip", main_tip,
        "--anchor-compared-base", main_tip,
        "--anchor-comparison", "direct",
        "--anchor-path-hex", b"lib.rs".hex(),
        "--anchor-side", "after",
        "--anchor-blob", after_blob,
        "--anchor-mode", "100644",
        "--anchor-byte-start", "9",
        "--anchor-byte-end", str(len(after_bytes)),
        "--anchor-line-start", "1",
        "--anchor-line-count", "1",
        "--object-format", fmt,
    )
    require(c2["command_committed"] is True, f"line comment failed: {c2}")

    # Fresh `fg at` invocations reopen persisted storage and verify historical & latest views.
    at_closed_prs = r.fg_run("at", storage, TENANT, REPO, f"decision:{closed_seq}", "prs").stdout
    require("[closed]" in at_closed_prs, f"expected closed at decision:{closed_seq}: {at_closed_prs}")

    at_closed_comments = r.fg_run("at", storage, TENANT, REPO, f"decision:{closed_seq}", "comments", "1").stdout
    require("0 comments" in at_closed_comments, f"expected 0 comments at decision:{closed_seq}: {at_closed_comments}")

    at_c1_comments = r.fg_run("at", storage, TENANT, REPO, f"decision:{c1_seq}", "comments", "1").stdout
    require("1 comments" in at_c1_comments and "Plain conversation note after reopen" in at_c1_comments, at_c1_comments)

    at_latest_prs = r.fg_run("at", storage, TENANT, REPO, "latest", "prs").stdout
    require("[open]" in at_latest_prs, f"expected reopened open PR at latest: {at_latest_prs}")

    at_latest_comments = r.fg_run("at", storage, TENANT, REPO, "latest", "comments", "1").stdout
    require("2 comments" in at_latest_comments, at_latest_comments)
    require("Plain conversation note after reopen" in at_latest_comments, at_latest_comments)
    require("Line comment on line 2 of lib.rs" in at_latest_comments, at_latest_comments)
    require(f"[anchor after:lib.rs:line_start=1+1 blob={after_blob} status=exact]" in at_latest_comments, at_latest_comments)
    return True


def run_ac2(r: Runner, case_dir: Path, fmt: str) -> bool:
    """AC2: Squash & fast-forward match upstream git output; policy refusal + permitted twins."""
    # --- Part A: Squash matches upstream git & policy refusal/permitted twin ---
    git_sq = case_dir / "ac2-sq-git"
    bare_sq = case_dir / "ac2-sq-bare.git"
    node_sq = case_dir / "ac2-sq-node"
    init_git_worktree(r, git_sq, fmt)
    commit_files(r, git_sq, {"a.txt": "a0\n", "b.txt": "b0\n"}, "base", "1700000001")
    r.git(git_sq, "checkout", "-b", "topic")
    topic_sq = commit_files(r, git_sq, {"b.txt": "b1\n"}, "topic edit", "1700000002")
    r.git(git_sq, "checkout", "main")
    main_sq = commit_files(r, git_sq, {"a.txt": "a1\n"}, "main edit", "1700000003")
    export_bare_loose(r, git_sq, bare_sq, fmt)

    # Compute exact upstream Git squash commit OID with identical author/committer/timestamp/message.
    r.git(git_sq, "merge", "--squash", "topic", ts=MERGE_TS)
    git_squash_oid = r.git(git_sq, "commit", "-m", "Squash feature", ts=MERGE_TS)
    git_squash_oid = r.git(git_sq, "rev-parse", "HEAD", ts=MERGE_TS)
    git_squash_tree = r.git(git_sq, "rev-parse", "HEAD^{tree}", ts=MERGE_TS)

    r.fg_run("init", node_sq, TENANT, REPO, fmt)
    r.fg_run("import", node_sq, TENANT, REPO, ADMIN, "ac2-sq-import", bare_sq)
    r.fg_json(
        "pr", "open", node_sq, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac2-sq-open",
        "--expected-version", "0",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_sq,
        "--target-ref", "refs/heads/main", "--expected-target", main_sq,
        "--title", "Squash PR", "--body", "Verify byte-identical squash",
        "--object-format", fmt,
    )
    # Install policy forbidding squash (merge-commit only).
    p1 = r.fg_json(
        "protection", "set", node_sq, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac2-sq-p1",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", ADMIN,
        "--allow-merge-method", "refs/heads/main:merge",
        "--object-format", fmt,
    )
    require(p1["committed"] is True, f"p1 failed: {p1}")

    sq_bundle = case_dir / "ac2-sq.bundle"
    prep = r.fg_json(
        "merge", "prepare", node_sq, TENANT, REPO, "refs/heads/main", sq_bundle,
        "--trusted-local", "--profile", "path-v1",
        "--source-ref", "refs/heads/topic",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Squash feature\n",
        "--method", "squash", "--object-format", fmt,
    )
    require(prep["outcome"] == "prepared", f"squash prepare failed: {prep}")
    require(
        prep["candidate_commit"] == git_squash_oid,
        f"squash OID mismatch: fg={prep['candidate_commit']} git={git_squash_oid}",
    )
    require(
        prep["root_tree"] == git_squash_tree,
        f"squash tree mismatch: fg={prep['root_tree']} git={git_squash_tree}",
    )

    # Refused when policy forbids squash.
    denied_sq = r.fg_json(
        "merge", "apply", node_sq, TENANT, REPO, "refs/heads/main", sq_bundle,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac2-sq-deny",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_sq,
        "--expected-target", main_sq, "--merge-base", prep["merge_base"],
        "--expected-commit", prep["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1",
        "--method", "squash",
        expect=2,
    )
    require(denied_sq["refusal_code"] == "ProtectedRefTransitionDenied", f"unexpected refusal: {denied_sq}")

    # Update policy to allow squash and verify permitted twin commits byte-identical OID.
    p2 = r.fg_json(
        "protection", "set", node_sq, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac2-sq-p2",
        "--expected-version", "1", "--expected-epoch", "2",
        "--admin", ADMIN,
        "--allow-merge-method", "refs/heads/main:squash",
        "--object-format", fmt,
    )
    require(p2["committed"] is True, f"p2 failed: {p2}")
    shown = r.fg_json(
        "protection", "show", node_sq, TENANT, REPO, "--trusted-local", "--object-format", fmt
    )
    require(shown["policy"]["branches"][0]["allowed_merge_methods"] == ["squash"], f"show: {shown}")

    allowed_sq = r.fg_json(
        "merge", "apply", node_sq, TENANT, REPO, "refs/heads/main", sq_bundle,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac2-sq-allow",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_sq,
        "--expected-target", main_sq, "--merge-base", prep["merge_base"],
        "--expected-commit", prep["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1",
        "--method", "squash",
    )
    require(allowed_sq["outcome"] == "committed" and allowed_sq["published_to_repository"] is True, f"permitted squash failed: {allowed_sq}")
    require(fg_refs(r, node_sq)["refs/heads/main"] == git_squash_oid, "main ref != git squash OID")

    # --- Part B: Fast-forward matches upstream git & policy refusal/permitted twin ---
    git_ff = case_dir / "ac2-ff-git"
    bare_ff = case_dir / "ac2-ff-bare.git"
    node_ff = case_dir / "ac2-ff-node"
    init_git_worktree(r, git_ff, fmt)
    main_ff = commit_files(r, git_ff, {"a.txt": "a0\n"}, "base", "1700000001")
    r.git(git_ff, "checkout", "-b", "topic")
    topic_ff = commit_files(r, git_ff, {"a.txt": "a1\n"}, "ff commit", "1700000002")
    r.git(git_ff, "checkout", "main")
    export_bare_loose(r, git_ff, bare_ff, fmt)
    r.git(git_ff, "merge", "--ff-only", "topic", ts=MERGE_TS)
    git_ff_oid = r.git(git_ff, "rev-parse", "HEAD", ts=MERGE_TS)
    require(git_ff_oid == topic_ff, "git ff sanity")

    r.fg_run("init", node_ff, TENANT, REPO, fmt)
    r.fg_run("import", node_ff, TENANT, REPO, ADMIN, "ac2-ff-import", bare_ff)
    r.fg_json(
        "pr", "open", node_ff, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac2-ff-open",
        "--expected-version", "0",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_ff,
        "--target-ref", "refs/heads/main", "--expected-target", main_ff,
        "--title", "FF PR", "--body", "Verify fast-forward",
        "--object-format", fmt,
    )
    # Forbid fast-forward (squash only).
    r.fg_json(
        "protection", "set", node_ff, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac2-ff-p1",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", ADMIN,
        "--allow-merge-method", "refs/heads/main:squash",
        "--object-format", fmt,
    )
    denied_ff = r.fg_json(
        "pr", "fast-forward", node_ff, TENANT, REPO, "1", "--trusted-local",
        "--principal", SUBMITTER, "--idempotency-key", "ac2-ff-deny",
        "--expected-version", "1",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_ff,
        "--target-ref", "refs/heads/main", "--expected-target", main_ff,
        "--object-format", fmt,
        expect=3,
    )
    require(denied_ff["refusal_code"] == "ProtectedRefTransitionDenied", f"unexpected ff refusal: {denied_ff}")

    # Permit fast-forward twin.
    r.fg_json(
        "protection", "set", node_ff, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac2-ff-p2",
        "--expected-version", "1", "--expected-epoch", "2",
        "--admin", ADMIN,
        "--allow-merge-method", "refs/heads/main:fast-forward",
        "--object-format", fmt,
    )
    allowed_ff = r.fg_json(
        "pr", "fast-forward", node_ff, TENANT, REPO, "1", "--trusted-local",
        "--principal", SUBMITTER, "--idempotency-key", "ac2-ff-allow",
        "--expected-version", "1",
        "--source-ref", "refs/heads/topic", "--expected-source", topic_ff,
        "--target-ref", "refs/heads/main", "--expected-target", main_ff,
        "--object-format", fmt,
    )
    require(allowed_ff["outcome"] == "committed", f"permitted ff failed: {allowed_ff}")
    require(fg_refs(r, node_ff)["refs/heads/main"] == git_ff_oid, "main ref != git ff OID")
    return True


def run_ac3(r: Runner, case_dir: Path, fmt: str) -> bool:
    """AC3: Unchanged-diff survival admits PR B after PR A merges; changed diff & default rule refuse."""
    git_repo = case_dir / "ac3-git"
    bare = case_dir / "ac3-bare.git"
    init_git_worktree(r, git_repo, fmt)
    m0 = commit_files(r, git_repo, {"a.txt": "a0\n", "b.txt": "b0\n", "c.txt": "c0\n"}, "base", "1700000001")
    r.git(git_repo, "checkout", "-b", "topic-a", m0)
    ca = commit_files(r, git_repo, {"a.txt": "a1\n"}, "edit a", "1700000002")
    r.git(git_repo, "checkout", "-b", "topic-b", m0)
    cb = commit_files(r, git_repo, {"b.txt": "b1\n"}, "edit b", "1700000003")
    r.git(git_repo, "checkout", "-b", "topic-c", m0)
    cc1 = commit_files(r, git_repo, {"c.txt": "c1\n"}, "edit c1", "1700000004")
    r.git(git_repo, "checkout", "-b", "topic-c-v2", cc1)
    cc2 = commit_files(r, git_repo, {"c.txt": "c2\n"}, "edit c2", "1700000005")
    r.git(git_repo, "checkout", "main")
    export_bare_loose(r, git_repo, bare, fmt)

    # --- Part A: unchanged-diff rule enabled ---
    node_surv = case_dir / "ac3-surv-node"
    r.fg_run("init", node_surv, TENANT, REPO, fmt)
    r.fg_run("import", node_surv, TENANT, REPO, ADMIN, "ac3-import", bare)
    r.fg_json(
        "protection", "set", node_surv, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac3-prot",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", ADMIN,
        "--require-reviewer", f"refs/heads/main:{REV1}",
        "--approval-survival", "refs/heads/main:unchanged-diff",
        "--object-format", fmt,
    )
    shown = r.fg_json("protection", "show", node_surv, TENANT, REPO, "--trusted-local", "--object-format", fmt)
    require(shown["policy"]["branches"][0]["approval_survival"] == "unchanged_diff", f"show: {shown}")

    for num, ref, tip, title in [
        ("1", "refs/heads/topic-a", ca, "PR A"),
        ("2", "refs/heads/topic-b", cb, "PR B"),
        ("3", "refs/heads/topic-c", cc1, "PR C"),
    ]:
        r.fg_json(
            "pr", "open", node_surv, TENANT, REPO, num, "--trusted-local",
            "--principal", ADMIN, "--idempotency-key", f"ac3-open-{num}",
            "--expected-version", "0",
            "--source-ref", ref, "--expected-source", tip,
            "--target-ref", "refs/heads/main", "--expected-target", m0,
            "--title", title, "--body", title, "--object-format", fmt,
        )
    # Prepare and approve PR A, PR B, PR C on M0.
    bundles = {}
    for num, ref, tip in [("1", "refs/heads/topic-a", ca), ("2", "refs/heads/topic-b", cb), ("3", "refs/heads/topic-c", cc1)]:
        bpath = case_dir / f"ac3-cand-{num}.bundle"
        prep = r.fg_json(
            "merge", "prepare", node_surv, TENANT, REPO, "refs/heads/main", bpath,
            "--trusted-local", "--profile", "path-v1", "--source-ref", ref,
            "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
            "--timestamp", MERGE_TS, "--message", f"Squash PR {num}\n",
            "--method", "squash", "--object-format", fmt,
        )
        bundles[num] = (bpath, prep)
        rev = r.fg_json(
            "pr", "review", node_surv, TENANT, REPO, num, "--trusted-local",
            "--principal", REV1, "--idempotency-key", f"ac3-rev-{num}",
            "--expected-version", "1", "--review-version", "0", "--decision", "approve",
            "--source-ref", ref, "--target-ref", "refs/heads/main",
            "--source-tip", tip, "--target-tip", m0,
            "--merge-base", prep["merge_base"], "--candidate", prep["candidate_commit"],
            "--policy-epoch", "2", "--bundle", bpath,
        )
        require(rev["outcome"] == "committed", f"review PR {num} failed: {rev}")

    # Merge PR A -> advances main to M1.
    b1, p1 = bundles["1"]
    m1_res = r.fg_json(
        "merge", "apply", node_surv, TENANT, REPO, "refs/heads/main", b1,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac3-merge-1",
        "--source-ref", "refs/heads/topic-a", "--expected-source", ca,
        "--expected-target", m0, "--merge-base", p1["merge_base"],
        "--expected-commit", p1["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1", "--method", "squash",
    )
    require(m1_res["outcome"] == "committed", f"merge PR A failed: {m1_res}")
    m1 = p1["candidate_commit"]

    # Sync PR B to M1 and merge WITHOUT re-approval -> MUST SUCCEED!
    r.fg_json(
        "pr", "update", node_surv, TENANT, REPO, "2", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac3-sync-2",
        "--expected-version", "1",
        "--source-ref", "refs/heads/topic-b", "--expected-source", cb,
        "--target-ref", "refs/heads/main", "--expected-target", m1,
        "--title", "PR B", "--body", "PR B", "--object-format", fmt,
    )
    b2_new = case_dir / "ac3-cand-2-m1.bundle"
    p2_new = r.fg_json(
        "merge", "prepare", node_surv, TENANT, REPO, "refs/heads/main", b2_new,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic-b",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Squash PR 2 on M1\n",
        "--method", "squash", "--object-format", fmt,
    )
    m2_res = r.fg_json(
        "merge", "apply", node_surv, TENANT, REPO, "refs/heads/main", b2_new,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac3-merge-2-surv",
        "--source-ref", "refs/heads/topic-b", "--expected-source", cb,
        "--expected-target", m1, "--merge-base", p2_new["merge_base"],
        "--expected-commit", p2_new["candidate_commit"],
        "--pull-request", "2", "--expected-version", "2", "--method", "squash",
    )
    require(m2_res["outcome"] == "committed", f"PR B unchanged-diff survival merge failed: {m2_res}")
    m2 = p2_new["candidate_commit"]

    # Change PR C's diff (advance topic-c from cc1 -> cc2 via fg branch update), sync PR C -> MUST REFUSE until re-approved!
    r.fg_json(
        "branch", "update", node_surv, TENANT, REPO,
        "--trusted-local", "--principal", ADMIN, "--idempotency-key", "ac3-push-c2",
        "--ref", "refs/heads/topic-c", "--expected-tip", cc1, "--target", cc2, "--object-format", fmt,
    )
    r.fg_json(
        "pr", "update", node_surv, TENANT, REPO, "3", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac3-sync-3",
        "--expected-version", "1",
        "--source-ref", "refs/heads/topic-c", "--expected-source", cc2,
        "--target-ref", "refs/heads/main", "--expected-target", m2,
        "--title", "PR C", "--body", "PR C", "--object-format", fmt,
    )
    b3_new = case_dir / "ac3-cand-3-c2.bundle"
    p3_new = r.fg_json(
        "merge", "prepare", node_surv, TENANT, REPO, "refs/heads/main", b3_new,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic-c",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Squash PR 3 v2\n",
        "--method", "squash", "--object-format", fmt,
    )
    denied_c = r.fg_json(
        "merge", "apply", node_surv, TENANT, REPO, "refs/heads/main", b3_new,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac3-deny-3-changed",
        "--source-ref", "refs/heads/topic-c", "--expected-source", cc2,
        "--expected-target", m2, "--merge-base", p3_new["merge_base"],
        "--expected-commit", p3_new["candidate_commit"],
        "--pull-request", "3", "--expected-version", "2", "--method", "squash",
        expect=2,
    )
    require(denied_c["refusal_code"] == "EvidenceStale", f"changed diff should refuse EvidenceStale: {denied_c}")

    # Re-approve PR C -> now merges!
    r.fg_json(
        "pr", "review", node_surv, TENANT, REPO, "3", "--trusted-local",
        "--principal", REV1, "--idempotency-key", "ac3-reapprove-3",
        "--expected-version", "2", "--review-version", "1", "--decision", "approve",
        "--source-ref", "refs/heads/topic-c", "--target-ref", "refs/heads/main",
        "--source-tip", cc2, "--target-tip", m2,
        "--merge-base", p3_new["merge_base"], "--candidate", p3_new["candidate_commit"],
        "--policy-epoch", "2", "--bundle", b3_new,
    )
    merged_c = r.fg_json(
        "merge", "apply", node_surv, TENANT, REPO, "refs/heads/main", b3_new,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac3-merge-3-ok",
        "--source-ref", "refs/heads/topic-c", "--expected-source", cc2,
        "--expected-target", m2, "--merge-base", p3_new["merge_base"],
        "--expected-commit", p3_new["candidate_commit"],
        "--pull-request", "3", "--expected-version", "2", "--method", "squash",
    )
    require(merged_c["outcome"] == "committed", f"re-approved PR C failed: {merged_c}")

    # --- Part B: Default rule (exact-candidate) preserves current refusal ---
    node_def = case_dir / "ac3-def-node"
    r.fg_run("init", node_def, TENANT, REPO, fmt)
    r.fg_run("import", node_def, TENANT, REPO, ADMIN, "ac3-def-import", bare)
    r.fg_json(
        "protection", "set", node_def, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac3-def-prot",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", ADMIN,
        "--require-reviewer", f"refs/heads/main:{REV1}",
        "--object-format", fmt,
    )
    for num, ref, tip in [("1", "refs/heads/topic-a", ca), ("2", "refs/heads/topic-b", cb)]:
        r.fg_json(
            "pr", "open", node_def, TENANT, REPO, num, "--trusted-local",
            "--principal", ADMIN, "--idempotency-key", f"ac3-def-open-{num}",
            "--expected-version", "0",
            "--source-ref", ref, "--expected-source", tip,
            "--target-ref", "refs/heads/main", "--expected-target", m0,
            "--title", f"PR {num}", "--body", f"PR {num}", "--object-format", fmt,
        )
    db1 = case_dir / "ac3-def-1.bundle"
    dp1 = r.fg_json(
        "merge", "prepare", node_def, TENANT, REPO, "refs/heads/main", db1,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic-a",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Squash A\n", "--method", "squash", "--object-format", fmt,
    )
    db2 = case_dir / "ac3-def-2.bundle"
    dp2 = r.fg_json(
        "merge", "prepare", node_def, TENANT, REPO, "refs/heads/main", db2,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic-b",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Squash B\n", "--method", "squash", "--object-format", fmt,
    )
    for num, ref, tip, bpath, prep in [
        ("1", "refs/heads/topic-a", ca, db1, dp1),
        ("2", "refs/heads/topic-b", cb, db2, dp2),
    ]:
        r.fg_json(
            "pr", "review", node_def, TENANT, REPO, num, "--trusted-local",
            "--principal", REV1, "--idempotency-key", f"ac3-def-rev-{num}",
            "--expected-version", "1", "--review-version", "0", "--decision", "approve",
            "--source-ref", ref, "--target-ref", "refs/heads/main",
            "--source-tip", tip, "--target-tip", m0,
            "--merge-base", prep["merge_base"], "--candidate", prep["candidate_commit"],
            "--policy-epoch", "2", "--bundle", bpath,
        )
    r.fg_json(
        "merge", "apply", node_def, TENANT, REPO, "refs/heads/main", db1,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac3-def-merge-1",
        "--source-ref", "refs/heads/topic-a", "--expected-source", ca,
        "--expected-target", m0, "--merge-base", dp1["merge_base"],
        "--expected-commit", dp1["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1", "--method", "squash",
    )
    dm1 = dp1["candidate_commit"]
    r.fg_json(
        "pr", "update", node_def, TENANT, REPO, "2", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac3-def-sync-2",
        "--expected-version", "1",
        "--source-ref", "refs/heads/topic-b", "--expected-source", cb,
        "--target-ref", "refs/heads/main", "--expected-target", dm1,
        "--title", "PR 2", "--body", "PR 2", "--object-format", fmt,
    )
    db2_m1 = case_dir / "ac3-def-2-m1.bundle"
    dp2_m1 = r.fg_json(
        "merge", "prepare", node_def, TENANT, REPO, "refs/heads/main", db2_m1,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic-b",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Squash B on M1\n", "--method", "squash", "--object-format", fmt,
    )
    denied_def = r.fg_json(
        "merge", "apply", node_def, TENANT, REPO, "refs/heads/main", db2_m1,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac3-def-deny-2",
        "--source-ref", "refs/heads/topic-b", "--expected-source", cb,
        "--expected-target", dm1, "--merge-base", dp2_m1["merge_base"],
        "--expected-commit", dp2_m1["candidate_commit"],
        "--pull-request", "2", "--expected-version", "2", "--method", "squash",
        expect=2,
    )
    require(denied_def["refusal_code"] == "EvidenceStale", f"default rule must refuse EvidenceStale: {denied_def}")
    return True


def run_ac4(r: Runner, case_dir: Path, fmt: str) -> bool:
    """AC4: Quorum (2 of 3) and path-ownership policies refuse under-approved and admit approved twins."""
    # --- Part A: 2-of-3 quorum ---
    git_q = case_dir / "ac4-quorum-git"
    bare_q = case_dir / "ac4-quorum-bare.git"
    node_q = case_dir / "ac4-quorum-node"
    init_git_worktree(r, git_q, fmt)
    m0 = commit_files(r, git_q, {"app.txt": "v0\n"}, "base", "1700000001")
    r.git(git_q, "checkout", "-b", "topic")
    t1 = commit_files(r, git_q, {"app.txt": "v1\n"}, "feat", "1700000002")
    r.git(git_q, "checkout", "main")
    export_bare_loose(r, git_q, bare_q, fmt)

    r.fg_run("init", node_q, TENANT, REPO, fmt)
    r.fg_run("import", node_q, TENANT, REPO, ADMIN, "ac4-q-import", bare_q)
    r.fg_json(
        "protection", "set", node_q, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac4-q-prot",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", ADMIN,
        "--require-reviewer", f"refs/heads/main:{REV1}",
        "--require-reviewer", f"refs/heads/main:{REV2}",
        "--require-reviewer", f"refs/heads/main:{REV3}",
        "--require-approvals", "refs/heads/main:2",
        "--object-format", fmt,
    )
    r.fg_json(
        "pr", "open", node_q, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac4-q-open",
        "--expected-version", "0",
        "--source-ref", "refs/heads/topic", "--expected-source", t1,
        "--target-ref", "refs/heads/main", "--expected-target", m0,
        "--title", "Quorum PR", "--body", "2 of 3", "--object-format", fmt,
    )
    qb = case_dir / "ac4-q.bundle"
    qp = r.fg_json(
        "merge", "prepare", node_q, TENANT, REPO, "refs/heads/main", qb,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Quorum merge\n", "--method", "squash", "--object-format", fmt,
    )
    # 1 of 3 approval -> REFUSED.
    r.fg_json(
        "pr", "review", node_q, TENANT, REPO, "1", "--trusted-local",
        "--principal", REV1, "--idempotency-key", "ac4-q-rev1",
        "--expected-version", "1", "--review-version", "0", "--decision", "approve",
        "--source-ref", "refs/heads/topic", "--target-ref", "refs/heads/main",
        "--source-tip", t1, "--target-tip", m0,
        "--merge-base", qp["merge_base"], "--candidate", qp["candidate_commit"],
        "--policy-epoch", "2", "--bundle", qb,
    )
    denied_q = r.fg_json(
        "merge", "apply", node_q, TENANT, REPO, "refs/heads/main", qb,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac4-q-deny-1of3",
        "--source-ref", "refs/heads/topic", "--expected-source", t1,
        "--expected-target", m0, "--merge-base", qp["merge_base"],
        "--expected-commit", qp["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1", "--method", "squash",
        expect=2,
    )
    require(denied_q["outcome"] == "refused", f"1-of-3 quorum must refuse: {denied_q}")

    # 2 of 3 approval (REV3 never votes) -> COMMITTED!
    r.fg_json(
        "pr", "review", node_q, TENANT, REPO, "1", "--trusted-local",
        "--principal", REV2, "--idempotency-key", "ac4-q-rev2",
        "--expected-version", "1", "--review-version", "0", "--decision", "approve",
        "--source-ref", "refs/heads/topic", "--target-ref", "refs/heads/main",
        "--source-tip", t1, "--target-tip", m0,
        "--merge-base", qp["merge_base"], "--candidate", qp["candidate_commit"],
        "--policy-epoch", "2", "--bundle", qb,
    )
    ok_q = r.fg_json(
        "merge", "apply", node_q, TENANT, REPO, "refs/heads/main", qb,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac4-q-allow-2of3",
        "--source-ref", "refs/heads/topic", "--expected-source", t1,
        "--expected-target", m0, "--merge-base", qp["merge_base"],
        "--expected-commit", qp["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1", "--method", "squash",
    )
    require(ok_q["outcome"] == "committed", f"2-of-3 quorum must admit: {ok_q}")

    # --- Part B: Path-ownership rule ---
    git_p = case_dir / "ac4-path-git"
    bare_p = case_dir / "ac4-path-bare.git"
    node_p = case_dir / "ac4-path-node"
    init_git_worktree(r, git_p, fmt)
    pm0 = commit_files(r, git_p, {"security/policy.txt": "v0\n"}, "base", "1700000001")
    r.git(git_p, "checkout", "-b", "topic")
    pt1 = commit_files(r, git_p, {"security/policy.txt": "v1\n"}, "sec edit", "1700000002")
    r.git(git_p, "checkout", "main")
    export_bare_loose(r, git_p, bare_p, fmt)

    r.fg_run("init", node_p, TENANT, REPO, fmt)
    r.fg_run("import", node_p, TENANT, REPO, ADMIN, "ac4-p-import", bare_p)
    r.fg_json(
        "protection", "set", node_p, TENANT, REPO, "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac4-p-prot",
        "--expected-version", "0", "--expected-epoch", "1",
        "--admin", ADMIN,
        "--require-path-review", f"refs/heads/main:subtree:{b'security'.hex()}:1:{SEC_OWNER}",
        "--object-format", fmt,
    )
    r.fg_json(
        "pr", "open", node_p, TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "ac4-p-open",
        "--expected-version", "0",
        "--source-ref", "refs/heads/topic", "--expected-source", pt1,
        "--target-ref", "refs/heads/main", "--expected-target", pm0,
        "--title", "Security PR", "--body", "Path owner required", "--object-format", fmt,
    )
    pb = case_dir / "ac4-p.bundle"
    pp = r.fg_json(
        "merge", "prepare", node_p, TENANT, REPO, "refs/heads/main", pb,
        "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic",
        "--author", AUTHOR_SPEC, "--committer", COMMITTER_SPEC,
        "--timestamp", MERGE_TS, "--message", "Security merge\n", "--method", "squash", "--object-format", fmt,
    )
    # Without SEC_OWNER approval -> REFUSED.
    denied_p = r.fg_json(
        "merge", "apply", node_p, TENANT, REPO, "refs/heads/main", pb,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac4-p-deny",
        "--source-ref", "refs/heads/topic", "--expected-source", pt1,
        "--expected-target", pm0, "--merge-base", pp["merge_base"],
        "--expected-commit", pp["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1", "--method", "squash",
        expect=2,
    )
    require(denied_p["outcome"] == "refused", f"unapproved path owner must refuse: {denied_p}")

    # SEC_OWNER approves -> COMMITTED!
    r.fg_json(
        "pr", "review", node_p, TENANT, REPO, "1", "--trusted-local",
        "--principal", SEC_OWNER, "--idempotency-key", "ac4-p-rev",
        "--expected-version", "1", "--review-version", "0", "--decision", "approve",
        "--source-ref", "refs/heads/topic", "--target-ref", "refs/heads/main",
        "--source-tip", pt1, "--target-tip", pm0,
        "--merge-base", pp["merge_base"], "--candidate", pp["candidate_commit"],
        "--policy-epoch", "2", "--bundle", pb,
    )
    ok_p = r.fg_json(
        "merge", "apply", node_p, TENANT, REPO, "refs/heads/main", pb,
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "ac4-p-allow",
        "--source-ref", "refs/heads/topic", "--expected-source", pt1,
        "--expected-target", pm0, "--merge-base", pp["merge_base"],
        "--expected-commit", pp["candidate_commit"],
        "--pull-request", "1", "--expected-version", "1", "--method", "squash",
    )
    require(ok_p["outcome"] == "committed", f"approved path owner must admit: {ok_p}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--git", default="git")
    args = parser.parse_args()

    r = Runner(args.fg, args.work, args.git)
    facts: dict[str, bool] = {}
    for fmt in ("sha1", "sha256"):
        fmt_dir = args.work / fmt
        fmt_dir.mkdir(parents=True, exist_ok=True)
        facts[f"{fmt}_ac1_reopen_comments_and_fg_at"] = run_ac1(r, fmt_dir, fmt)
        facts[f"{fmt}_ac2_squash_and_ff_match_git_and_policy_twins"] = run_ac2(r, fmt_dir, fmt)
        facts[f"{fmt}_ac3_approval_survival_unchanged_changed_and_default"] = run_ac3(r, fmt_dir, fmt)
        facts[f"{fmt}_ac4_quorum_and_path_ownership_twins"] = run_ac4(r, fmt_dir, fmt)

    args.summary.write_text(
        json.dumps({"complete": True, "facts": facts}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
