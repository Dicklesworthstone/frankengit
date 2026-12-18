#!/usr/bin/env python3
"""FG-083b: Real-binary merge-queue invalidation, concurrent race, policy-shift,
reordering, cancellation, and reply-loss recovery campaign.

Drives the compiled native `fg` binary across BOTH SHA-1 and SHA-256 through:
1. Concurrent multi-process `fg queue enqueue` race on the same expected version,
   verifying exact single-winner CAS, loser convergence on retry, and named
   tie-break ordering `(priority DESC, enqueued_version ASC, pull_request ASC)`.
2. Target-branch movement invalidating an already-prepared candidate (`C9_on_T0`)
   when preceding head PR #7 lands (`T0 -> T1`) under `--require-merge-queue`
   (which also refuses direct `fg branch update`), proving zero stale lands,
   recording wasted preparation/check work, refreshing, re-preparing `C9_on_T1`,
   and landing atomically.
3. Policy-snapshot movement & changed approvals (`policy_epoch` advancing and
   required reviewer rotating `REV1 -> REV2`), proving stale-epoch and
   old-reviewer landings refuse fail-closed with zero stale lands until a fresh
   approval on the exact candidate at the new `policy_epoch` is recorded.
4. Queue reordering, cancellation (`fg queue dequeue --reason withdrawn`), and
   reply-loss idempotency recovery (exact retry + `fg outcome` returning the
   original `tx_id` & `decision_sequence` without mutating later queue state,
   while altered-parameter key reuse refuses fail-closed).
5. Independent readback via `fg at ... refs`, `fg queue show`, `fg pr show`,
   `fg export`, and pinned stock `git fsck --full --strict` when available.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

TENANT = "11" * 16
REPOSITORY = "22" * 16
OWNER = "33" * 16
REVIEWER_1 = "44" * 16
REVIEWER_2 = "55" * 16
TARGET = "refs/heads/main"


class RaceCampaignError(RuntimeError):
    """Fail-closed invariant violation in the FG-083b race campaign."""


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RaceCampaignError(msg)


def _git_oid(algorithm: str, kind: str, body: bytes) -> str:
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    h = hashlib.sha1(raw) if algorithm == "sha1" else hashlib.sha256(raw)
    return h.hexdigest()


def _write_loose(source: Path, algorithm: str, kind: str, body: bytes) -> str:
    oid = _git_oid(algorithm, kind, body)
    p = source / "objects" / oid[:2] / oid[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(zlib.compress(f"{kind} {len(body)}\0".encode("ascii") + body))
    return oid


def _make_tree(source: Path, algorithm: str, entries: list[tuple[str, str, str]]) -> str:
    parts: list[bytes] = []
    for mode, name, oid in sorted(entries, key=lambda e: e[1].encode("utf-8")):
        parts.append(f"{mode} {name}\0".encode("utf-8") + bytes.fromhex(oid))
    return _write_loose(source, algorithm, "tree", b"".join(parts))


def _make_commit(
    source: Path, algorithm: str, tree: str, parents: list[str], message: str, ts: int
) -> str:
    lines = [f"tree {tree}"]
    for p in parents:
        lines.append(f"parent {p}")
    lines.append(f"author QueueRace <queue@example.invalid> {ts} +0000")
    lines.append(f"committer QueueRace <queue@example.invalid> {ts} +0000")
    lines.append("")
    lines.append(message)
    return _write_loose(source, algorithm, "commit", ("\n".join(lines) + "\n").encode("utf-8"))


def build_source_repo(source: Path, algorithm: str) -> dict[str, str]:
    """Build a native loose Git directory in pure Python stdlib (no git binary)."""
    (source / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (source / "HEAD").write_text(f"ref: {TARGET}\n", encoding="ascii")
    b_base = _write_loose(source, algorithm, "blob", b"base-v0\n")
    b_pr7 = _write_loose(source, algorithm, "blob", b"pr7-ff\n")
    b_pr9 = _write_loose(source, algorithm, "blob", b"pr9-div\n")
    b_pr11 = _write_loose(source, algorithm, "blob", b"pr11-div\n")
    b_pr13 = _write_loose(source, algorithm, "blob", b"pr13-cancel\n")

    t_base = _make_tree(source, algorithm, [("100644", "base.txt", b_base)])
    target_t0 = _make_commit(source, algorithm, t_base, [], "base target T0", 1_700_000_000)

    t_pr7 = _make_tree(
        source, algorithm, [("100644", "base.txt", b_base), ("100644", "pr7.txt", b_pr7)]
    )
    pr7_tip = _make_commit(source, algorithm, t_pr7, [target_t0], "PR 7 fast-forward", 1_700_000_010)

    t_pr9 = _make_tree(
        source, algorithm, [("100644", "base.txt", b_base), ("100644", "pr9.txt", b_pr9)]
    )
    pr9_tip = _make_commit(source, algorithm, t_pr9, [target_t0], "PR 9 divergent", 1_700_000_020)

    t_pr11 = _make_tree(
        source, algorithm, [("100644", "base.txt", b_base), ("100644", "pr11.txt", b_pr11)]
    )
    pr11_tip = _make_commit(source, algorithm, t_pr11, [target_t0], "PR 11 divergent", 1_700_000_030)

    t_pr13 = _make_tree(
        source, algorithm, [("100644", "base.txt", b_base), ("100644", "pr13.txt", b_pr13)]
    )
    pr13_tip = _make_commit(source, algorithm, t_pr13, [target_t0], "PR 13 cancel", 1_700_000_040)

    t_direct = _make_tree(
        source, algorithm, [("100644", "base.txt", b_base), ("100644", "direct.txt", b_pr7)]
    )
    direct_tip = _make_commit(
        source, algorithm, t_direct, [target_t0], "direct bypass attempt", 1_700_000_050
    )

    for ref_tail, oid in (
        ("main", target_t0),
        ("pr7", pr7_tip),
        ("pr9", pr9_tip),
        ("pr11", pr11_tip),
        ("pr13", pr13_tip),
        ("direct-attempt", direct_tip),
    ):
        (source / "refs" / "heads" / ref_tail).write_text(f"{oid}\n", encoding="ascii")

    return {
        "target_t0": target_t0,
        "pr7": pr7_tip,
        "pr9": pr9_tip,
        "pr11": pr11_tip,
        "pr13": pr13_tip,
        "direct": direct_tip,
    }


def verify_export_with_stock_git(
    fg_bin: Path, node: Path, algorithm: str, out_dir: Path, git_bin: str | None
) -> dict[str, Any]:
    """Export canonical repository via `fg export` and verify pack + fsck with stock git."""
    pack_path = out_dir / f"exported-{algorithm}.pack"
    exp = subprocess.run(
        [str(fg_bin), "export", str(node), TENANT, REPOSITORY, str(pack_path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    require(exp.returncode == 0, f"fg export failed: {exp.stderr!r}")
    require(pack_path.is_file() and pack_path.stat().st_size > 0, "empty exported pack")
    pack_sha = hashlib.sha256(pack_path.read_bytes()).hexdigest()

    if not git_bin:
        return {"exported_pack_sha256": pack_sha, "git_fsck_verified": False}

    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["GIT_TERMINAL_PROMPT"] = "0"
    g_path = Path(git_bin)
    libexec = g_path.parent.parent / "libexec" / "git-core"
    if libexec.is_dir():
        env["GIT_EXEC_PATH"] = str(libexec)

    bare = out_dir / f"verify-{algorithm}.git"
    init_cmd = [git_bin, "init", "--bare", f"--object-format={algorithm}", str(bare)]
    init_p = subprocess.run(init_cmd, capture_output=True, text=True, env=env, check=False)
    require(init_p.returncode == 0, f"git init bare failed: {init_p.stderr!r}")

    with pack_path.open("rb") as fh:
        unp = subprocess.run(
            [git_bin, "-C", str(bare), "unpack-objects", "--strict"],
            stdin=fh,
            capture_output=True,
            env=env,
            check=False,
        )
    require(unp.returncode == 0, f"git unpack-objects --strict failed: {unp.stderr!r}")

    fsck = subprocess.run(
        [git_bin, "-C", str(bare), "fsck", "--full", "--strict"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    require(fsck.returncode == 0, f"git fsck --full --strict failed: {fsck.stderr!r}")
    return {
        "exported_pack_sha256": pack_sha,
        "exported_pack_bytes": pack_path.stat().st_size,
        "git_fsck_verified": True,
    }


class FgDriver:
    def __init__(self, binary: Path, root: Path, algorithm: str) -> None:
        self.binary = binary
        self.root = root
        self.algorithm = algorithm
        self.node = root / "node"
        self.evidence = root / "commands"
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.incarnation: str | None = None
        self._lock = threading.Lock()
        self.calls = 0

    def run_raw(self, arguments: list[Any], timeout: int = 120) -> subprocess.CompletedProcess[bytes]:
        args = [str(self.binary), *[str(a) for a in arguments]]
        start = time.monotonic()
        res = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
        elapsed = round(time.monotonic() - start, 6)
        with self._lock:
            self.calls += 1
            stem = f"{self.calls:03d}"
            (self.evidence / f"{stem}.stdout").write_bytes(res.stdout)
            (self.evidence / f"{stem}.stderr").write_bytes(res.stderr)
            with (self.root / "commands.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "call": self.calls,
                            "command": args,
                            "exit_code": res.returncode,
                            "elapsed_s": elapsed,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
        return res

    def run(self, arguments: list[Any], expected: int = 0) -> subprocess.CompletedProcess[bytes]:
        res = self.run_raw(arguments)
        require(
            res.returncode == expected,
            f"fg {' '.join(map(str, arguments[:3]))}: exit {res.returncode}, "
            f"expected {expected}; stderr={res.stderr.decode('utf-8', 'replace')!r}; "
            f"stdout={res.stdout.decode('utf-8', 'replace')!r}",
        )
        return res

    def json_cmd(self, arguments: list[Any], expected: int = 0) -> dict[str, Any]:
        res = self.run(arguments, expected=expected)
        doc = json.loads(res.stdout.decode("utf-8"))
        require(doc.get("node_closed", True) is True, f"node not closed cleanly: {doc}")
        return doc

    def queue_base(self, action: str, number: int = 1) -> list[Any]:
        args: list[Any] = [
            "queue",
            action,
            self.node,
            TENANT,
            REPOSITORY,
            number,
            "--trusted-local",
            "--object-format",
            self.algorithm,
        ]
        if self.incarnation is not None:
            args += ["--expected-incarnation", self.incarnation]
        return args

    def queue_show(self, number: int = 1, expected: int = 0) -> dict[str, Any]:
        return self.json_cmd(self.queue_base("show", number), expected=expected)

    def queue_mutate(
        self,
        action: str,
        version: int,
        key: str,
        extra: list[Any],
        expected_code: str | None = None,
        principal: str = OWNER,
    ) -> dict[str, Any]:
        args = self.queue_base(action, 1) + [
            "--principal",
            principal,
            "--idempotency-key",
            key,
            "--expected-version",
            version,
            "--target-ref",
            TARGET,
            *extra,
        ]
        doc = self.json_cmd(args, expected=0 if expected_code is None else 3)
        require(doc["committed"] is (expected_code is None), f"unexpected committed flag: {doc}")
        require(
            doc["refusal_code"] == expected_code,
            f"expected refusal_code={expected_code!r}, got {doc['refusal_code']!r} ({doc})",
        )
        return doc

    def refs_map(self) -> dict[str, str]:
        raw = self.run(["at", self.node, TENANT, REPOSITORY, "latest", "refs"]).stdout.decode("utf-8")
        out: dict[str, str] = {}
        for line in raw.splitlines():
            s = line.strip()
            if " -> " in s:
                ref_name, oid = s.split(" -> ", 1)
                out[ref_name.strip()] = oid.strip()
        return out

    def open_pr(self, num: int, source_ref: str, source_tip: str, target_tip: str) -> dict[str, Any]:
        return self.json_cmd(
            [
                "pr",
                "open",
                self.node,
                TENANT,
                REPOSITORY,
                num,
                "--trusted-local",
                "--object-format",
                self.algorithm,
                "--principal",
                OWNER,
                "--idempotency-key",
                f"open-pr-{num}",
                "--expected-version",
                0,
                "--source-ref",
                source_ref,
                "--target-ref",
                TARGET,
                "--expected-source",
                source_tip,
                "--expected-target",
                target_tip,
                "--title",
                f"Race PR {num}",
                "--body",
                f"Merge queue race candidate {num}",
            ]
        )

    def pr_show(self, num: int) -> dict[str, Any]:
        return self.json_cmd(
            [
                "pr",
                "show",
                self.node,
                TENANT,
                REPOSITORY,
                num,
                "--trusted-local",
                "--object-format",
                self.algorithm,
            ]
        )


def run_format_campaign(
    fg_bin: Path, root: Path, algorithm: str, git_bin: str | None
) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=False)
    source = root / "source"
    tips = build_source_repo(source, algorithm)
    t0 = tips["target_t0"]

    d = FgDriver(fg_bin, root, algorithm)
    d.run(["init", d.node, TENANT, REPOSITORY, algorithm])
    d.run(["import", d.node, TENANT, REPOSITORY, OWNER, "race-import", source])
    d.incarnation = d.queue_show(1, expected=4)["repository_incarnation"]

    for num, branch, tip in (
        (7, "refs/heads/pr7", tips["pr7"]),
        (9, "refs/heads/pr9", tips["pr9"]),
        (11, "refs/heads/pr11", tips["pr11"]),
        (13, "refs/heads/pr13", tips["pr13"]),
    ):
        d.open_pr(num, branch, tip, t0)

    # ------------------------------------------------------------------
    # 1. Real concurrent OS-process enqueue race on expected-version 0
    # ------------------------------------------------------------------
    barrier = threading.Barrier(2)

    def race_enqueue(pr_num: int, branch: str, tip: str, prio: int, key: str) -> dict[str, Any]:
        args = d.queue_base("enqueue", 1) + [
            "--principal",
            OWNER,
            "--idempotency-key",
            key,
            "--expected-version",
            0,
            "--target-ref",
            TARGET,
            "--pull-request",
            pr_num,
            "--expected-pull-version",
            1,
            "--source-ref",
            branch,
            "--expected-source-tip",
            tip,
            "--expected-target-tip",
            t0,
            "--priority",
            prio,
        ]
        barrier.wait(timeout=15)
        res = d.run_raw(args)
        require(
            res.returncode in (0, 3),
            f"concurrent enqueue PR {pr_num} unexpected exit {res.returncode}: {res.stderr!r}",
        )
        doc = json.loads(res.stdout.decode("utf-8"))
        return {"pr": pr_num, "exit_code": res.returncode, "doc": doc}

    with ThreadPoolExecutor(max_workers=2) as pool:
        f7 = pool.submit(race_enqueue, 7, "refs/heads/pr7", tips["pr7"], 5, "race-enq-7")
        f9 = pool.submit(race_enqueue, 9, "refs/heads/pr9", tips["pr9"], 10, "race-enq-9")
        r7, r9 = f7.result(), f9.result()

    winners = [r for r in (r7, r9) if r["exit_code"] == 0]
    losers = [r for r in (r7, r9) if r["exit_code"] == 3]
    require(
        len(winners) == 1 and len(losers) == 1,
        f"concurrent enqueue race must have 1 winner & 1 loser: r7={r7['exit_code']} r9={r9['exit_code']}",
    )
    loser = losers[0]
    require(
        loser["doc"]["refusal_code"] in ("EvidenceStale", "VersionConflict"),
        f"unexpected loser refusal code: {loser['doc']}",
    )

    # Retry loser at observed queue version 1, then enqueue PR #11 (priority 5) at version 2.
    if loser["pr"] == 7:
        d.queue_mutate(
            "enqueue",
            1,
            "race-enq-7-retry",
            [
                "--pull-request", 7, "--expected-pull-version", 1,
                "--source-ref", "refs/heads/pr7", "--expected-source-tip", tips["pr7"],
                "--expected-target-tip", t0, "--priority", 5,
            ],
        )
    else:
        d.queue_mutate(
            "enqueue",
            1,
            "race-enq-9-retry",
            [
                "--pull-request", 9, "--expected-pull-version", 1,
                "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
                "--expected-target-tip", t0, "--priority", 10,
            ],
        )
    d.queue_mutate(
        "enqueue",
        2,
        "enq-11",
        [
            "--pull-request", 11, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr11", "--expected-source-tip", tips["pr11"],
            "--expected-target-tip", t0, "--priority", 5,
        ],
    )
    q_after_enq = d.queue_show(1)["queue"]
    # Named tie-break: priority 10 (#9) first, then FIFO between equal-priority 5 (#7 before #11).
    require(q_after_enq["order"] == [9, 7, 11], f"tie-break order mismatch: {q_after_enq}")

    # ------------------------------------------------------------------
    # 2. Install --require-merge-queue (policy_epoch 1 -> 2), prepare PR #9
    #    on T0, then land PR #7 (T0 -> T1) and verify PR #9's T0 candidate
    #    is invalidated (ZERO stale lands).
    # ------------------------------------------------------------------
    pol1 = d.json_cmd(
        [
            "protection", "set", d.node, TENANT, REPOSITORY, "--trusted-local",
            "--object-format", algorithm, "--principal", OWNER,
            "--idempotency-key", "pol-queue-only", "--expected-version", 0,
            "--expected-epoch", 1, "--admin", OWNER,
            "--require-merge-queue", TARGET,
        ]
    )
    require(pol1["committed"] and pol1["committed_policy_epoch"] == 2, f"pol1: {pol1}")
    # Direct branch update MUST be refused under --require-merge-queue.
    direct_refusal = d.json_cmd(
        [
            "branch", "update", d.node, TENANT, REPOSITORY, "--trusted-local",
            "--object-format", algorithm, "--principal", OWNER,
            "--idempotency-key", "direct-bypass", "--ref", TARGET,
            "--expected-tip", t0, "--target", tips["direct"],
        ],
        expected=3,
    )
    require(
        direct_refusal["refusal_code"] == "ProtectedRefTransitionDenied",
        f"direct bypass not refused as expected: {direct_refusal}",
    )

    # Prepare two-parent candidate C9_on_T0 while PR #9 is head (queue version 3).
    c9_t0_bundle = root / "c9-on-t0.bundle"
    prep9_t0 = d.json_cmd(
        d.queue_base("prepare", 1)
        + [
            "--expected-version", 3, "--target-ref", TARGET,
            "--pull-request", 9, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t0, "--expected-policy-epoch", 2,
            "--profile", "path-v1", "--author", "Queue <queue@example.invalid>",
            "--timestamp", 1_700_000_100, "--message", "PR 9 candidate on T0\n",
            "--output-bundle", c9_t0_bundle,
        ]
    )
    c9_on_t0 = prep9_t0["candidate_commit"]

    # Reorder queue to put PR #7 ahead of PR #9 ([7, 9, 11]), queue v3 -> v4.
    d.queue_mutate("reorder", 3, "reorder-7-head", ["--entry", 7, "--entry", 9, "--entry", 11])
    require(d.queue_show(1)["queue"]["order"] == [7, 9, 11], "reorder [7, 9, 11]")

    # Land PR #7 (fast-forward T0 -> T1), queue v4 -> v6.
    land7 = d.queue_mutate(
        "land",
        4,
        "land-pr7",
        [
            "--pull-request", 7, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr7", "--expected-source-tip", tips["pr7"],
            "--expected-target-tip", t0, "--expected-policy-epoch", 2,
        ],
    )
    t1 = tips["pr7"]
    require(d.refs_map()[TARGET] == t1, "PR 7 did not advance target to T1")
    require(d.queue_show(1)["queue"]["order"] == [9, 11], "queue after PR 7 land")

    # Attempt to land PR #9's ALREADY-PREPARED T0 candidate C9_on_T0 -> MUST REFUSE!
    stale_land_pr9 = d.queue_mutate(
        "land-candidate",
        6,
        "land-pr9-stale-t0",
        [
            "--pull-request", 9, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t0, "--expected-policy-epoch", 2,
            "--merge-base", prep9_t0["merge_base"],
            "--expected-commit", c9_on_t0, "--bundle", c9_t0_bundle,
        ],
        expected_code="TargetRefMoved",
    )
    wasted_checks_or_preparations = 1
    stale_lands = 0
    if d.refs_map()[TARGET] != t1:
        stale_lands += 1
    require(stale_lands == 0, "stale candidate moved target ref!")

    # ------------------------------------------------------------------
    # 3. Advance protection policy to require REVIEWER_1 with exact-candidate
    #    survival (policy_epoch 2 -> 3), refresh PR #9 to T1, prepare C9_on_T1,
    #    prove stale epoch & missing approval both refuse, then approve & land.
    # ------------------------------------------------------------------
    pol2 = d.json_cmd(
        [
            "protection", "set", d.node, TENANT, REPOSITORY, "--trusted-local",
            "--object-format", algorithm, "--principal", OWNER,
            "--idempotency-key", "pol-rev1", "--expected-version", 1,
            "--expected-epoch", 2, "--admin", OWNER,
            "--require-merge-queue", TARGET,
            "--require-reviewer", f"{TARGET}:{REVIEWER_1}",
            "--require-approvals", f"{TARGET}:1",
            "--approval-survival", f"{TARGET}:exact-candidate",
        ]
    )
    require(pol2["committed"] and pol2["committed_policy_epoch"] == 3, f"pol2: {pol2}")

    pr9_before_refresh = d.pr_show(9)["pull_request"]
    body9 = root / "pr9-body.txt"
    body9.write_text(pr9_before_refresh["data"]["body"], encoding="utf-8")
    d.queue_mutate(
        "refresh",
        6,
        "refresh-pr9-t1",
        [
            "--pull-request", 9, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t1, "--expected-policy-epoch", 3,
            "--expected-recorded-target-tip", t0,
            "--title", pr9_before_refresh["data"]["title"],
            "--body-file", body9,
        ],
    )
    c9_t1_bundle = root / "c9-on-t1.bundle"
    prep9_t1 = d.json_cmd(
        d.queue_base("prepare", 1)
        + [
            "--expected-version", 6, "--target-ref", TARGET,
            "--pull-request", 9, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t1, "--expected-policy-epoch", 3,
            "--profile", "path-v1", "--author", "Queue <queue@example.invalid>",
            "--timestamp", 1_700_000_200, "--message", "PR 9 candidate on T1\n",
            "--output-bundle", c9_t1_bundle,
        ]
    )
    c9_on_t1 = prep9_t1["candidate_commit"]
    require(c9_on_t1 != c9_on_t0, "refreshed candidate must differ from invalidated T0 candidate")

    # Landing C9_on_T1 with stale policy_epoch=2 MUST refuse (EvidenceStale).
    d.queue_mutate(
        "land-candidate",
        6,
        "land-pr9-stale-epoch2",
        [
            "--pull-request", 9, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t1, "--expected-policy-epoch", 2,
            "--merge-base", prep9_t1["merge_base"],
            "--expected-commit", c9_on_t1, "--bundle", c9_t1_bundle,
        ],
        expected_code="EvidenceStale",
    )
    # Landing C9_on_T1 at epoch=3 WITHOUT REVIEWER_1 approval MUST refuse (EvidenceMissing).
    d.queue_mutate(
        "land-candidate",
        6,
        "land-pr9-unapproved",
        [
            "--pull-request", 9, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t1, "--expected-policy-epoch", 3,
            "--merge-base", prep9_t1["merge_base"],
            "--expected-commit", c9_on_t1, "--bundle", c9_t1_bundle,
        ],
        expected_code="EvidenceMissing",
    )
    require(d.refs_map()[TARGET] == t1, "unapproved landing moved target!")

    # Record REVIEWER_1 approval bound to exact candidate C9_on_T1 at policy_epoch=3 -> lands cleanly!
    rev9 = d.json_cmd(
        [
            "pr", "review", d.node, TENANT, REPOSITORY, 9, "--trusted-local",
            "--principal", REVIEWER_1,
            "--idempotency-key", "approve-pr9-c1", "--expected-version", 2,
            "--review-version", 0, "--decision", "approve",
            "--source-ref", "refs/heads/pr9", "--target-ref", TARGET,
            "--source-tip", tips["pr9"], "--target-tip", t1,
            "--merge-base", prep9_t1["merge_base"], "--candidate", c9_on_t1,
            "--policy-epoch", 3, "--bundle", c9_t1_bundle,
        ]
    )
    require(
        rev9.get("outcome") == "committed" and rev9.get("published_to_repository") is True,
        f"review 9 failed: {rev9}",
    )

    land9_flags = [
        "--pull-request", 9, "--expected-pull-version", 2,
        "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
        "--expected-target-tip", t1, "--expected-policy-epoch", 3,
        "--merge-base", prep9_t1["merge_base"],
        "--expected-commit", c9_on_t1, "--bundle", c9_t1_bundle,
    ]
    land9 = d.queue_mutate("land-candidate", 6, "land-pr9-fresh", land9_flags)
    t2 = c9_on_t1
    require(d.refs_map()[TARGET] == t2, "PR 9 fresh candidate did not advance target to T2")
    require(d.queue_show(1)["queue"]["order"] == [11], "queue after PR 9 land")

    # ------------------------------------------------------------------
    # 4. Policy-snapshot movement + changed reviewer invalidating PR #11's
    #    already-approved candidate (REV1 epoch 3 -> REV2 epoch 4).
    # ------------------------------------------------------------------
    pr11_before = d.pr_show(11)["pull_request"]
    body11 = root / "pr11-body.txt"
    body11.write_text(pr11_before["data"]["body"], encoding="utf-8")
    d.queue_mutate(
        "refresh",
        8,
        "refresh-pr11-t2",
        [
            "--pull-request", 11, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr11", "--expected-source-tip", tips["pr11"],
            "--expected-target-tip", t2, "--expected-policy-epoch", 3,
            "--expected-recorded-target-tip", t0,
            "--title", pr11_before["data"]["title"],
            "--body-file", body11,
        ],
    )
    c11_bundle = root / "c11-on-t2.bundle"
    prep11 = d.json_cmd(
        d.queue_base("prepare", 1)
        + [
            "--expected-version", 8, "--target-ref", TARGET,
            "--pull-request", 11, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr11", "--expected-source-tip", tips["pr11"],
            "--expected-target-tip", t2, "--expected-policy-epoch", 3,
            "--profile", "path-v1", "--author", "Queue <queue@example.invalid>",
            "--timestamp", 1_700_000_300, "--message", "PR 11 candidate on T2\n",
            "--output-bundle", c11_bundle,
        ]
    )
    c11_oid = prep11["candidate_commit"]

    # REVIEWER_1 approves PR #11 at policy_epoch=3.
    rev11_old = d.json_cmd(
        [
            "pr", "review", d.node, TENANT, REPOSITORY, 11, "--trusted-local",
            "--principal", REVIEWER_1,
            "--idempotency-key", "approve-pr11-rev1", "--expected-version", 2,
            "--review-version", 0, "--decision", "approve",
            "--source-ref", "refs/heads/pr11", "--target-ref", TARGET,
            "--source-tip", tips["pr11"], "--target-tip", t2,
            "--merge-base", prep11["merge_base"], "--candidate", c11_oid,
            "--policy-epoch", 3, "--bundle", c11_bundle,
        ]
    )
    require(
        rev11_old.get("outcome") == "committed"
        and rev11_old.get("published_to_repository") is True,
        f"rev11 old: {rev11_old}",
    )

    # Policy changes before PR #11 lands: required reviewer rotates REVIEWER_1 -> REVIEWER_2 (epoch 3 -> 4).
    pol3 = d.json_cmd(
        [
            "protection", "set", d.node, TENANT, REPOSITORY, "--trusted-local",
            "--object-format", algorithm, "--principal", OWNER,
            "--idempotency-key", "pol-rev2", "--expected-version", 2,
            "--expected-epoch", 3, "--admin", OWNER,
            "--require-merge-queue", TARGET,
            "--require-reviewer", f"{TARGET}:{REVIEWER_2}",
            "--require-approvals", f"{TARGET}:1",
            "--approval-survival", f"{TARGET}:exact-candidate",
        ]
    )
    require(pol3["committed"] and pol3["committed_policy_epoch"] == 4, f"pol3: {pol3}")

    # Stale epoch 3 landing MUST refuse (EvidenceStale).
    d.queue_mutate(
        "land-candidate",
        8,
        "land-pr11-stale-epoch3",
        [
            "--pull-request", 11, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr11", "--expected-source-tip", tips["pr11"],
            "--expected-target-tip", t2, "--expected-policy-epoch", 3,
            "--merge-base", prep11["merge_base"],
            "--expected-commit", c11_oid, "--bundle", c11_bundle,
        ],
        expected_code="EvidenceStale",
    )
    # Epoch 4 landing with only old REVIEWER_1 vote MUST refuse (EvidenceMissing).
    d.queue_mutate(
        "land-candidate",
        8,
        "land-pr11-old-reviewer",
        [
            "--pull-request", 11, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr11", "--expected-source-tip", tips["pr11"],
            "--expected-target-tip", t2, "--expected-policy-epoch", 4,
            "--merge-base", prep11["merge_base"],
            "--expected-commit", c11_oid, "--bundle", c11_bundle,
        ],
        expected_code="EvidenceMissing",
    )
    wasted_checks_or_preparations += 1
    if d.refs_map()[TARGET] != t2:
        stale_lands += 1
    require(stale_lands == 0, "stale policy/approval moved target!")

    # Fresh REVIEWER_2 approval at policy_epoch=4 -> lands cleanly!
    rev11_new = d.json_cmd(
        [
            "pr", "review", d.node, TENANT, REPOSITORY, 11, "--trusted-local",
            "--principal", REVIEWER_2,
            "--idempotency-key", "approve-pr11-rev2", "--expected-version", 2,
            "--review-version", 0, "--decision", "approve",
            "--source-ref", "refs/heads/pr11", "--target-ref", TARGET,
            "--source-tip", tips["pr11"], "--target-tip", t2,
            "--merge-base", prep11["merge_base"], "--candidate", c11_oid,
            "--policy-epoch", 4, "--bundle", c11_bundle,
        ]
    )
    require(
        rev11_new.get("outcome") == "committed"
        and rev11_new.get("published_to_repository") is True,
        f"rev11 new: {rev11_new}",
    )
    land11 = d.queue_mutate(
        "land-candidate",
        8,
        "land-pr11-fresh",
        [
            "--pull-request", 11, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr11", "--expected-source-tip", tips["pr11"],
            "--expected-target-tip", t2, "--expected-policy-epoch", 4,
            "--merge-base", prep11["merge_base"],
            "--expected-commit", c11_oid, "--bundle", c11_bundle,
        ],
    )
    t3 = c11_oid
    require(d.refs_map()[TARGET] == t3, "PR 11 did not advance target to T3")
    require(d.queue_show(1)["queue"]["order"] == [], "queue must be empty after PR 11")

    # ------------------------------------------------------------------
    # 5. Queue cancellation (dequeue) + reply-loss recovery + key-reuse refusal
    # ------------------------------------------------------------------
    pr13_before = d.pr_show(13)["pull_request"]
    d.json_cmd(
        [
            "pr", "update", d.node, TENANT, REPOSITORY, 13, "--trusted-local",
            "--object-format", algorithm, "--principal", OWNER,
            "--idempotency-key", "update-pr13-t3", "--expected-version", 1,
            "--source-ref", "refs/heads/pr13", "--target-ref", TARGET,
            "--expected-source", tips["pr13"], "--expected-target", t3,
            "--title", pr13_before["data"]["title"],
            "--body", pr13_before["data"]["body"],
        ]
    )
    d.queue_mutate(
        "enqueue",
        10,
        "enq-13",
        [
            "--pull-request", 13, "--expected-pull-version", 2,
            "--source-ref", "refs/heads/pr13", "--expected-source-tip", tips["pr13"],
            "--expected-target-tip", t3, "--priority", 1,
        ],
    )
    d.queue_mutate("dequeue", 11, "cancel-13", ["--pull-request", 13, "--reason", "withdrawn"])
    final_queue = d.queue_show(1)
    require(final_queue["queue"]["order"] == [] and final_queue["version"] == 12, f"final q: {final_queue}")

    # Reply-loss recovery: exact retry of committed land9 AND refused stale_land_pr9
    # AFTER queue advanced to v12 & policy advanced to epoch 4!
    retry_land9 = d.queue_mutate("land-candidate", 6, "land-pr9-fresh", land9_flags)
    require(retry_land9 == land9, "reply-loss retry of committed land9 drifted!")
    retry_stale9 = d.queue_mutate(
        "land-candidate",
        6,
        "land-pr9-stale-t0",
        [
            "--pull-request", 9, "--expected-pull-version", 1,
            "--source-ref", "refs/heads/pr9", "--expected-source-tip", tips["pr9"],
            "--expected-target-tip", t0, "--expected-policy-epoch", 2,
            "--merge-base", prep9_t0["merge_base"],
            "--expected-commit", c9_on_t0, "--bundle", c9_t0_bundle,
        ],
        expected_code="TargetRefMoved",
    )
    require(retry_stale9 == stale_land_pr9, "reply-loss retry of refused stale land9 drifted!")

    # Independent `fg outcome` lookup matches exact tx_id for both committed and refused.
    for key, exp_exit, orig in (("land-pr9-fresh", 0, land9), ("land-pr9-stale-t0", 3, stale_land_pr9)):
        out_doc = d.json_cmd(
            [
                "outcome", d.node, TENANT, REPOSITORY, "--trusted-local",
                "--object-format", algorithm, "--principal", OWNER,
                "--idempotency-key", key,
            ],
            expected=exp_exit,
        )
        require(out_doc["transaction"]["tx_id"] == orig["tx_id"], f"outcome mismatch for {key}")

    # Reusing committed key with altered expected-commit MUST fail closed (exit 2).
    altered_flags = list(land9_flags)
    altered_flags[altered_flags.index("--expected-commit") + 1] = c9_on_t0
    d.run(
        d.queue_base("land-candidate", 1)
        + [
            "--principal", OWNER, "--idempotency-key", "land-pr9-fresh",
            "--expected-version", 6, "--target-ref", TARGET, *altered_flags,
        ],
        expected=2,
    )
    require(d.queue_show(1) == final_queue, "reply-loss/key-reuse altered queue state!")
    require(d.refs_map()[TARGET] == t3, "reply-loss/key-reuse altered target ref!")

    export_check = verify_export_with_stock_git(fg_bin, d.node, algorithm, root, git_bin)

    return {
        "object_format": algorithm,
        "commands_executed": d.calls,
        "concurrent_enqueue_winner_pr": winners[0]["pr"],
        "concurrent_enqueue_loser_pr": loser["pr"],
        "concurrent_enqueue_loser_refusal": loser["doc"]["refusal_code"],
        "tie_break_order": q_after_enq["order"],
        "stale_lands": stale_lands,
        "wasted_checks_or_preparations": wasted_checks_or_preparations,
        "queue_final_version": final_queue["version"],
        "final_target_oid": t3,
        "landed_transactions": [
            {"pr": 7, "tx_id": land7["tx_id"], "decision_sequence": land7["decision_sequence"], "target_after": t1},
            {"pr": 9, "tx_id": land9["tx_id"], "decision_sequence": land9["decision_sequence"], "target_after": t2},
            {"pr": 11, "tx_id": land11["tx_id"], "decision_sequence": land11["decision_sequence"], "target_after": t3},
        ],
        "reply_loss_recovered": True,
        "key_reuse_refused": True,
        "direct_bypass_refused": True,
        "export_oracle": export_check,
    }


def evaluate_race_report(report: dict[str, Any]) -> list[str]:
    """Independent oracle checking FG-083b acceptance invariants over a campaign report."""
    errors: list[str] = []
    formats = report.get("formats", {})
    for fmt in ("sha1", "sha256"):
        row = formats.get(fmt)
        if not isinstance(row, dict):
            errors.append(f"missing_format:{fmt}")
            continue
        if row.get("stale_lands") != 0:
            errors.append(f"stale_land_detected:{fmt}:{row.get('stale_lands')}")
        if row.get("tie_break_order") != [9, 7, 11]:
            errors.append(f"tie_break_drift:{fmt}:{row.get('tie_break_order')}")
        if row.get("concurrent_enqueue_loser_refusal") not in ("EvidenceStale", "VersionConflict"):
            errors.append(f"missing_enqueue_race_refusal:{fmt}")
        if int(row.get("wasted_checks_or_preparations", 0)) < 2:
            errors.append(f"invalidation_not_exercised:{fmt}")
        if not row.get("reply_loss_recovered") or not row.get("key_reuse_refused"):
            errors.append(f"reply_loss_check_failed:{fmt}")
        if not row.get("direct_bypass_refused"):
            errors.append(f"queue_protection_bypass:{fmt}")
        txs = row.get("landed_transactions", [])
        if len(txs) != 3:
            errors.append(f"missing_landed_rcrs:{fmt}:{len(txs)}")
        else:
            seqs = [int(t["decision_sequence"]) for t in txs]
            if seqs != sorted(seqs) or len(set(seqs)) != 3:
                errors.append(f"non_monotonic_decision_sequences:{fmt}:{seqs}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--git", default=None)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    fg_bin = args.fg.resolve()
    work = args.work.resolve()
    formats: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        formats[fmt] = run_format_campaign(fg_bin, work / fmt, fmt, args.git)

    report = {
        "schema": "frankengit.merge-queue-races.v1",
        "schema_version": 1,
        "bead": "frankengit-fg083b-merge-queue-races-ipfh",
        "fg_sha256": hashlib.sha256(fg_bin.read_bytes()).hexdigest(),
        "formats": formats,
    }
    errors = evaluate_race_report(report)
    report["oracle_errors"] = errors
    report["oracle_ok"] = len(errors) == 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if errors:
        print(f"FG-083B ORACLE FAILED: {errors}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
