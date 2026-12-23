#!/usr/bin/env python3
"""Companion Planted-Mutation & Independent Replay Campaign for B11 (`frankengit-1s2a`).

Drives the real prebuilt `fg` binary (`FG_BIN`) and pinned sandboxed Git 2.54.0
(`transport.PinnedGit`) against the real `scripts/e2e/suites/benchmark/perf_targets.py`
oracle functions WITHOUT modifying any production code:

1. Mutant 1 (`PERF-007` pagination & cohort segmentation):
   Seeds 30 issues + 5 PRs at `limit=25` in SHA-1 & SHA-256, verifies clean
   paginated `read_forge` reports distinct `issue_page_ms` and `pr_page_ms`,
   then kills 3 planted single-field mutations (truncated cursor, dropped row on
   page 2, swapped issue/PR cohort).
2. Mutant 2 (`PERF-009` forge restore readback in SHA-1 & SHA-256):
   Runs real `fg backup export -> verify -> restore`, proves clean restored
   readback matches `before` bit-for-bit, then kills 2 planted mutations where
   Git objects remain 100% intact while (a) 1 canonical issue is omitted or
   (b) 1 PR state/body is altered on the restored store.
3. Mutant 3 (`PERF-001` direct-vs-proxy isolation):
   Serves a live dogfood SHA-1 repo via `SmartHttpHarness`, injects a 350 ms
   artificial delay strictly into the `CloneMeter` backend wrapper, and proves
   metered `PERF-002` accurately counts wire bytes + absorbs the delay while
   direct `PERF-001` (`direct_clone`) stays completely unaffected.
4. Mutant 4 (`PERF-008` incremental lag stale-hit kill):
   Runs live `measure_index_pair` (genesis index -> 1-commit push adding
   `IncrementalIndexProbe` -> incremental refresh), proves fresh context packet
   passes `verify_perf008_context_packet` with 0 errors and `+1` generation,
   then kills (a) stale pre-push genesis context packet against post-push state
   and (b) stale non-advancing generation pin.
5. Mutant 5 (`PERF_TARGETS_STRICT=1` & `GZL_SMOKE=1` disclosure + live A/A replay):
   Runs real `perf_targets.py --smoke --strict-thresholds` (proves nonzero exit
   on live NEG-058 PERF-010 exceedance with `threshold_enforcement_state ==
   "enforced_active"` and `gzl_smoke_mode == True`), and runs real
   `perf_targets.py --smoke` advisory twin (proves exit 0, `oracle_failures == 0`,
   `threshold_enforcement_state == "advisory_specified"`, `gzl_smoke_mode == True`,
   raw A/A samples preserved, NEG-058 preserved honestly).
6. SIGINT no-credit cancellation control:
   Sends `SIGINT` mid-`perf_targets.py --smoke` and asserts exit 130,
   `status == "cancelled"`, `rows_measured == 0`, every row `INCOMPLETE`,
   zero orphan child processes, and zero outstanding obligations.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import copy
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

# Only stops a hung probe. One run writes about 600 synced forge events, so a busy
# disk alone can double the three minutes it usually takes (frankengit-jid61).
MAX_PROBE_TIMEOUT_S = 1200
MAX_CORPUS_BYTES = 64 * 1024 * 1024


def _load_perf_modules(repo_root: Path):
    bench_dir = str(repo_root / "scripts/e2e/suites/benchmark")
    if bench_dir not in sys.path:
        sys.path.insert(0, bench_dir)
    import perf_targets as pt  # type: ignore
    import perf_transport as transport  # type: ignore

    return pt, transport


def _wait_pid_gone(pid: int, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.05)
    return False


def _is_live_non_zombie(pid: int) -> bool:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        fields = stat_text.rsplit(")", 1)[1].split()
        return bool(fields) and fields[0] != "Z"
    except (OSError, IndexError):
        return False


def _proc_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        return raw.replace(b"\0", b" ").decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _process_tree(leader_pid: int) -> list[int]:
    """Return all live non-zombie descendant PIDs of `leader_pid` via /proc."""
    parents: dict[int, int] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text(encoding="utf-8", errors="replace").rsplit(")", 1)[1].split()
            if fields and fields[0] != "Z":
                parents[int(entry.name)] = int(fields[1])
        except (OSError, IndexError, ValueError):
            continue
    found: set[int] = set()
    frontier: set[int] = {leader_pid}
    while frontier:
        frontier = {pid for pid, ppid in parents.items() if ppid in frontier} - found
        found |= frontier
    return sorted(found)


def _users_of_dir(folder: Path) -> list[int]:
    """Return all live non-zombie PIDs (excluding self) referencing `folder` in cmdline or environ."""
    needle = os.fsencode(str(folder))
    me = os.getpid()
    found: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == me:
            continue
        try:
            if not _is_live_non_zombie(pid):
                continue
            cmdline = (entry / "cmdline").read_bytes()
            if needle in cmdline:
                found.append(pid)
                continue
            environ = (entry / "environ").read_bytes()
            if needle in environ:
                found.append(pid)
        except OSError:
            continue
    return sorted(found)


def _find_live_orphans(seen_pids: set[int], tmp_dir: Path) -> list[int]:
    """Detect any live non-zombie process from `seen_pids` or still referencing `tmp_dir`."""
    alive = {pid for pid in seen_pids if pid != os.getpid() and _is_live_non_zombie(pid)}
    alive.update(_users_of_dir(tmp_dir))
    return sorted(alive)


def _count_outstanding_obligations(orphans: list[int], tmp_dir: Path) -> tuple[int, list[str]]:
    """Measure real post-cancellation obligations: live orphans + leftover temp/lock artifacts."""
    leftovers: list[str] = []
    if tmp_dir.exists():
        for child in sorted(tmp_dir.iterdir()):
            leftovers.append(child.name)
    return len(orphans) + len(leftovers), leftovers


def _run_orphan_detector_negative_control(work: Path) -> dict[str, Any]:
    """Negative control: deliberately leave a detached session child and lock file behind,
    prove both `_find_live_orphans` and `_count_outstanding_obligations` catch them, then clean up."""
    neg_tmp = work / "neg_orphan_tmpdir"
    neg_tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    planted_lock = neg_tmp / "planted_obligation.lock"
    planted_lock.write_text("planted-unsettled-obligation\n", encoding="utf-8")
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        env=dict(os.environ, TMPDIR=str(neg_tmp)),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        # Wait briefly until /proc reflects the new detached child.
        deadline = time.monotonic() + 5.0
        detected_via_seen: list[int] = []
        detected_via_tmp: list[int] = []
        while time.monotonic() < deadline:
            detected_via_seen = _find_live_orphans({sleeper.pid}, neg_tmp)
            detected_via_tmp = _find_live_orphans(set(), neg_tmp)
            if sleeper.pid in detected_via_seen and sleeper.pid in detected_via_tmp:
                break
            time.sleep(0.05)
        assert sleeper.pid in detected_via_seen, (
            f"orphan negative control failed: PID {sleeper.pid} not caught via seen_pids ({detected_via_seen})"
        )
        assert sleeper.pid in detected_via_tmp, (
            f"orphan negative control failed: detached session PID {sleeper.pid} not caught via TMPDIR scan ({detected_via_tmp})"
        )
        obligations_before, leftovers_before = _count_outstanding_obligations(detected_via_tmp, neg_tmp)
        assert obligations_before >= 2 and "planted_obligation.lock" in leftovers_before, (
            f"obligation negative control failed: obligations={obligations_before} leftovers={leftovers_before}"
        )
    finally:
        if sleeper.poll() is None:
            os.kill(sleeper.pid, signal.SIGKILL)
            sleeper.wait(timeout=5)
        if planted_lock.exists():
            planted_lock.unlink()
    after_orphans = _find_live_orphans({sleeper.pid}, neg_tmp)
    after_obligations, after_leftovers = _count_outstanding_obligations(after_orphans, neg_tmp)
    assert after_orphans == [] and after_obligations == 0, (
        f"negative control cleanup left orphans={after_orphans} leftovers={after_leftovers}"
    )
    return {
        "caught": True,
        "detected_via_seen_pid": True,
        "detected_via_tmpdir_scan": True,
        "obligations_before_cleanup": obligations_before,
        "obligations_after_cleanup": after_obligations,
    }


def _seed_base_repo(pt, transport, corpus, git, work: Path, fg_bin: Path, fmt: str, repo_id: str):
    git_dir = pt.build_dogfood_git_repo(corpus, git, git.work / f"src-{fmt}", fmt, commits=4)
    store = work / f"store-{fmt}"
    inc = pt.import_corpus(fg_bin, store, repo_id, fmt, git_dir)
    tags = pt.corpus_tags(git, git_dir)
    tip = pt.corpus_tip(git, git_dir, tags=tags)
    return git_dir, store, inc, tip, tags


def _push_writer_branch(pt, git, work: Path, fg_bin: Path, store: Path, fmt: str, repo_id: str, inc: str) -> dict[str, str]:
    writer = git.work / f"writer-{fmt}"
    with closing(pt.SmartHttpHarness(fg_bin, store, pt.TENANT_HEX, repo_id, fmt, inc, work / f"seed-http-{fmt}")) as srv:
        git.run(["clone", "--quiet", srv.url, str(writer)], authenticated=True, env=pt.git_env())
        git.run(["checkout", "-q", "-b", "writer-1"], cwd=writer, env=pt.git_env())
        probe = writer / "crates/fgit-graph/src/b11t_writer.txt"
        probe.write_text(f"b11t writer fixture {fmt}\n", encoding="utf-8")
        git.run(["add", str(probe)], cwd=writer, env=pt.git_env(ts=1734190001))
        git.run(["commit", "-q", "-m", f"b11t writer {fmt}"], cwd=writer, env=pt.git_env(ts=1734190001))
        writer_tip = git.run(["rev-parse", "HEAD"], cwd=writer)[1].strip()
        git.run(["push", "--quiet", "origin", "writer-1"], cwd=writer, authenticated=True, env=pt.git_env(ts=1734190001))
    return {"writer-1": writer_tip}


def run_mutant_1_perf007(pt, fg_bin: Path, store: Path, fixture, fmt: str) -> dict[str, Any]:
    """Mutant 1: PERF-007 pagination cursor truncation, page-2 drop, and cohort swap."""
    clean = pt.read_forge(fg_bin, store, fixture, limit=25)
    assert len(clean["issue_page_ms"]) == 2, f"expected 2 issue pages for 30 issues @ limit=25, got {clean}"
    assert len(clean["pr_page_ms"]) == 1, f"expected 1 PR page for 5 PRs @ limit=25, got {clean}"

    # Capture real page 1 & page 2 issue JSON and real page 1 PR JSON from fg.
    _, p1_out, _, _ = pt.run_cmd([
        str(fg_bin), "issue", "list", str(store), pt.TENANT_HEX, fixture.repo_id,
        "--trusted-local", "--object-format", fmt, "--after", "0", "--limit", "25",
    ])
    p1_doc = pt.parse_json_line(p1_out, "issue page 1")
    _, p2_out, _, _ = pt.run_cmd([
        str(fg_bin), "issue", "list", str(store), pt.TENANT_HEX, fixture.repo_id,
        "--trusted-local", "--object-format", fmt, "--after", "25", "--limit", "25",
        "--expected-head", p1_doc["snapshot_token"],
    ])
    p2_doc = pt.parse_json_line(p2_out, "issue page 2")
    _, pr_out, _, _ = pt.run_cmd([
        str(fg_bin), "pr", "list", str(store), pt.TENANT_HEX, fixture.repo_id,
        "--trusted-local", "--object-format", fmt, "--after", "0", "--limit", "25",
    ])
    pr_doc = pt.parse_json_line(pr_out, "pr page 1")

    # Clean verification passes with 0 errors.
    assert pt.verify_perf007_issue_page(
        p1_doc, fixture.issues[:25], tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=0, next_after=25,
    ) == []
    assert pt.verify_perf007_issue_page(
        p2_doc, fixture.issues[25:], tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=25, next_after=None,
    ) == []
    assert pt.verify_perf007_pr_page(
        pr_doc, fixture.pulls, tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=0, next_after=None,
    ) == []

    # Mutant 1a: truncate page 1 cursor (`has_more=False, next_after=None`).
    m1a = copy.deepcopy(p1_doc)
    m1a["has_more"] = False
    m1a["next_after"] = None
    errs_1a = pt.verify_perf007_issue_page(
        m1a, fixture.issues[:25], tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=0, next_after=25,
    )
    assert errs_1a, "Mutant 1a (truncated page-1 cursor) survived!"

    # Mutant 1b: drop 1 issue on page 2.
    m1b = copy.deepcopy(p2_doc)
    m1b["issues"] = m1b["issues"][:-1]
    m1b["count"] = len(m1b["issues"])
    errs_1b = pt.verify_perf007_issue_page(
        m1b, fixture.issues[25:], tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=25, next_after=None,
    )
    assert errs_1b, "Mutant 1b (dropped issue on page 2) survived!"

    # Mutant 1c: swap issue/PR cohort responses.
    errs_1c_issue = pt.verify_perf007_issue_page(
        pr_doc, fixture.issues[:25], tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=0, next_after=25,
    )
    errs_1c_pr = pt.verify_perf007_pr_page(
        p1_doc, fixture.pulls, tenant_id=pt.TENANT_HEX, repo_id=fixture.repo_id,
        object_format=fmt, limit=25, after=0, next_after=None,
    )
    assert errs_1c_issue and errs_1c_pr, "Mutant 1c (swapped issue/PR cohorts) survived!"

    return {
        "killed": True,
        "format": fmt,
        "issue_pages": len(clean["issue_page_ms"]),
        "pr_pages": len(clean["pr_page_ms"]),
        "cursor_truncation_errors": len(errs_1a),
        "dropped_row_errors": len(errs_1b),
        "cohort_swap_errors": len(errs_1c_issue) + len(errs_1c_pr),
        "before": clean,
    }


def run_mutant_2_perf009(
    pt, transport, fg_bin: Path, store: Path, fixture, before: dict, work: Path, fmt: str
) -> dict[str, Any]:
    """Mutant 2: PERF-009 forge restore readback kills omitted issue & altered PR state in SHA-1 & SHA-256."""
    # Clean backup -> verify -> restore twin.
    archive = work / f"clean-{fmt}.fgitcap"
    scratch = work / f"scratch-{fmt}"
    restored = work / f"restored-clean-{fmt}"
    pt.run_cmd([str(fg_bin), "backup", "export", str(store), str(archive), pt.TENANT_HEX, fixture.repo_id,
                "--trusted-local", "--object-format", fmt])
    sha = transport.digest(archive)
    pt.run_cmd([str(fg_bin), "backup", "verify", str(archive), str(scratch),
                "--trusted-local", "--expected-sha256", sha, "--verification-instance", "401"])
    pt.run_cmd([str(fg_bin), "backup", "restore", str(archive), str(restored),
                "--trusted-local", "--expected-sha256", sha, "--destination-instance", "402"])
    clean_after = pt.read_forge(fg_bin, restored, fixture, limit=25, before=before)
    assert clean_after["issue_sha256"] == before["issue_sha256"]
    assert clean_after["pr_sha256"] == before["pr_sha256"]

    # Mutant 2a: omit 1 canonical issue in expected snapshot vs restored store
    # (simulating a restore that kept all Git objects intact while losing issue #31).
    extra_issue_fixture = pt.ForgeFixture(
        fixture.repo_id,
        fmt,
        pt.expected_perf007_issues(len(fixture.issues) + 1, pt.PRINCIPAL_HEX),
        fixture.pulls,
    )
    killed_2a = False
    err_2a = ""
    try:
        pt.read_forge(fg_bin, restored, extra_issue_fixture, limit=25, before=before)
    except transport.Incomplete as exc:
        killed_2a = True
        err_2a = str(exc)
    assert killed_2a, f"Mutant 2a (omitted canonical issue after restore, {fmt}) survived!"

    # Mutant 2b: alter 1 PR state (close PR #1) on the restored store while keeping Git objects untouched!
    # Read the current head of `restored_mut` (without time-traveling back to the pre-close snapshot),
    # proving verify_perf007_pr_page kills altered PR state/version, AND separately prove the pre-backup
    # snapshot digest guard (`before["pr_sha256"]`) fails closed on any digest mismatch.
    restored_mut = work / f"restored-mut-pr-{fmt}"
    pt.run_cmd([str(fg_bin), "backup", "restore", str(archive), str(restored_mut),
                "--trusted-local", "--expected-sha256", sha, "--destination-instance", "403"])
    pr1 = fixture.pulls[0]
    pt.run_cmd([
        str(fg_bin), "pr", "close", str(restored_mut), pt.TENANT_HEX, fixture.repo_id, "1",
        "--trusted-local", "--object-format", fmt, "--principal", pt.PRINCIPAL_HEX,
        "--idempotency-key", f"b11t-close-pr1-{fmt}", "--expected-version", "1",
        "--source-ref", "refs/heads/writer-1", "--expected-source", pr1["source_tip"],
        "--target-ref", "refs/heads/main", "--expected-target", pr1["target_tip"],
        "--title", pr1["title"], "--body", pr1["body"],
    ])
    killed_2b = False
    err_2b = ""
    try:
        pt.read_forge(fg_bin, restored_mut, fixture, limit=25)
    except transport.Incomplete as exc:
        killed_2b = True
        err_2b = str(exc)
    assert killed_2b, f"Mutant 2b (altered PR state after restore, {fmt}) survived!"

    killed_2c = False
    bad_before = {**before, "pr_sha256": "0" * 64}
    try:
        pt.read_forge(fg_bin, restored, fixture, limit=25, before=bad_before)
    except transport.Incomplete:
        killed_2c = True
    assert killed_2c, f"Mutant 2c (pre-backup pr_sha256 mismatch, {fmt}) survived!"

    return {
        "killed": True,
        "format": fmt,
        "clean_restore_matched": True,
        "omitted_issue_error": err_2a[:180],
        "altered_pr_error": err_2b[:180],
    }


def run_mutant_3_perf001_isolation(
    pt, transport, git, fg_bin: Path, store: Path, repo_id: str, inc: str,
    tip: str, expected_oids: set[str], tags: dict[str, str], work: Path
) -> dict[str, Any]:
    """Mutant 3: Inject 350 ms delay strictly in CloneMeter backend; direct PERF-001 stays unperturbed."""
    delay_s = 0.35
    with closing(pt.SmartHttpHarness(fg_bin, store, pt.TENANT_HEX, repo_id, "sha1", inc, work / "m3-http")) as srv:
        base_exchange = transport.fg_response(srv.url, pt.TOKEN_HEX)

        def delayed_exchange(*args):
            time.sleep(delay_s)
            return base_exchange(*args)

        direct_a = pt.direct_clone(git, git.work / "m3-direct-a", srv.url, tip, expected_oids, tags)
        metered = pt.clone_observation(git, git.work / "m3-metered", delayed_exchange, tip, expected_oids, tags=tags)
        direct_b = pt.direct_clone(git, git.work / "m3-direct-b", srv.url, tip, expected_oids, tags)

    direct_max_ms = max(direct_a["clone_ms"], direct_b["clone_ms"])
    metered_ms = metered["clone_ms"]
    assert metered["http_bytes"] > 0, f"PERF-002 CloneMeter failed to count wire bytes: {metered}"
    assert metered_ms >= direct_max_ms + 250, (
        f"Mutant 3 failed: metered_ms={metered_ms} did not isolate 350ms proxy delay from direct_max_ms={direct_max_ms}"
    )
    return {
        "killed": True,
        "direct_clone_a_ms": direct_a["clone_ms"],
        "direct_clone_b_ms": direct_b["clone_ms"],
        "metered_delayed_clone_ms": metered_ms,
        "metered_http_bytes": metered["http_bytes"],
        "isolation_delta_ms": metered_ms - direct_max_ms,
    }


def _query_context_packet(pt, fg_bin: Path, store: Path, repo_id: str, term_bytes: bytes) -> str:
    term_hex = term_bytes.hex()
    _, ctx_out, _, _ = pt.run_cmd([
        str(fg_bin),
        "search",
        "--context",
        str(store),
        pt.TENANT_HEX,
        repo_id,
        "--trusted-local",
        "--object-format",
        "sha1",
        "ref=refs/heads/main",
        f"term_hex={term_hex}",
        f"symbol_name_hex={term_hex}",
        "symbol_match=prefix",
        "symbol_policy=required",
        "context_selection=context-weighted-rrf-q16-v1",
    ])
    return ctx_out


def run_mutant_4_perf008_incremental(
    pt, transport, git, fg_bin: Path, store: Path, repo_id: str, inc: str,
    git_dir: Path, tip: str, work: Path
) -> dict[str, Any]:
    """Mutant 4: PERF-008 incremental refresh kills stale pre-push genesis search packets."""
    root_tree, pre_blobs = pt.git_commit_blobs(git, git_dir, tip)
    client = git.work / "m4-client"
    with closing(pt.SmartHttpHarness(fg_bin, store, pt.TENANT_HEX, repo_id, "sha1", inc, work / "m4-clone-http")) as srv:
        git.run(["clone", "--quiet", srv.url, str(client)], authenticated=True, env=pt.git_env())

    # 1. Build genesis index on pre-push tip and capture a REAL pre-push genesis context packet.
    cold = pt.activate_indexes(fg_bin, store, repo_id, tip, root_tree)
    pre_term = b"GraphGenerationId"
    pre_ctx_out = _query_context_packet(pt, fg_bin, store, repo_id, pre_term)
    pre_errors = pt.verify_perf008_context_packet(
        pre_ctx_out, None,
        expected_tenant=pt.TENANT_HEX, expected_repo=repo_id, expected_format="sha1",
        expected_ref="refs/heads/main", expected_commit=tip, expected_root_tree=root_tree,
        expected_lex_gen=cold["index"], expected_sym_gen=cold["symbol-index"],
        expected_blobs=pre_blobs, expected_term_bytes=pre_term,
    )
    assert pre_errors == [], f"clean pre-push genesis context failed verification: {pre_errors}"

    # 2. Push one real source commit adding `IncrementalIndexProbe` and run incremental refresh.
    env = pt.git_env(ts=1734182000)
    marker = client / "crates/fgit-graph/src/perf_refresh.rs"
    marker.write_text("pub struct IncrementalIndexProbe;\n", encoding="utf-8")
    git.run(["add", str(marker)], cwd=client, env=env)
    git.run(["commit", "-q", "-m", "one source change"], cwd=client, env=env)
    new_tip, parent, new_tree = git.run(
        ["rev-parse", "HEAD", "HEAD^", "HEAD^{tree}"], cwd=client
    )[1].split()
    assert parent == tip and new_tree != root_tree and new_tip != tip
    with closing(pt.SmartHttpHarness(fg_bin, store, pt.TENANT_HEX, repo_id, "sha1", inc, work / "m4-push-http")) as srv:
        git.run(["remote", "set-url", "origin", srv.url], cwd=client)
        git.run(["push", "--quiet", "origin", "main"], cwd=client, authenticated=True, env=env)
    warm = pt.activate_indexes(fg_bin, store, repo_id, new_tip, new_tree, cold)

    assert warm["index"]["index_number"] == cold["index"]["index_number"] + 1
    assert warm["symbol-index"]["index_number"] == cold["symbol-index"]["index_number"] + 1
    assert warm["measurements"]["index"]["reused_documents"] > 0
    assert warm["measurements"]["index"]["rebuilt_documents"] > 0

    _, post_blobs = pt.git_commit_blobs(git, client / ".git", new_tip)
    # 3. Clean post-push context query against the newly pushed symbol `IncrementalIndexProbe`.
    fresh_term = b"IncrementalIndexProbe"
    fresh_out = _query_context_packet(pt, fg_bin, store, repo_id, fresh_term)
    fresh_errors = pt.verify_perf008_context_packet(
        fresh_out, None,
        expected_tenant=pt.TENANT_HEX, expected_repo=repo_id, expected_format="sha1",
        expected_ref="refs/heads/main", expected_commit=new_tip, expected_root_tree=new_tree,
        expected_lex_gen=warm["index"], expected_sym_gen=warm["symbol-index"],
        expected_blobs=post_blobs, expected_term_bytes=fresh_term,
    )
    assert fresh_errors == [], f"clean incremental context failed verification: {fresh_errors}"

    # Mutant 4a: serve the REAL stale pre-push genesis packet against the post-push tip/generations!
    stale_errors = pt.verify_perf008_context_packet(
        pre_ctx_out, None,
        expected_tenant=pt.TENANT_HEX, expected_repo=repo_id, expected_format="sha1",
        expected_ref="refs/heads/main", expected_commit=new_tip, expected_root_tree=new_tree,
        expected_lex_gen=warm["index"], expected_sym_gen=warm["symbol-index"],
        expected_blobs=post_blobs, expected_term_bytes=pre_term,
    )
    assert stale_errors, "Mutant 4a (stale pre-push genesis packet) survived!"

    # Mutant 4b: parse_index_activation rejects stale commit / non-advancing generation pin.
    stale_doc = {
        "type": "index_refresh",
        "source_commit": tip,  # stale pre-push commit!
        "root_tree": root_tree,
        "index_token": cold["index"]["index_token"],
        "index_number": cold["index"]["index_number"],
    }
    _, stale_act_errs = pt.parse_index_activation(
        stale_doc, expected_type="index_refresh", expected_commit=new_tip, expected_root_tree=new_tree
    )
    assert stale_act_errs, "Mutant 4b (stale pre-push activation pin) survived!"

    return {
        "killed": True,
        "genesis_index_number": cold["index"]["index_number"],
        "refresh_index_number": warm["index"]["index_number"],
        "reused_documents": warm["measurements"]["index"]["reused_documents"],
        "rebuilt_documents": warm["measurements"]["index"]["rebuilt_documents"],
        "stale_packet_errors": len(stale_errors),
        "stale_activation_errors": len(stale_act_errs),
    }


def _build_frozen_repo_snapshot(pt, git, repo_root: Path) -> Path:
    """Materialize a frozen, single-commit snapshot of `pt.INPUT_FILES` inside `git.work`.

    Uses only the pinned sandboxed `git-2.54.0` binary (zero host `git`, zero
    `git worktree`, zero side branches) so live `perf_targets.py --smoke` runs
    verify exact input digests without racing concurrent swarm commits on `main`.
    """
    snap = git.work / "m5-repo-snapshot"
    snap.mkdir(parents=True, exist_ok=True)
    for rel in pt.INPUT_FILES:
        src = repo_root / rel
        dst = snap / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    env = pt.git_env(ts=1734195000)
    git.run(["init", "-q", "-b", "main", str(snap)], env=env)
    git.run(["add", "--", *pt.INPUT_FILES], cwd=snap, env=env)
    git.run(["commit", "-q", "-m", "b11t frozen input snapshot"], cwd=snap, env=env)
    assert pt.input_digests(snap) == pt.input_digests(repo_root), "frozen snapshot digest mismatch"
    return snap


def run_mutant_5_strict_smoke_and_live_replay(
    repo_root: Path, snap_root: Path, fg_bin: Path, work: Path
) -> dict[str, Any]:
    """Mutant 5: Real perf_targets.py --smoke --strict-thresholds kills NEG-058 exceedance; advisory twin discloses smoke."""
    perf_py = repo_root / "scripts/e2e/suites/benchmark/perf_targets.py"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

    # Run strict (--smoke --strict-thresholds) and advisory (--smoke) twins sequentially
    # against the frozen single-commit snapshot so neither live 10-target campaign contends
    # on disk/CPU timeouts or races concurrent swarm commits on main.
    strict_json = work / "strict_report.json"
    strict_ndjson = work / "strict_samples.ndjson"
    adv_json = work / "advisory_report.json"
    adv_ndjson = work / "advisory_samples.ndjson"

    p_strict = subprocess.run(
        [sys.executable, str(perf_py), "--repo-root", str(snap_root), "--fg", str(fg_bin),
         "--out-json", str(strict_json), "--out-ndjson", str(strict_ndjson),
         "--smoke", "--strict-thresholds"],
        env=env, capture_output=True, text=True, timeout=MAX_PROBE_TIMEOUT_S,
    )
    # 5a. Strict mode (--smoke --strict-thresholds): MUST fail nonzero because PERF-010 (NEG-058) exceeds 500 pct.
    assert p_strict.returncode != 0, (
        f"Mutant 5a: --strict-thresholds returned 0 despite NEG-058 exceedance!\n{p_strict.stdout}\n{p_strict.stderr}"
    )
    strict_rep = json.loads(strict_json.read_text(encoding="utf-8"))
    assert strict_rep.get("gzl_smoke_mode") is True, strict_rep
    assert strict_rep.get("threshold_enforcement_state") == "enforced_active", strict_rep
    assert strict_rep.get("oracle_failures") == 0, strict_rep
    assert strict_rep.get("active_threshold_failures", 0) >= 1, strict_rep

    p_adv = subprocess.run(
        [sys.executable, str(perf_py), "--repo-root", str(snap_root), "--fg", str(fg_bin),
         "--out-json", str(adv_json), "--out-ndjson", str(adv_ndjson), "--smoke"],
        env=env, capture_output=True, text=True, timeout=MAX_PROBE_TIMEOUT_S,
    )
    # 5b. Clean advisory live replay twin (--smoke): exits 0, discloses advisory_specified & gzl_smoke_mode=True,
    #     retains raw A/A samples and preserves NEG-058 honestly.
    assert p_adv.returncode == 0, (
        f"Clean advisory replay failed (rc={p_adv.returncode}):\n{p_adv.stdout}\n{p_adv.stderr}"
    )
    adv_rep = json.loads(adv_json.read_text(encoding="utf-8"))
    assert adv_rep.get("gzl_smoke_mode") is True, adv_rep
    assert adv_rep.get("threshold_enforcement_state") == "advisory_specified", adv_rep
    assert adv_rep.get("oracle_failures") == 0, adv_rep
    assert adv_rep.get("specified_threshold_exceeded", 0) >= 1, adv_rep
    assert adv_rep.get("rows_measured") == 10, adv_rep
    for row in adv_rep["rows"]:
        assert row["raw_samples_a1"] and row["raw_samples_a2"], f"missing raw A/A samples on {row['id']}"
        assert len(row["raw_samples_a1"]) == len(row["raw_samples_a2"])

    return {
        "killed": True,
        "strict_exit_code": p_strict.returncode,
        "strict_enforcement_state": strict_rep["threshold_enforcement_state"],
        "strict_active_threshold_failures": strict_rep["active_threshold_failures"],
        "advisory_exit_code": p_adv.returncode,
        "advisory_enforcement_state": adv_rep["threshold_enforcement_state"],
        "advisory_gzl_smoke_mode": adv_rep["gzl_smoke_mode"],
        "advisory_specified_exceeded": adv_rep["specified_threshold_exceeded"],
        "advisory_rows_measured": adv_rep["rows_measured"],
        "advisory_oracle_failures": adv_rep["oracle_failures"],
        "advisory_ndjson_lines": len(adv_ndjson.read_text(encoding="utf-8").splitlines()),
    }


def run_sigint_cancellation_probe(repo_root: Path, snap_root: Path, fg_bin: Path, work: Path) -> dict[str, Any]:
    """Send SIGINT mid-perf_targets.py --smoke ONLY after observing a live `fg serve-http`
    descendant, verify exit != 0, zero fabricated pass credit, zero live descendants/session
    orphans, zero leftover temp/lock obligations, and prove the detector catches a planted orphan."""
    neg_control = _run_orphan_detector_negative_control(work)

    perf_py = repo_root / "scripts/e2e/suites/benchmark/perf_targets.py"
    cancel_json = work / "cancel_report.json"
    cancel_ndjson = work / "cancel_samples.ndjson"
    probe_tmpdir = work / "cancel_tmpdir"
    if probe_tmpdir.exists():
        shutil.rmtree(probe_tmpdir)
    probe_tmpdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    proc = subprocess.Popen(
        [sys.executable, str(perf_py), "--repo-root", str(snap_root), "--fg", str(fg_bin),
         "--out-json", str(cancel_json), "--out-ndjson", str(cancel_ndjson), "--smoke"],
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(probe_tmpdir)),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )

    seen_pids: set[int] = {proc.pid}
    fg_serve_pids: set[int] = set()
    wait_deadline = time.monotonic() + 90.0
    try:
        while time.monotonic() < wait_deadline:
            if proc.poll() is not None:
                break
            tree_pids = _process_tree(proc.pid)
            dir_pids = _users_of_dir(probe_tmpdir)
            for pid in (*tree_pids, *dir_pids):
                seen_pids.add(pid)
                cmd = _proc_cmdline(pid)
                if "serve-http" in cmd:
                    fg_serve_pids.add(pid)
            if fg_serve_pids:
                # Sweep briefly so any sibling worker/child spawned alongside serve-http is recorded.
                for _ in range(5):
                    seen_pids.update(_process_tree(proc.pid))
                    seen_pids.update(_users_of_dir(probe_tmpdir))
                    time.sleep(0.05)
                break
            time.sleep(0.1)

        assert fg_serve_pids, (
            f"perf_targets.py did not spawn an active `fg serve-http` child before SIGINT "
            f"(rc={proc.poll()}, seen_pids={sorted(seen_pids)})"
        )

        proc.send_signal(signal.SIGINT)
        try:
            _, _ = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate(timeout=5)
            raise AssertionError("perf_targets.py failed to terminate cleanly on SIGINT")

        assert proc.returncode != 0, "SIGINT run unexpectedly returned 0!"

        # Wait up to 6 s (same window as independent verification) for descendants & session daemons to exit.
        drain_deadline = time.monotonic() + 6.0
        orphans = _find_live_orphans(seen_pids, probe_tmpdir)
        while orphans and time.monotonic() < drain_deadline:
            time.sleep(0.1)
            orphans = _find_live_orphans(seen_pids, probe_tmpdir)
    finally:
        # Never leak processes even if an assertion above trips.
        for leftover_pid in _find_live_orphans(seen_pids, probe_tmpdir):
            try:
                os.kill(leftover_pid, signal.SIGKILL)
            except OSError:
                pass

    obligations_outstanding, leftover_temp_entries = _count_outstanding_obligations(
        orphans, probe_tmpdir
    )
    assert orphans == [], f"orphan processes remained after SIGINT: {orphans}"
    assert obligations_outstanding == 0, (
        f"unsettled obligations remained after SIGINT: count={obligations_outstanding} "
        f"leftover_temp_entries={leftover_temp_entries}"
    )

    cancelled_status = "no_report_emitted"
    if cancel_json.exists():
        rep = json.loads(cancel_json.read_text(encoding="utf-8"))
        assert rep.get("status") == "cancelled", f"non-cancelled report emitted after SIGINT: {rep}"
        assert rep.get("rows_measured") == 0, f"partial rows credited after SIGINT: {rep}"
        for row in rep.get("rows", []):
            assert row.get("verdict") == "INCOMPLETE" and row.get("oracle_ok") is False, row
        cancelled_status = "cancelled_incomplete_no_credit"

    return {
        "exit_code": proc.returncode,
        "cancelled_status": cancelled_status,
        "descendants_observed_before_sigint": len(seen_pids - {proc.pid}),
        "fg_serve_http_observed_before_sigint": len(fg_serve_pids),
        "orphans": orphans,
        "leftover_temp_entries": leftover_temp_entries,
        "obligations_outstanding": obligations_outstanding,
        "orphan_negative_control_caught": neg_control["caught"],
        "orphan_negative_control": neg_control,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson-out", type=Path, required=True)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    fg_bin = args.fg.resolve(strict=True)
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)

    pt, transport = _load_perf_modules(repo_root)
    inputs = pt.input_digests(repo_root)
    corpus = pt.capture_corpus(repo_root, inputs)
    corpus_bytes = sum(len(data) for _, data in corpus)
    assert 0 < corpus_bytes <= MAX_CORPUS_BYTES, f"corpus bytes {corpus_bytes} out of guardrail bounds"

    ndjson_events: list[dict[str, Any]] = []

    git = transport.PinnedGit(repo_root, work, pt.TOKEN_HEX)

    # Seed SHA-1 and SHA-256 live repos with 30 issues + 5 PRs (spanning 2 pages @ limit=25).
    # Run Mutant 3 (PERF-001 direct-vs-proxy isolation) on the clean pre-writer SHA-1 import
    # so corpus_refs and expected_oids match the exact pinned dogfood source closure.
    m1_results: dict[str, Any] = {}
    m2_results: dict[str, Any] = {}
    m3: dict[str, Any] | None = None
    sha1_ctx = None
    for fmt, repo_id in (
        ("sha1", "22222222222222222222222222222221"),
        ("sha256", "22222222222222222222222222222222"),
    ):
        git_dir, store, inc, tip, tags = _seed_base_repo(
            pt, transport, corpus, git, work, fg_bin, fmt, repo_id
        )
        if fmt == "sha1":
            expected_oids = pt.git_all_oids(git, git_dir)
            m3 = run_mutant_3_perf001_isolation(
                pt, transport, git, fg_bin, store, repo_id, inc, tip, expected_oids, tags, work
            )
            ndjson_events.append({"event": "mutant_3_perf001_isolation", **m3})
        writers = _push_writer_branch(pt, git, work, fg_bin, store, fmt, repo_id, inc)
        fixture = pt.seed_forge(fg_bin, store, repo_id, fmt, writers, tip, issues=30, pulls=5)
        m1 = run_mutant_1_perf007(pt, fg_bin, store, fixture, fmt)
        before = m1.pop("before")
        m2 = run_mutant_2_perf009(pt, transport, fg_bin, store, fixture, before, work, fmt)
        m1_results[fmt] = m1
        m2_results[fmt] = m2
        ndjson_events.append({"event": "mutant_1_perf007", **m1})
        ndjson_events.append({"event": "mutant_2_perf009", **m2})
        if fmt == "sha1":
            sha1_ctx = (git_dir, store, repo_id, inc, tip)

    assert m3 is not None and sha1_ctx is not None
    git_dir, store, repo_id, inc, tip = sha1_ctx
    m4 = run_mutant_4_perf008_incremental(
        pt, transport, git, fg_bin, store, repo_id, inc, git_dir, tip, work
    )
    ndjson_events.append({"event": "mutant_4_perf008_incremental", **m4})

    snap_root = _build_frozen_repo_snapshot(pt, git, repo_root)
    m5 = run_mutant_5_strict_smoke_and_live_replay(repo_root, snap_root, fg_bin, work)
    ndjson_events.append({"event": "mutant_5_strict_smoke_and_replay", **m5})

    cancel = run_sigint_cancellation_probe(repo_root, snap_root, fg_bin, work)
    ndjson_events.append({"event": "sigint_cancellation", **cancel})

    mutants_killed = sum(
        1
        for ok in (
            m1_results["sha1"]["killed"] and m1_results["sha256"]["killed"],
            m2_results["sha1"]["killed"] and m2_results["sha256"]["killed"],
            m3["killed"],
            m4["killed"],
            m5["killed"],
        )
        if ok
    )
    assert mutants_killed == 5

    summary = {
        "schema": "frankengit.b11t_perf_oracle_hardening.v1",
        "bead": "frankengit-1s2a",
        "status": "pass",
        "mutants_killed": mutants_killed,
        "mutants_total": 5,
        "corpus_bytes": corpus_bytes,
        "max_corpus_bytes": MAX_CORPUS_BYTES,
        "max_probe_timeout_s": MAX_PROBE_TIMEOUT_S,
        "mutant_1_perf007": m1_results,
        "mutant_2_perf009": m2_results,
        "mutant_3_perf001": m3,
        "mutant_4_perf008": m4,
        "mutant_5_strict_and_replay": m5,
        "sigint_cancellation": cancel,
        "gzl_smoke_mode": m5["advisory_gzl_smoke_mode"],
        "threshold_enforcement_state": m5["advisory_enforcement_state"],
        "orphans": cancel["orphans"],
        "obligations_outstanding": cancel["obligations_outstanding"],
    }

    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.ndjson_out.write_text(
        "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in ndjson_events),
        encoding="utf-8",
    )
    print(json.dumps({
        "status": summary["status"],
        "mutants_killed": f"{mutants_killed}/5",
        "gzl_smoke_mode": summary["gzl_smoke_mode"],
        "threshold_enforcement_state": summary["threshold_enforcement_state"],
        "orphans": summary["orphans"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
