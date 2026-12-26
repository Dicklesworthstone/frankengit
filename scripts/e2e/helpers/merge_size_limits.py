#!/usr/bin/env python3
"""Dual-hash live E2E driver for frankengit-merge-size-limits-euhq1.

Drives real `FG_BIN` and pinned `git` across SHA-1 and SHA-256:
  1. Large clean merges (30k-line + 150k-line files with .gitattributes) match
     pinned `git merge-tree --write-tree` byte-for-byte; legacy v1 refuses.
  2. Large-file conflict (>1 MiB, >16,384 lines) reports the exact conflicted
     path matching stock Git (not a limit error) and resolves cleanly.
  3. >16 MiB file refuses with readable text path, limit, observed size, and
     `merge locally and push`, paired with a <=16 MiB permitted twin.
  4. 400,000 repetitive lines (200k per side) merge cleanly matching stock Git;
     400,002 repetitive lines refuse with readable text path, limit, observed
     count, and `merge locally and push`.
  5. Three versions that share no line with each other stop at the work limit;
     time and peak memory of the process are recorded.
  6. Legacy `path-v1` / `builtin-attributes-v1` candidates still prepare and apply.
     With `--old-fg` the store and the candidate are made by that older release.
  7. One server prepares ten large merges at once, so that they share one memory
     budget, while stock Git clones from it; its peak memory is recorded.
  8. A merge stopped by SIGTERM or SIGINT ends within a second and leaves no file.
  9. Every step emits one NDJSON record with sha, fg_digest, object_format,
     input, expected, actual, exit_code, elapsed_ms; zero secrets or repo IDs.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

TENANT = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
AUTHOR = "E2E Tester <e2e@example.invalid>"
TIMESTAMP = "1788883200"
TOKEN = hashlib.sha256(b"merge size limits token").hexdigest()
COMPACT = "builtin-attributes-compact-v2"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def git_head_sha(repo_root: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def clean_git_env(home: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_AUTHOR_NAME": "E2E Tester",
        "GIT_AUTHOR_EMAIL": "e2e@example.invalid",
        "GIT_COMMITTER_NAME": "E2E Tester",
        "GIT_COMMITTER_EMAIL": "e2e@example.invalid",
        "GIT_AUTHOR_DATE": f"@{TIMESTAMP} +0000",
        "GIT_COMMITTER_DATE": f"@{TIMESTAMP} +0000",
    }
    if "TMPDIR" in os.environ:
        env["TMPDIR"] = os.environ["TMPDIR"]
    return env


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], int]:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc, elapsed_ms


def write_files(root: Path, files: dict[str, bytes]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def build_git_repo_and_bundle(
    git_bin: Path,
    work_dir: Path,
    obj_format: str,
    base_files: dict[str, bytes],
    main_files: dict[str, bytes],
    topic_files: dict[str, bytes],
) -> tuple[Path, Path, str, str]:
    home = work_dir / "git-home"
    home.mkdir(parents=True, exist_ok=True)
    env = clean_git_env(home)
    repo = work_dir / "repo"
    repo.mkdir(parents=True, exist_ok=True)

    def git(*args: str) -> str:
        proc, _ = run_cmd([str(git_bin), *args], cwd=repo, env=env)
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc.stdout.strip()

    git("init", "--quiet", f"--object-format={obj_format}", "-b", "main")
    write_files(repo, base_files)
    git("add", "-A")
    git("commit", "--quiet", "-m", "base")

    git("checkout", "--quiet", "-b", "topic")
    write_files(repo, topic_files)
    git("add", "-A")
    git("commit", "--quiet", "-m", "topic")
    topic_oid = git("rev-parse", "refs/heads/topic")

    git("checkout", "--quiet", "main")
    write_files(repo, main_files)
    git("add", "-A")
    git("commit", "--quiet", "-m", "main")
    main_oid = git("rev-parse", "refs/heads/main")

    bundle = work_dir / "seed.bundle"
    git("bundle", "create", str(bundle), "refs/heads/main", "refs/heads/topic")
    return repo, bundle, main_oid, topic_oid


def import_into_fg(fg_bin: Path, storage: Path, bundle: Path, obj_format: str) -> None:
    for cmd in (
        ["init", str(storage), TENANT, REPO_ID, obj_format],
        [
            "bundle",
            "import",
            str(storage),
            TENANT,
            REPO_ID,
            str(bundle),
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            f"seed-{storage.name}-{obj_format}",
            "--object-format",
            obj_format,
        ],
    ):
        proc, _ = run_cmd([str(fg_bin), *cmd])
        if proc.returncode != 0:
            raise RuntimeError(f"fg {' '.join(cmd[:2])} failed ({proc.returncode}): {proc.stderr.strip()}")


def peak_memory_kib(pid: int) -> int:
    """`VmHWM` of a running process; 0 once it is gone. The `ru_maxrss` of a child would include this script's own size."""
    try:
        found = re.search(r"VmHWM:\s+(\d+)", Path(f"/proc/{pid}/status").read_text(encoding="utf-8"))
    except OSError:
        return 0
    return int(found.group(1)) if found else 0


def run_measured(cmd: list[str]) -> tuple[int, str, str, int, int]:
    """Exit code, stdout, stderr, elapsed ms and peak memory in KiB, sampled every 20 ms."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=out, stderr=err)
        peak = 0
        while proc.poll() is None:
            peak = max(peak, peak_memory_kib(proc.pid))
            time.sleep(0.02)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out.seek(0)
        err.seek(0)
        return proc.returncode, out.read().decode("utf-8", "replace"), err.read().decode("utf-8", "replace"), elapsed_ms, peak


def http_post(
    url: urllib.parse.SplitResult, path: str, form: dict[str, str], key: str | None = None
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(url.hostname or "127.0.0.1", url.port, timeout=180)
    headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/x-www-form-urlencoded"}
    if key is not None:
        headers["Idempotency-Key"] = key
    try:
        conn.request("POST", url.path.rstrip("/") + path, body=urllib.parse.urlencode(form).encode(), headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def candidate_tree(answer: bytes) -> str:
    """The tree of the candidate in a multipart `/prepare` answer; empty when it names none."""
    found = re.search(rb'"(?:root_)?tree"\s*:\s*"(?:sha1:|sha256:)?([0-9a-f]{40,64})"', answer)
    return found.group(1).decode() if found else ""


def prepare_command(
    fg_bin: Path,
    storage: Path,
    out_bundle: Path,
    obj_format: str,
    profile: str | None = COMPACT,
) -> list[str]:
    cmd = [
        str(fg_bin),
        "merge",
        "prepare",
        str(storage),
        TENANT,
        REPO_ID,
        "refs/heads/main",
        str(out_bundle),
        "--trusted-local",
        "--source-ref",
        "refs/heads/topic",
        "--author",
        AUTHOR,
        "--timestamp",
        TIMESTAMP,
        "--message",
        "E2E native merge candidate",
        "--object-format",
        obj_format,
    ]
    if profile is not None:
        cmd.extend(["--profile", profile])
    return cmd


def fg_prepare(
    fg_bin: Path,
    storage: Path,
    out_bundle: Path,
    obj_format: str,
    profile: str | None = COMPACT,
) -> tuple[subprocess.CompletedProcess[str], int]:
    return run_cmd(prepare_command(fg_bin, storage, out_bundle, obj_format, profile))


def git_merge_tree(git_bin: Path, repo: Path, env: dict[str, str]) -> tuple[int, str, str]:
    proc, _ = run_cmd(
        [str(git_bin), "merge-tree", "--write-tree", "--no-messages", "refs/heads/main", "refs/heads/topic"],
        cwd=repo,
        env=env,
    )
    return proc.returncode, proc.stdout, proc.stderr


def numbered_lines(count: int, edits: dict[int, str] | None = None) -> bytes:
    edits = edits or {}
    parts = []
    for i in range(count):
        if i in edits:
            parts.append(f"{edits[i]}\n".encode("ascii"))
        else:
            parts.append(f"line-{i:06d}-unchanged-payload-value\n".encode("ascii"))
    return b"".join(parts)


class Recorder:
    def __init__(self, sha: str, fg_digest: str, ndjson_path: Path) -> None:
        self.sha = sha
        self.fg_digest = fg_digest
        self.ndjson_path = ndjson_path
        self.records: list[dict[str, object]] = []

    def record(
        self,
        *,
        obj_format: str,
        step: str,
        input_desc: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
        passed: bool,
    ) -> None:
        sanitized_actual = actual.replace(REPO_ID, "<redacted>").replace(TENANT, "<redacted>")
        row = {
            "sha": self.sha,
            "fg_digest": self.fg_digest,
            "object_format": obj_format,
            "step": step,
            "input": input_desc,
            "expected": expected,
            "actual": sanitized_actual[:400],
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
            "passed": passed,
        }
        self.records.append(row)
        self.ndjson_path.parent.mkdir(parents=True, exist_ok=True)
        with self.ndjson_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
        if not passed:
            raise AssertionError(f"[{obj_format}/{step}] expected {expected}; got {sanitized_actual} (rc={exit_code})")


def run_format(fg_bin: Path, old_fg: Path, git_bin: Path, work: Path, obj_format: str, rec: Recorder) -> None:
    fmt_dir = work / obj_format
    fmt_dir.mkdir(parents=True, exist_ok=True)

    # 1. Large clean merge (30k-line file + 100k-line lock-like file + .gitattributes) vs pinned Git.
    base_30k = numbered_lines(30_000)
    ours_30k = numbered_lines(30_000, {5: "ours-top-change", 15_000: "ours-mid-change"})
    theirs_30k = numbered_lines(30_000, {10_000: "theirs-early-change", 29_995: "theirs-tail-change"})
    base_100k = b"".join(f"pkg-{i:06d}=1.0.0\n".encode("ascii") for i in range(100_000))
    ours_100k = b"pkg-000000=1.1.0\n" + base_100k[len(b"pkg-000000=1.0.0\n"):]
    theirs_100k = base_100k[:-len(b"pkg-099999=1.0.0\n")] + b"pkg-099999=2.0.0\n"
    attrs = b"* text=auto\n*.bin binary\n"

    c1_dir = fmt_dir / "large_clean"
    repo1, bundle1, main1, topic1 = build_git_repo_and_bundle(
        git_bin,
        c1_dir,
        obj_format,
        {".gitattributes": attrs, "src/large.rs": base_30k, "Cargo.lock": base_100k},
        {".gitattributes": attrs, "src/large.rs": ours_30k, "Cargo.lock": ours_100k},
        {".gitattributes": attrs, "src/large.rs": theirs_30k, "Cargo.lock": theirs_100k},
    )
    git_rc, git_out, git_err = git_merge_tree(git_bin, repo1, clean_git_env(c1_dir / "git-home"))
    assert git_rc == 0, f"pinned git clean merge failed: {git_err}"
    git_tree = git_out.splitlines()[0].strip()

    store1 = c1_dir / "store"
    import_into_fg(fg_bin, store1, bundle1, obj_format)
    proc_v2, ms_v2 = fg_prepare(fg_bin, store1, c1_dir / "v2.bundle", obj_format)
    receipt_v2 = json.loads(proc_v2.stdout) if proc_v2.returncode == 0 else {}
    fg_tree = str(receipt_v2.get("root_tree", "")).split(":")[-1]
    rec.record(
        obj_format=obj_format,
        step="large_clean_matches_git",
        input_desc="30k-line src/large.rs + 100k-line Cargo.lock + .gitattributes",
        expected=f"profile=builtin-attributes-compact-v2 tree={git_tree}",
        actual=f"profile={receipt_v2.get('profile')} tree={fg_tree} stderr={proc_v2.stderr.strip()}",
        exit_code=proc_v2.returncode,
        elapsed_ms=ms_v2,
        passed=(
            proc_v2.returncode == 0
            and receipt_v2.get("profile") == "builtin-attributes-compact-v2"
            and receipt_v2.get("outcome") == "prepared"
            and fg_tree == git_tree
        ),
    )

    # Confirm legacy builtin-attributes-v1 still enforces its 1 MiB / 16,384-line cap.
    proc_v1, ms_v1 = fg_prepare(fg_bin, store1, c1_dir / "v1.bundle", obj_format, profile="builtin-attributes-v1")
    rec.record(
        obj_format=obj_format,
        step="legacy_v1_retains_original_limit",
        input_desc="same large repo with explicit --profile builtin-attributes-v1",
        expected="nonzero limit refusal naming file as text and merge locally and push",
        actual=proc_v1.stderr.strip(),
        exit_code=proc_v1.returncode,
        elapsed_ms=ms_v1,
        passed=(
            proc_v1.returncode != 0
            and "merge locally and push" in proc_v1.stderr
            and ("src/large.rs" in proc_v1.stderr or "Cargo.lock" in proc_v1.stderr)
        ),
    )

    # 2. Large-file conflict reports conflicted path (not a limit) and resolves cleanly.
    c2_dir = fmt_dir / "large_conflict"
    ours_conf = numbered_lines(25_000, {12_500: "ours-conflicting-edit"})
    theirs_conf = numbered_lines(25_000, {12_500: "theirs-conflicting-edit"})
    repo2, bundle2, main2, topic2 = build_git_repo_and_bundle(
        git_bin,
        c2_dir,
        obj_format,
        {"src/large_conflict.rs": numbered_lines(25_000)},
        {"src/large_conflict.rs": ours_conf},
        {"src/large_conflict.rs": theirs_conf},
    )
    git_rc2, git_out2, _ = git_merge_tree(git_bin, repo2, clean_git_env(c2_dir / "git-home"))
    assert git_rc2 == 1 and "src/large_conflict.rs" in git_out2
    store2 = c2_dir / "store"
    import_into_fg(fg_bin, store2, bundle2, obj_format)
    proc_c2, ms_c2 = fg_prepare(fg_bin, store2, c2_dir / "conflict.bundle", obj_format)
    receipt_c2 = json.loads(proc_c2.stdout) if proc_c2.stdout.strip().startswith("{") else {}
    conflict_paths = [bytes.fromhex(c["path_hex"]).decode("utf-8", "replace") for c in receipt_c2.get("conflicts", [])]
    rec.record(
        obj_format=obj_format,
        step="large_conflict_reports_path_not_limit",
        input_desc="25k-line overlapping edit on src/large_conflict.rs",
        expected="outcome=conflicted conflicts=['src/large_conflict.rs']",
        actual=f"outcome={receipt_c2.get('outcome')} conflicts={conflict_paths} stderr={proc_c2.stderr.strip()}",
        exit_code=proc_c2.returncode,
        elapsed_ms=ms_c2,
        passed=(
            proc_c2.returncode != 0
            and receipt_c2.get("outcome") == "conflicted"
            and conflict_paths == ["src/large_conflict.rs"]
            and not (c2_dir / "conflict.bundle").exists()
        ),
    )

    merge_base_2 = str(receipt_c2["merge_base"]).split(":")[-1]
    proc_res, ms_res = run_cmd(
        [
            str(fg_bin),
            "merge",
            "resolve",
            str(store2),
            TENANT,
            REPO_ID,
            "refs/heads/main",
            str(c2_dir / "resolved.bundle"),
            "--trusted-local",
            "--profile",
            "builtin-attributes-compact-v2",
            "--source-ref",
            "refs/heads/topic",
            "--merge-base",
            merge_base_2,
            "--expected-target",
            main2,
            "--expected-source",
            topic2,
            "--ours",
            "src/large_conflict.rs",
            "--author",
            AUTHOR,
            "--timestamp",
            TIMESTAMP,
            "--message",
            "Resolved large conflict",
            "--object-format",
            obj_format,
        ]
    )
    rec.record(
        obj_format=obj_format,
        step="large_conflict_resolves_cleanly",
        input_desc="fg merge resolve on 25k-line conflict under builtin-attributes-compact-v2",
        expected="exit 0 and resolved bundle created",
        actual=f"bundle_exists={(c2_dir / 'resolved.bundle').exists()} stderr={proc_res.stderr.strip()}",
        exit_code=proc_res.returncode,
        elapsed_ms=ms_res,
        passed=(proc_res.returncode == 0 and (c2_dir / "resolved.bundle").exists()),
    )

    # 3. >16 MiB file refusal + <=16 MiB permitted twin.
    c3_dir = fmt_dir / "byte_limit"
    over_line = b"x" * 99 + b"\n"
    over_base = over_line * 56_000  # 5.6 MB * 3 = 16.8 MB > 16 MiB (16,777,216)
    over_ours = b"O" * 99 + b"\n" + over_base[100:]
    over_theirs = over_base[:-100] + b"T" * 99 + b"\n"
    _, bundle3_over, _, _ = build_git_repo_and_bundle(
        git_bin,
        c3_dir / "over",
        obj_format,
        {"src/oversized_payload.txt": over_base},
        {"src/oversized_payload.txt": over_ours},
        {"src/oversized_payload.txt": over_theirs},
    )
    store3_over = c3_dir / "over" / "store"
    import_into_fg(fg_bin, store3_over, bundle3_over, obj_format)
    proc_over, ms_over = fg_prepare(fg_bin, store3_over, c3_dir / "over" / "out.bundle", obj_format)
    rec.record(
        obj_format=obj_format,
        step="oversized_16mib_refusal",
        input_desc="src/oversized_payload.txt combined 16.8 MB > 16 MiB",
        expected="nonzero limit refusal naming src/oversized_payload.txt, 16777216, observed size, merge locally and push",
        actual=proc_over.stderr.strip(),
        exit_code=proc_over.returncode,
        elapsed_ms=ms_over,
        passed=(
            proc_over.returncode != 0
            and "src/oversized_payload.txt" in proc_over.stderr
            and "[115, 114, 99" not in proc_over.stderr
            and "16777216" in proc_over.stderr
            and "16800000" in proc_over.stderr
            and "merge locally and push" in proc_over.stderr
            and not (c3_dir / "over" / "out.bundle").exists()
        ),
    )

    ok_base = over_line * 52_000  # 5.2 MB * 3 = 15.6 MB <= 16 MiB
    ok_ours = b"O" * 99 + b"\n" + ok_base[100:]
    ok_theirs = ok_base[:-100] + b"T" * 99 + b"\n"
    repo3_ok, bundle3_ok, _, _ = build_git_repo_and_bundle(
        git_bin,
        c3_dir / "under",
        obj_format,
        {"src/oversized_payload.txt": ok_base},
        {"src/oversized_payload.txt": ok_ours},
        {"src/oversized_payload.txt": ok_theirs},
    )
    git_rc3, git_out3, _ = git_merge_tree(git_bin, repo3_ok, clean_git_env(c3_dir / "under" / "git-home"))
    assert git_rc3 == 0
    git_tree3 = git_out3.splitlines()[0].strip()
    store3_ok = c3_dir / "under" / "store"
    import_into_fg(fg_bin, store3_ok, bundle3_ok, obj_format)
    proc_ok, ms_ok = fg_prepare(fg_bin, store3_ok, c3_dir / "under" / "out.bundle", obj_format)
    receipt_ok = json.loads(proc_ok.stdout) if proc_ok.returncode == 0 else {}
    fg_tree3 = str(receipt_ok.get("root_tree", "")).split(":")[-1]
    rec.record(
        obj_format=obj_format,
        step="under_16mib_permitted_twin",
        input_desc="src/oversized_payload.txt combined 15.6 MB <= 16 MiB",
        expected=f"clean merge matching git tree={git_tree3}",
        actual=f"tree={fg_tree3} stderr={proc_ok.stderr.strip()}",
        exit_code=proc_ok.returncode,
        elapsed_ms=ms_ok,
        passed=(proc_ok.returncode == 0 and fg_tree3 == git_tree3),
    )

    # 4. 400,000 repetitive lines (200k per side) permitted + 400,002 refused.
    c4_dir = fmt_dir / "repetitive_400k"
    rep_base = b"a\n" * 200_000
    rep_ours = b"o\n" + rep_base[2:]
    rep_theirs = rep_base[:-2] + b"t\n"
    repo4, bundle4, _, _ = build_git_repo_and_bundle(
        git_bin,
        c4_dir / "ok",
        obj_format,
        {"src/repeated.txt": rep_base},
        {"src/repeated.txt": rep_ours},
        {"src/repeated.txt": rep_theirs},
    )
    git_rc4, git_out4, _ = git_merge_tree(git_bin, repo4, clean_git_env(c4_dir / "ok" / "git-home"))
    assert git_rc4 == 0
    git_tree4 = git_out4.splitlines()[0].strip()
    store4 = c4_dir / "ok" / "store"
    import_into_fg(fg_bin, store4, bundle4, obj_format)
    proc_r4, ms_r4 = fg_prepare(fg_bin, store4, c4_dir / "ok" / "out.bundle", obj_format)
    receipt_r4 = json.loads(proc_r4.stdout) if proc_r4.returncode == 0 else {}
    fg_tree4 = str(receipt_r4.get("root_tree", "")).split(":")[-1]
    rec.record(
        obj_format=obj_format,
        step="repetitive_400k_lines_clean",
        input_desc="200k identical lines per side (400,000 across pair)",
        expected=f"clean merge matching git tree={git_tree4}",
        actual=f"tree={fg_tree4} elapsed_ms={ms_r4} stderr={proc_r4.stderr.strip()}",
        exit_code=proc_r4.returncode,
        elapsed_ms=ms_r4,
        passed=(proc_r4.returncode == 0 and fg_tree4 == git_tree4),
    )

    _, bundle4_over, _, _ = build_git_repo_and_bundle(
        git_bin,
        c4_dir / "over",
        obj_format,
        {"src/too_many_lines.txt": rep_base + b"a\n"},
        {"src/too_many_lines.txt": rep_ours + b"a\n"},
        {"src/too_many_lines.txt": rep_theirs + b"a\n"},
    )
    store4_over = c4_dir / "over" / "store"
    import_into_fg(fg_bin, store4_over, bundle4_over, obj_format)
    proc_r4_over, ms_r4_over = fg_prepare(fg_bin, store4_over, c4_dir / "over" / "out.bundle", obj_format)
    rec.record(
        obj_format=obj_format,
        step="repetitive_400002_lines_refused",
        input_desc="200,001 lines per side (400,002 across pair)",
        expected="nonzero limit refusal naming src/too_many_lines.txt, 400000, 400002, merge locally and push",
        actual=proc_r4_over.stderr.strip(),
        exit_code=proc_r4_over.returncode,
        elapsed_ms=ms_r4_over,
        passed=(
            proc_r4_over.returncode != 0
            and "src/too_many_lines.txt" in proc_r4_over.stderr
            and "400000" in proc_r4_over.stderr
            and "400002" in proc_r4_over.stderr
            and "merge locally and push" in proc_r4_over.stderr
        ),
    )

    # 5. Versions without a common line: inside the size limits, but the large one is not inside the work limit.
    c7_dir = fmt_dir / "nothing_in_common"

    def alone(name: str, count: int) -> bytes:
        return b"".join(f"{name}-{i:06d}\n".encode("ascii") for i in range(count))

    for label, count, fits in (("over", 200_000, False), ("under", 1_000, True)):
        _, bundle7, _, _ = build_git_repo_and_bundle(
            git_bin,
            c7_dir / label,
            obj_format,
            {"src/hostile.txt": alone("base", count)},
            {"src/hostile.txt": alone("ours", count)},
            {"src/hostile.txt": alone("theirs", count)},
        )
        store7 = c7_dir / label / "store"
        import_into_fg(fg_bin, store7, bundle7, obj_format)
        out7 = c7_dir / label / "out.bundle"
        rc7, stdout7, stderr7, ms7, kib7 = run_measured(prepare_command(fg_bin, store7, out7, obj_format))
        receipt7 = json.loads(stdout7) if stdout7.strip().startswith("{") else {}
        paths7 = [bytes.fromhex(c["path_hex"]).decode("utf-8", "replace") for c in receipt7.get("conflicts", [])]
        if fits:
            passed7 = rc7 != 0 and receipt7.get("outcome") == "conflicted" and paths7 == ["src/hostile.txt"]
            expected7 = "conflict in src/hostile.txt"
        else:
            passed7 = rc7 != 0 and all(x in stderr7 for x in ("src/hostile.txt", "max_work", "merge locally and push"))
            expected7 = "work limit refusal naming src/hostile.txt and merge locally and push, below 512 MiB of memory"
        rec.record(
            obj_format=obj_format,
            step=f"nothing_in_common_{label}",
            input_desc=f"three versions of {count:,} lines, none of them shared",
            expected=expected7,
            actual=f"conflicts={paths7} peak_memory_kib={kib7} stderr={stderr7.strip()}",
            exit_code=rc7,
            elapsed_ms=ms7,
            passed=passed7 and not out7.exists() and kib7 < 1 << 19,
        )

    # 6. Legacy path-v1 and builtin-attributes-v1 candidates still prepare and apply.
    for number, legacy in enumerate(("builtin-attributes-v1", "path-v1"), start=1):
        legacy_applies(fg_bin, old_fg, git_bin, fmt_dir / f"legacy-{legacy}", obj_format, legacy, number, rec)

    # 7. One server, ten large merges at once and a clone beside them.
    ten_merges_in_one_server(fg_bin, git_bin, fmt_dir / "one_server", store1, main1, topic1, git_tree, obj_format, rec)

    # 8. A stopped merge ends at once and leaves nothing.
    for stop in (signal.SIGTERM, signal.SIGINT):
        out8 = fmt_dir / f"stopped-{stop.name}.bundle"
        proc8 = subprocess.Popen(
            prepare_command(fg_bin, store1, out8, obj_format), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        time.sleep(min(ms_v2 / 2000, 1.0))
        early = proc8.poll() is None
        t0 = time.monotonic()
        proc8.send_signal(stop)
        proc8.communicate(timeout=60)
        ms8 = int((time.monotonic() - t0) * 1000)
        rec.record(
            obj_format=obj_format,
            step=f"stopped_by_{stop.name.lower()}",
            input_desc=f"{stop.name} in the middle of the merge of step 1",
            expected="still running when stopped, ends within 1 s, no candidate file",
            actual=f"running_when_stopped={early} candidate_left={out8.exists()}",
            exit_code=proc8.returncode,
            elapsed_ms=ms8,
            passed=early and proc8.returncode != 0 and ms8 <= 1_000 and not out8.exists(),
        )


def legacy_applies(
    fg_bin: Path, old_fg: Path, git_bin: Path, c5_dir: Path, obj_format: str, profile: str, number: int, rec: Recorder
) -> None:
    _, bundle5, main5, topic5 = build_git_repo_and_bundle(
        git_bin,
        c5_dir,
        obj_format,
        {"a.txt": b"one\ntwo\nthree\n"},
        {"a.txt": b"ONE\ntwo\nthree\n"},
        {"a.txt": b"one\ntwo\nTHREE\n"},
    )
    store5 = c5_dir / "store"
    import_into_fg(old_fg, store5, bundle5, obj_format)
    legacy_bundle = c5_dir / "legacy.bundle"
    proc_lp, ms_lp = fg_prepare(old_fg, store5, legacy_bundle, obj_format, profile=profile)
    receipt_lp = json.loads(proc_lp.stdout) if proc_lp.returncode == 0 else {}
    assert proc_lp.returncode == 0, f"fg merge prepare --profile {profile} failed: {proc_lp.stderr.strip()}"
    proc_la, ms_la = run_cmd(
        [
            str(fg_bin),
            "merge",
            "apply",
            str(store5),
            TENANT,
            REPO_ID,
            "refs/heads/main",
            str(legacy_bundle),
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            f"apply-{profile}-{obj_format}",
            "--pull-request",
            str(number),
            "--expected-version",
            "0",
            "--source-ref",
            "refs/heads/topic",
            "--expected-source",
            topic5,
            "--expected-target",
            main5,
            "--merge-base",
            str(receipt_lp["merge_base"]).split(":")[-1],
            "--expected-commit",
            str(receipt_lp["candidate_commit"]).split(":")[-1],
        ]
    )
    rec.record(
        obj_format=obj_format,
        step=f"legacy_{profile.replace('-', '_')}_candidate_applies",
        input_desc=f"candidate prepared under --profile {profile} by {'an older' if old_fg != fg_bin else 'this'} fg, "
        "applied via fg merge apply",
        expected="exit 0 and committed",
        actual=f"profile={receipt_lp.get('profile')} stdout={proc_la.stdout.strip()} stderr={proc_la.stderr.strip()}",
        exit_code=proc_la.returncode,
        elapsed_ms=ms_lp + ms_la,
        passed=proc_la.returncode == 0,
    )


def ten_merges_in_one_server(
    fg_bin: Path,
    git_bin: Path,
    area: Path,
    storage: Path,
    main_tip: str,
    topic_tip: str,
    git_tree: str,
    obj_format: str,
    rec: Recorder,
) -> None:
    area.mkdir(parents=True, exist_ok=True)
    doctor, _ = run_cmd([str(fg_bin), "doctor", str(storage), TENANT, REPO_ID])
    found = re.search(r"repository_incarnation=([0-9a-f]{32})", doctor.stdout)
    assert found, f"fg doctor printed no incarnation: {doctor.stderr.strip()}"
    grants = area / "grants"
    grants.write_text(
        f"frankengit-http-credentials-v1 {TENANT} {REPO_ID} {found.group(1)}\n"
        f"{hashlib.sha256(TOKEN.encode()).hexdigest()} {PRINCIPAL} read,receive,pulls-read,pulls-write\n",
        encoding="utf-8",
    )
    grants.chmod(0o600)
    stop_file = area / "stop"
    with (area / "server.log").open("wb") as log:
        server = subprocess.Popen(
            [str(fg_bin), "serve-http", str(storage), TENANT, REPO_ID, "127.0.0.1:0", "--trusted-local"]
            + ["--credentials-file", str(grants), "--allow-pulls", "--continuous", "--stop-file", str(stop_file)],
            stdout=subprocess.PIPE,
            stderr=log,
            text=True,
        )
    try:
        assert server.stdout is not None
        ready = re.search(r"https?://[^\s\"]+", server.stdout.readline())
        assert ready, f"no ready line: {(area / 'server.log').read_text(errors='replace')[-400:]}"
        url = urllib.parse.urlsplit(ready.group(0))
        subject = {
            "object_format": obj_format,
            "source_ref": "refs/heads/topic",
            "target_ref": "refs/heads/main",
            "source_tip": topic_tip,
            "target_tip": main_tip,
        }
        opening = {**subject, "expected_version": "0", "title": "large", "body": "large"}
        status, answer = http_post(url, "/api/v1/pulls/1/open", opening, "open-1")
        assert status == 200, f"open failed ({status}): {answer[:300]!r}"
        form = {
            **subject,
            "pull_request_version": "1",
            "policy_epoch": "1",
            "author": AUTHOR,
            "committer": AUTHOR,
            "timestamp": TIMESTAMP,
            "message": "ten at once\n",
            "profile": COMPACT,
        }
        env = clean_git_env(area / "git-home")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {TOKEN}"
        copy = [str(git_bin), "clone", "--quiet", ready.group(0), str(area / "clone")]
        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=11) as pool:
            merges = [pool.submit(http_post, url, "/api/v1/pulls/1/prepare", form) for _ in range(10)]
            clone = pool.submit(run_cmd, copy, None, env)
            answers = [m.result() for m in merges]
            cloned, clone_ms = clone.result()
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        peak_kib = peak_memory_kib(server.pid)
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            server_rc = server.wait(timeout=60)
        except subprocess.TimeoutExpired:
            server.kill()
            server_rc = server.wait()
    head, _ = run_cmd([str(git_bin), "-C", str(area / "clone"), "rev-parse", "refs/remotes/origin/main"])
    good = [candidate_tree(body) for status, body in answers if status == 200]
    refused = [body.decode("utf-8", "replace")[:200] for status, body in answers if status != 200]
    rec.record(
        obj_format=obj_format,
        step="ten_merges_in_one_server_beside_a_clone",
        input_desc="ten POST /prepare of the merge of step 1 at once and one stock git clone, one server",
        expected=f"10 of 10 tree={git_tree}, clone with the target tip, server peak memory below 1 GiB",
        actual=f"good={len(good)} trees={sorted(set(good))} refused={refused} clone_rc={cloned.returncode} "
        f"clone_ms={clone_ms} tip_ok={head.stdout.strip() == main_tip} server_rc={server_rc} "
        f"server_peak_kib={peak_kib} {cloned.stderr.strip()}",
        exit_code=cloned.returncode,
        elapsed_ms=elapsed_ms,
        passed=(
            good == [git_tree] * 10
            and cloned.returncode == 0
            and head.stdout.strip() == main_tip
            and server_rc == 0
            and 0 < peak_kib < 1 << 20
        ),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--old-fg", type=Path, help="older release that prepares the candidates of step 6")
    parser.add_argument("--git-oracle", required=True, type=Path)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--ndjson", required=True, type=Path)
    args = parser.parse_args()

    sha = git_head_sha(args.repo_root)
    fg_digest = sha256_file(args.fg)
    if args.ndjson.exists():
        args.ndjson.unlink()
    rec = Recorder(sha, fg_digest, args.ndjson)

    for obj_format in ("sha1", "sha256"):
        run_format(args.fg, args.old_fg or args.fg, args.git_oracle, args.work, obj_format, rec)

    # Verify AC 9: zero repository IDs or tenant IDs leaked into the NDJSON log.
    log_text = args.ndjson.read_text(encoding="utf-8")
    assert not [x for x in (REPO_ID, TENANT, TOKEN) if x in log_text], "an ID or the token leaked in the NDJSON log"

    summary = {
        "bead": "frankengit-merge-size-limits-euhq1",
        "sha": sha,
        "fg_digest": fg_digest,
        "old_fg_digest": sha256_file(args.old_fg) if args.old_fg else None,
        "formats": ["sha1", "sha256"],
        "steps_passed": len(rec.records),
        "all_passed": all(r["passed"] for r in rec.records),
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
