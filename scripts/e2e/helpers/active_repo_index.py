#!/usr/bin/env python3
"""Active-repository indexed search, self-indexing, and index GC E2E driver.

Exercises all four acceptance criteria of frankengit-root-doctrine-x2mv.4.19
against the real prebuilt `fg` binary (`fg init`, `fg import`, `fg serve-http`,
`fg issue`, `fg index`, `fg symbol-index`, `fg search`, `fg gc`) and stock Git:

  AC1: On a persisted node with in-server HTTP maintenance (`fg serve-http
       --index-profile both`), an issue open+comment between two indexed
       queries does NOT produce 409 (default revalidated mode returns 200 for
       both lexical and symbol queries, while explicit source_mode=exact
       returns 409). A stock `git push` produces 409/catch-up until the
       in-server worker catches up within a stated bound (30 s).
  AC2: The FrankenGit repository HEAD tree itself indexes cleanly for both
       lexical and Rust symbol indexes, with typed omission records naming
       oversized files (`.beads/issues.jsonl` > 8 MiB). Timed indexed queries
       over the self-indexed repository record raw latency samples and p50/p99.
  AC3: Superseded index generations created across pushes are reported by
       `fg gc` dry-run without deletion and reclaimed by `fg gc --apply`
       while concurrent active-generation HTTP queries succeed cleanly.
  AC4: Executed through `scripts/e2e/suites/search/active_repo_index.sh`
       discovered by `scripts/e2e/run_all.sh`.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TENANT = "d1" * 16
REPO_ACTIVE = "d2" * 16
REPO_SELF = "d3" * 16
PRINCIPAL = "d4" * 16
USER_AGENT = "frankengit-e2e-search (+https://github.com/Dicklesworthstone/frankengit)"
CATCHUP_BOUND_SECS = 30.0
SELF_LATENCY_SAMPLES = 25


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def isolated_env(home: Path) -> dict[str, str]:
    home.mkdir(parents=True, exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") and not k.upper().endswith("_PROXY")
    }
    env.update(
        HOME=str(home),
        XDG_CONFIG_HOME=str(home),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_HTTP_USER_AGENT=USER_AGENT,
        GIT_AUTHOR_NAME="Search E2E",
        GIT_AUTHOR_EMAIL="search-e2e@example.invalid",
        GIT_COMMITTER_NAME="Search E2E",
        GIT_COMMITTER_EMAIL="search-e2e@example.invalid",
        GIT_AUTHOR_DATE="2026-10-01T00:00:00+0000",
        GIT_COMMITTER_DATE="2026-10-01T00:00:00+0000",
    )
    return env


def run_cmd(
    args: list[str],
    *,
    env: dict[str, str],
    cwd: Path | None = None,
    timeout: int = 180,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        args,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {args!r}\n"
            f"stdout:\n{res.stdout[-4000:]}\nstderr:\n{res.stderr[-4000:]}"
        )
    return res


def remote_git(
    git: str,
    env: dict[str, str],
    token: str,
    args: list[str],
    *,
    cwd: Path,
    idempotency_key: str | None = None,
) -> str:
    g_env = env.copy()
    cfg = [
        ("http.extraHeader", f"Authorization: Bearer {token}"),
        ("protocol.version", "2"),
        ("http.proxy", ""),
        ("http.userAgent", USER_AGENT),
    ]
    if idempotency_key is not None:
        cfg.append(("http.extraHeader", f"Idempotency-Key: {idempotency_key}"))
    g_env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg):
        g_env[f"GIT_CONFIG_KEY_{i}"] = k
        g_env[f"GIT_CONFIG_VALUE_{i}"] = v
    return run_cmd([git, *args], env=g_env, cwd=cwd).stdout.strip()


def http_post_form(
    url: str, token: str, fields: dict[str, str], timeout: float = 30.0
) -> tuple[int, dict]:
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        err.close()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return err.code, parsed


def write_private_file(path: Path, contents: str) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, contents.encode("utf-8"))
    finally:
        os.close(fd)


@contextlib.contextmanager
def maintained_http_server(
    fg: str,
    env: dict[str, str],
    node_dir: Path,
    repo_id: str,
    work_dir: Path,
    *,
    allow_receive: bool,
    allow_issues: bool,
    with_maintenance: bool,
):
    token = secrets.token_hex(32)
    header = run_cmd(
        [
            fg,
            "serve-http",
            str(node_dir),
            TENANT,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ],
        env=env,
    ).stdout.strip()
    scopes = ["read"]
    if allow_receive:
        scopes.append("receive")
    if allow_issues:
        scopes.extend(["issues-read", "issues-write"])
    creds_file = work_dir / f"creds-{repo_id[:8]}"
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    write_private_file(creds_file, f"{header}\n{token_hash} {PRINCIPAL} {','.join(scopes)}\n")
    stop_dir = work_dir / f"stop-{repo_id[:8]}"
    stop_dir.mkdir(mode=0o700, exist_ok=True)
    stop_file = stop_dir / "stop"
    out_path = work_dir / f"http-{repo_id[:8]}.out"
    err_path = work_dir / f"http-{repo_id[:8]}.err"
    args = [
        fg,
        "serve-http",
        str(node_dir),
        TENANT,
        repo_id,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_file),
        "--allow-source",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "8",
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
    ]
    if allow_receive:
        args.append("--allow-receive")
    if allow_issues:
        args.append("--allow-issues")
    if with_maintenance:
        lex_state = work_dir / f"lex-state-{repo_id[:8]}"
        sym_state = work_dir / f"sym-state-{repo_id[:8]}"
        lex_state.mkdir(mode=0o700, exist_ok=True)
        sym_state.mkdir(mode=0o700, exist_ok=True)
        args.extend(
            [
                "--index-state-dir",
                str(lex_state),
                "--index-symbol-state-dir",
                str(sym_state),
                "--index-state",
                "init",
                "--index-profile",
                "both",
                "--index-format",
                "sha1",
                "--index-ref",
                "refs/heads/main",
                "--index-interval-secs",
                "1",
            ]
        )

    with out_path.open("w", encoding="utf-8") as out, err_path.open(
        "w", encoding="utf-8"
    ) as err:
        proc = subprocess.Popen(args, stdout=out, stderr=err, env=env)
        try:
            deadline = time.monotonic() + 30.0
            ready = None
            while time.monotonic() < deadline:
                for line in out_path.read_text(encoding="utf-8").splitlines():
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if obj.get("type") == "smart_http_listening":
                        ready = obj
                        break
                if ready is not None:
                    break
                require(
                    proc.poll() is None,
                    f"fg serve-http exited early ({proc.returncode}):\n"
                    f"{err_path.read_text(encoding='utf-8')[-4000:]}",
                )
                time.sleep(0.05)
            require(ready is not None, "fg serve-http did not emit smart_http_listening")
            yield ready["url"], token
            # Trigger clean cooperative shutdown and drain.
            stop_file.write_text("stop\n", encoding="utf-8")
            proc.wait(timeout=45)
            require(
                proc.returncode == 0,
                f"fg serve-http shutdown failed ({proc.returncode}):\n"
                f"{err_path.read_text(encoding='utf-8')[-4000:]}",
            )
            drained = [
                json.loads(line)
                for line in out_path.read_text(encoding="utf-8").splitlines()
                if line.strip() and '"smart_http_drained"' in line
            ]
            require(len(drained) == 1, "missing smart_http_drained receipt")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def wait_for_http_index(
    url: str,
    token: str,
    *,
    kind: str,
    word: str,
    expected_commit: str,
    bound_secs: float = CATCHUP_BOUND_SECS,
) -> tuple[float, bool, dict]:
    start = time.monotonic()
    deadline = start + bound_secs
    saw_409 = False
    word_hex = word.encode("utf-8").hex()
    if kind == "lexical":
        endpoint = f"{url}/api/v1/source/search-index"
        fields = {
            "object_format": "sha1",
            "ref": "refs/heads/main",
            "term_hex": word_hex,
            "expected_commit": expected_commit,
        }
    else:
        endpoint = f"{url}/api/v1/source/search-symbols-index"
        fields = {
            "object_format": "sha1",
            "ref": "refs/heads/main",
            "name_hex": word_hex,
            "match": "exact",
            "expected_commit": expected_commit,
        }
    while True:
        status, body = http_post_form(endpoint, token, fields)
        if status == 200:
            elapsed = time.monotonic() - start
            return elapsed, saw_409, body
        require(
            status == 409,
            f"expected 200 or 409 while waiting for {kind} index, got {status}: {body}",
        )
        saw_409 = True
        require(
            time.monotonic() < deadline,
            f"{kind} maintenance did not catch up within {bound_secs}s: {body}",
        )
        time.sleep(0.25)


def percentile(sorted_values: list[float], pct: float) -> float:
    require(bool(sorted_values), "empty sample set")
    idx = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return round(sorted_values[idx], 3)


def run_ac1_and_ac3(fg: str, git: str, env: dict[str, str], work: Path) -> dict:
    area = work / "active_repo"
    area.mkdir(parents=True, exist_ok=True)
    node_dir = area / "node"
    client_dir = area / "client"

    run_cmd([fg, "init", str(node_dir), TENANT, REPO_ACTIVE, "sha1"], env=env)
    run_cmd([git, "init", "-b", "main", str(client_dir)], env=env)
    (client_dir / "src").mkdir(parents=True, exist_ok=True)
    (client_dir / "src" / "anchor.rs").write_text(
        'pub fn anchor_probe_fn() { let _ = "anchorprobetoken"; }\n',
        encoding="utf-8",
    )
    (client_dir / "src" / "v1.rs").write_text(
        'pub fn v1_only_fn() { let _ = "v1onlytoken"; }\n',
        encoding="utf-8",
    )
    run_cmd([git, "add", "."], env=env, cwd=client_dir)
    run_cmd([git, "-c", "commit.gpgsign=false", "commit", "-m", "v1"], env=env, cwd=client_dir)
    c1 = run_cmd([git, "rev-parse", "HEAD"], env=env, cwd=client_dir).stdout.strip()
    run_cmd(
        [fg, "import", str(node_dir), TENANT, REPO_ACTIVE, PRINCIPAL, "active-seed-v1", str(client_dir)],
        env=env,
    )

    with maintained_http_server(
        fg,
        env,
        node_dir,
        REPO_ACTIVE,
        area,
        allow_receive=True,
        allow_issues=True,
        with_maintenance=True,
    ) as (url, token):
        # Wait for in-server maintenance to initialize both lexical and symbol indexes on c1.
        init_lex_s, _, lex_c1 = wait_for_http_index(
            url, token, kind="lexical", word="v1onlytoken", expected_commit=c1
        )
        init_sym_s, _, sym_c1 = wait_for_http_index(
            url, token, kind="symbols", word="v1_only_fn", expected_commit=c1
        )
        require(lex_c1["returned_hits"] == 1, f"unexpected c1 lex hits: {lex_c1}")
        require(sym_c1["result"]["returned_matches"] == 1, f"unexpected c1 sym matches: {sym_c1}")

        # AC1 Part 1: Forge-only write (issue open + comment) between two indexed queries.
        run_cmd(
            [
                fg,
                "issue",
                "open",
                str(node_dir),
                TENANT,
                REPO_ACTIVE,
                "1",
                "--trusted-local",
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                "ac1-issue-open-1",
                "--expected-version",
                "0",
                "--title",
                "Search staleness check",
                "--body",
                "Forge-only write must not stale source indexes",
            ],
            env=env,
        )
        run_cmd(
            [
                fg,
                "issue",
                "comment",
                str(node_dir),
                TENANT,
                REPO_ACTIVE,
                "1",
                "--trusted-local",
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                "ac1-issue-comment-1",
                "--expected-version",
                "1",
                "--body",
                "Comment between two indexed queries",
            ],
            env=env,
        )

        # Default HTTP indexed queries MUST return 200 immediately (NO 409!) and retain
        # distinct current vs indexed source heads.
        lex_status_after_comment, lex_after_comment = http_post_form(
            f"{url}/api/v1/source/search-index",
            token,
            {
                "object_format": "sha1",
                "ref": "refs/heads/main",
                "term_hex": b"v1onlytoken".hex(),
                "expected_commit": c1,
            },
        )
        require(
            lex_status_after_comment == 200,
            f"forge-only issue comment caused HTTP {lex_status_after_comment}: {lex_after_comment}",
        )
        require(
            lex_after_comment["returned_hits"] == 1,
            f"unexpected hits after comment: {lex_after_comment}",
        )
        lex_head_moved = (
            lex_after_comment["current_source"]["source_head"]
            != lex_after_comment["indexed_source"]["source_head"]
        )
        require(
            lex_head_moved,
            f"expected current_source head to advance past indexed_source after forge comment: {lex_after_comment}",
        )

        # Paired negative twin: explicit source_mode=exact MUST fail closed with HTTP 409
        # `source_index_stale` on the exact same repository state after the forge-only write!
        exact_lex_status, exact_lex_body = http_post_form(
            f"{url}/api/v1/source/search-index",
            token,
            {
                "object_format": "sha1",
                "ref": "refs/heads/main",
                "term_hex": b"v1onlytoken".hex(),
                "expected_commit": c1,
                "source_mode": "exact",
            },
        )
        require(
            exact_lex_status == 409 and exact_lex_body.get("code") == "source_index_stale",
            f"expected HTTP 409 source_index_stale for source_mode=exact, got {exact_lex_status}: {exact_lex_body}",
        )

        sym_status_after_comment, sym_after_comment = http_post_form(
            f"{url}/api/v1/source/search-symbols-index",
            token,
            {
                "object_format": "sha1",
                "ref": "refs/heads/main",
                "name_hex": b"v1_only_fn".hex(),
                "match": "exact",
                "expected_commit": c1,
            },
        )
        require(
            sym_status_after_comment == 200,
            f"forge-only issue comment caused symbol HTTP {sym_status_after_comment}: {sym_after_comment}",
        )
        require(sym_after_comment["result"]["returned_matches"] == 1, "symbol match missing")
        require(
            sym_after_comment["current_source"]["source_head"]
            != sym_after_comment["indexed_source"]["source_head"],
            f"expected symbol current_source head to differ from indexed_source: {sym_after_comment}",
        )

        exact_sym_status, exact_sym_body = http_post_form(
            f"{url}/api/v1/source/search-symbols-index",
            token,
            {
                "object_format": "sha1",
                "ref": "refs/heads/main",
                "name_hex": b"v1_only_fn".hex(),
                "match": "exact",
                "expected_commit": c1,
                "source_mode": "exact",
            },
        )
        require(
            exact_sym_status == 409 and exact_sym_body.get("code") == "symbol_index_stale",
            f"expected HTTP 409 symbol_index_stale for symbol source_mode=exact, got {exact_sym_status}: {exact_sym_body}",
        )

        # Also verify `fg search --indexed-current` and `--symbols --indexed-current` exit 0.
        cli_lex_out = run_cmd(
            [
                fg,
                "search",
                "--indexed-current",
                str(node_dir),
                TENANT,
                REPO_ACTIVE,
                "refs/heads/main",
                "--trusted-local",
                "--term",
                "v1onlytoken",
            ],
            env=env,
        ).stdout
        cli_lex_parsed = json.loads(cli_lex_out)
        require(
            len(cli_lex_parsed["hits"]) == 1,
            f"fg search --indexed-current failed: {cli_lex_parsed}",
        )
        cli_sym_out = run_cmd(
            [
                fg,
                "search",
                "--symbols",
                "--indexed-current",
                str(node_dir),
                TENANT,
                REPO_ACTIVE,
                "refs/heads/main",
                "--trusted-local",
                "--name",
                "v1_only_fn",
            ],
            env=env,
        ).stdout
        cli_sym_parsed = json.loads(cli_sym_out)
        require(
            cli_sym_parsed["match_count"] == 1,
            f"fg search --symbols --indexed-current failed: {cli_sym_parsed}",
        )

        # AC1 Part 2: Push a real source change via stock Git over HTTP.
        (client_dir / "src" / "v2.rs").write_text(
            'pub fn v2_pushed_fn() { let _ = "v2pushedtoken"; }\n',
            encoding="utf-8",
        )
        run_cmd([git, "add", "."], env=env, cwd=client_dir)
        run_cmd([git, "-c", "commit.gpgsign=false", "commit", "-m", "v2"], env=env, cwd=client_dir)
        c2 = run_cmd([git, "rev-parse", "HEAD"], env=env, cwd=client_dir).stdout.strip()
        remote_git(
            git,
            env,
            token,
            ["push", url, "refs/heads/main:refs/heads/main"],
            cwd=client_dir,
            idempotency_key="ac1-push-v2",
        )

        # Verify source push invalidates until in-server worker catches up within bound.
        c2_lex_catchup_s, c2_lex_saw_409, lex_c2 = wait_for_http_index(
            url, token, kind="lexical", word="v2pushedtoken", expected_commit=c2
        )
        c2_sym_catchup_s, _, sym_c2 = wait_for_http_index(
            url, token, kind="symbols", word="v2_pushed_fn", expected_commit=c2
        )
        require(lex_c2["returned_hits"] == 1, f"c2 lex missing hit: {lex_c2}")
        require(sym_c2["result"]["returned_matches"] == 1, f"c2 sym missing match: {sym_c2}")

        # Push c3 so multiple superseded generations exist for AC3 GC verification.
        (client_dir / "src" / "v3.rs").write_text(
            'pub fn v3_pushed_fn() { let _ = "v3pushedtoken"; }\n',
            encoding="utf-8",
        )
        run_cmd([git, "add", "."], env=env, cwd=client_dir)
        run_cmd([git, "-c", "commit.gpgsign=false", "commit", "-m", "v3"], env=env, cwd=client_dir)
        c3 = run_cmd([git, "rev-parse", "HEAD"], env=env, cwd=client_dir).stdout.strip()
        remote_git(
            git,
            env,
            token,
            ["push", url, "refs/heads/main:refs/heads/main"],
            cwd=client_dir,
            idempotency_key="ac1-push-v3",
        )
        c3_lex_catchup_s, _, lex_c3 = wait_for_http_index(
            url, token, kind="lexical", word="v3pushedtoken", expected_commit=c3
        )
        c3_sym_catchup_s, _, sym_c3 = wait_for_http_index(
            url, token, kind="symbols", word="v3_pushed_fn", expected_commit=c3
        )
        require(lex_c3["returned_hits"] == 1, "c3 lex missing hit")
        require(sym_c3["result"]["returned_matches"] == 1, "c3 sym missing match")

        # AC3: Dry-run GC reports superseded index bodies without deleting;
        # `--apply` reclaims them while concurrent HTTP pinned/active queries run!
        dry_gc = json.loads(
            run_cmd(
                [fg, "gc", str(node_dir), TENANT, REPO_ACTIVE, "--trusted-local"],
                env=env,
            ).stdout
        )
        require(
            dry_gc["superseded_index_bodies"] > 0 and dry_gc["reclaimable_index_bytes"] > 0,
            f"expected superseded index bodies in dry-run gc: {dry_gc}",
        )
        require(
            dry_gc["deleted_index_bodies"] == 0 and dry_gc["freed_index_bytes"] == 0,
            f"dry-run gc deleted bytes: {dry_gc}",
        )

        def active_query_loop() -> int:
            ok = 0
            for _ in range(10):
                st_l, body_l = http_post_form(
                    f"{url}/api/v1/source/search-index",
                    token,
                    {
                        "object_format": "sha1",
                        "ref": "refs/heads/main",
                        "term_hex": b"anchorprobetoken".hex(),
                        "expected_commit": c3,
                    },
                )
                require(st_l == 200 and body_l["returned_hits"] == 1, f"lex race fail: {st_l} {body_l}")
                st_s, body_s = http_post_form(
                    f"{url}/api/v1/source/search-symbols-index",
                    token,
                    {
                        "object_format": "sha1",
                        "ref": "refs/heads/main",
                        "name_hex": b"anchor_probe_fn".hex(),
                        "match": "exact",
                        "expected_commit": c3,
                    },
                )
                require(st_s == 200 and body_s["result"]["returned_matches"] == 1, f"sym race fail: {st_s} {body_s}")
                ok += 2
            return ok

        with ThreadPoolExecutor(max_workers=2) as pool:
            reader_future = pool.submit(active_query_loop)
            apply_gc = json.loads(
                run_cmd(
                    [fg, "gc", str(node_dir), TENANT, REPO_ACTIVE, "--trusted-local", "--apply"],
                    env=env,
                ).stdout
            )
            concurrent_reads_ok = reader_future.result(timeout=60)

        require(
            apply_gc["deleted_index_bodies"] > 0 and apply_gc["freed_index_bytes"] > 0,
            f"gc --apply did not reclaim superseded index bodies: {apply_gc}",
        )
        require(concurrent_reads_ok == 20, f"expected 20 concurrent active reads, got {concurrent_reads_ok}")

    return {
        "init_lex_catchup_secs": round(init_lex_s, 3),
        "init_sym_catchup_secs": round(init_sym_s, 3),
        "forge_comment_no_409": True,
        "forge_comment_exact_mode_409": True,
        "forge_comment_head_moved_without_stale": lex_head_moved,
        "source_push_c2_saw_409": c2_lex_saw_409,
        "source_push_c2_lex_catchup_secs": round(c2_lex_catchup_s, 3),
        "source_push_c2_sym_catchup_secs": round(c2_sym_catchup_s, 3),
        "source_push_c3_lex_catchup_secs": round(c3_lex_catchup_s, 3),
        "source_push_c3_sym_catchup_secs": round(c3_sym_catchup_s, 3),
        "catchup_within_bound": (
            c2_lex_catchup_s <= CATCHUP_BOUND_SECS
            and c2_sym_catchup_s <= CATCHUP_BOUND_SECS
            and c3_lex_catchup_s <= CATCHUP_BOUND_SECS
            and c3_sym_catchup_s <= CATCHUP_BOUND_SECS
        ),
        "gc_dry_superseded_index_bodies": dry_gc["superseded_index_bodies"],
        "gc_dry_reclaimable_index_bytes": dry_gc["reclaimable_index_bytes"],
        "gc_apply_deleted_index_bodies": apply_gc["deleted_index_bodies"],
        "gc_apply_freed_index_bytes": apply_gc["freed_index_bytes"],
        "gc_concurrent_active_reads_ok": concurrent_reads_ok,
    }


def build_frankengit_head_snapshot_repo(git: str, env: dict[str, str], repo_root: Path, dest_bare: Path) -> tuple[str, str]:
    """Create a complete 1-commit bare Git repo carrying the exact HEAD^{tree} of FrankenGit."""
    run_cmd([git, "init", "--quiet", "--bare", "--initial-branch=main", str(dest_bare)], env=env)
    tree_oid = run_cmd([git, "-C", str(repo_root), "rev-parse", "HEAD^{tree}"], env=env).stdout.strip()
    ls_out = run_cmd([git, "-C", str(repo_root), "ls-tree", "-r", "-t", "HEAD"], env=env).stdout
    oids = {tree_oid}
    for line in ls_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            oids.add(parts[2])
    oid_input = "\n".join(sorted(oids)) + "\n"

    pack_proc = subprocess.Popen(
        [git, "-C", str(repo_root), "pack-objects", "--stdout", "-q"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    index_proc = subprocess.Popen(
        [git, "-C", str(dest_bare), "index-pack", "--stdin", "--fix-thin"],
        stdin=pack_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert pack_proc.stdout is not None
    pack_proc.stdout.close()
    assert pack_proc.stdin is not None
    pack_proc.stdin.write(oid_input.encode("ascii"))
    pack_proc.stdin.close()
    idx_out, idx_err = index_proc.communicate(timeout=180)
    _, pack_err = pack_proc.communicate(timeout=180)
    require(pack_proc.returncode == 0, f"pack-objects failed: {pack_err.decode(errors='replace')}")
    require(index_proc.returncode == 0, f"index-pack failed: {idx_err.decode(errors='replace')}")

    commit_oid = run_cmd(
        [git, "-C", str(dest_bare), "commit-tree", tree_oid, "-m", "FrankenGit HEAD snapshot"],
        env=env,
    ).stdout.strip()
    run_cmd(
        [git, "-C", str(dest_bare), "update-ref", "refs/heads/main", commit_oid],
        env=env,
    )
    return commit_oid, tree_oid


def run_ac2_self_index(fg: str, git: str, env: dict[str, str], repo_root: Path, work: Path) -> dict:
    area = work / "self_repo"
    area.mkdir(parents=True, exist_ok=True)
    bare_repo = area / "frankengit-head.git"
    node_dir = area / "node"

    commit_oid, tree_oid = build_frankengit_head_snapshot_repo(git, env, repo_root, bare_repo)
    run_cmd([fg, "init", str(node_dir), TENANT, REPO_SELF, "sha1"], env=env)
    t_imp = time.monotonic()
    run_cmd(
        [fg, "import", str(node_dir), TENANT, REPO_SELF, PRINCIPAL, "self-index-import", str(bare_repo)],
        env=env,
        timeout=300,
    )
    import_secs = round(time.monotonic() - t_imp, 3)

    t_lex = time.monotonic()
    lex_build = run_cmd(
        [
            fg,
            "--timeout-secs",
            "300",
            "index",
            str(node_dir),
            TENANT,
            REPO_SELF,
            "sha1",
            "refs/heads/main",
            "build",
            "genesis",
        ],
        env=env,
        timeout=330,
    )
    lex_build_secs = round(time.monotonic() - t_lex, 3)

    t_sym = time.monotonic()
    sym_build = run_cmd(
        [
            fg,
            "--timeout-secs",
            "300",
            "symbol-index",
            str(node_dir),
            TENANT,
            REPO_SELF,
            "sha1",
            "refs/heads/main",
            "build",
            "genesis",
        ],
        env=env,
        timeout=330,
    )
    sym_build_secs = round(time.monotonic() - t_sym, 3)

    # Query via `fg search --indexed-current` (exit 3 expected when omissions exist!).
    cli_lex = run_cmd(
        [
            fg,
            "search",
            "--indexed-current",
            str(node_dir),
            TENANT,
            REPO_SELF,
            "refs/heads/main",
            "--trusted-local",
            "--term",
            "LexicalIndexStore",
        ],
        env=env,
        check=False,
    )
    require(
        cli_lex.returncode in (0, 3),
        f"fg search --indexed-current on self repo failed ({cli_lex.returncode}): {cli_lex.stderr}",
    )
    lex_cli_json = json.loads(cli_lex.stdout)
    require(len(lex_cli_json["hits"]) >= 1, f"expected hits for LexicalIndexStore: {lex_cli_json}")
    omitted_paths = [
        bytes.fromhex(entry["path_hex"]).decode("utf-8", errors="replace")
        for entry in lex_cli_json.get("omissions", [])
    ]
    require(
        ".beads/issues.jsonl" in omitted_paths,
        f"expected .beads/issues.jsonl in lexical omissions, got: {omitted_paths}",
    )

    cli_sym = run_cmd(
        [
            fg,
            "search",
            "--symbols",
            "--indexed-current",
            str(node_dir),
            TENANT,
            REPO_SELF,
            "refs/heads/main",
            "--trusted-local",
            "--name",
            "LexicalIndexStore",
        ],
        env=env,
        check=False,
    )
    require(
        cli_sym.returncode in (0, 3),
        f"fg search --symbols --indexed-current failed ({cli_sym.returncode}): {cli_sym.stderr}",
    )
    sym_cli_json = json.loads(cli_sym.stdout)
    require(sym_cli_json["match_count"] >= 1, f"expected symbol match for LexicalIndexStore: {sym_cli_json}")

    # Serve the self-indexed FrankenGit node over HTTP and collect real raw latency samples!
    lex_terms = [
        "LexicalIndexStore",
        "FsqliteAuthorityStore",
        "RepositoryAuthorityHead",
        "GenerationAuthority",
        "StorageMaintenanceRefusal",
    ]
    sym_names = [
        "LexicalIndexStore",
        "FsqliteAuthorityStore",
        "OneNode",
        "NodeGcOptions",
        "SearchLimits",
    ]
    lex_samples_ms: list[float] = []
    sym_samples_ms: list[float] = []
    with maintained_http_server(
        fg,
        env,
        node_dir,
        REPO_SELF,
        area,
        allow_receive=False,
        allow_issues=False,
        with_maintenance=False,
    ) as (url, token):
        for i in range(SELF_LATENCY_SAMPLES):
            term = lex_terms[i % len(lex_terms)]
            t0 = time.perf_counter()
            st, body = http_post_form(
                f"{url}/api/v1/source/search-index",
                token,
                {
                    "object_format": "sha1",
                    "ref": "refs/heads/main",
                    "term_hex": term.encode("utf-8").hex(),
                    "expected_commit": commit_oid,
                },
            )
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            require(st == 200 and body["returned_hits"] >= 1, f"self HTTP lex failed: {st} {body}")
            lex_samples_ms.append(dt_ms)

            sym = sym_names[i % len(sym_names)]
            t1 = time.perf_counter()
            st_s, body_s = http_post_form(
                f"{url}/api/v1/source/search-symbols-index",
                token,
                {
                    "object_format": "sha1",
                    "ref": "refs/heads/main",
                    "name_hex": sym.encode("utf-8").hex(),
                    "match": "exact",
                    "expected_commit": commit_oid,
                },
            )
            dt_s_ms = round((time.perf_counter() - t1) * 1000.0, 3)
            require(st_s == 200 and body_s["result"]["returned_matches"] >= 1, f"self HTTP sym failed: {st_s} {body_s}")
            sym_samples_ms.append(dt_s_ms)

    lex_sorted = sorted(lex_samples_ms)
    sym_sorted = sorted(sym_samples_ms)
    return {
        "frankengit_head_tree": tree_oid,
        "import_secs": import_secs,
        "lexical_build_secs": lex_build_secs,
        "symbol_build_secs": sym_build_secs,
        "lexical_indexed_documents": lex_cli_json["indexed_documents"],
        "lexical_indexed_source_bytes": lex_cli_json["indexed_source_bytes"],
        "lexical_omitted_files": lex_cli_json.get("omitted_files", 0),
        "lexical_omitted_paths": omitted_paths,
        "symbol_indexed_files": sym_cli_json["indexed_files"],
        "symbol_indexed_declarations": sym_cli_json["indexed_declarations"],
        "symbol_omitted_files": sym_cli_json.get("omitted_files", 0),
        "http_lexical_p50_ms": percentile(lex_sorted, 50),
        "http_lexical_p99_ms": percentile(lex_sorted, 99),
        "http_lexical_raw_samples_ms": lex_samples_ms,
        "http_symbol_p50_ms": percentile(sym_sorted, 50),
        "http_symbol_p99_ms": percentile(sym_sorted, 99),
        "http_symbol_raw_samples_ms": sym_samples_ms,
        "lexical_build_stdout": lex_build.stdout.strip(),
        "symbol_build_stdout": sym_build.stdout.strip(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--git", default="git")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    env = isolated_env(work / "home")

    ac1_ac3 = run_ac1_and_ac3(args.fg, args.git, env, work)
    ac2 = run_ac2_self_index(args.fg, args.git, env, Path(args.repo_root), work)

    summary = {
        "schema": "frankengit.e2e.active_repo_index.v1",
        "ac1_and_ac3": ac1_ac3,
        "ac2_self_index": ac2,
    }
    Path(args.summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
