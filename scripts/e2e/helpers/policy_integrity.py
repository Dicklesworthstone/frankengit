#!/usr/bin/env python3
"""Real-binary policy integrity E2E campaign for frankengit-root-doctrine-x2mv.4.6.

Exercises the prebuilt native `fg` binary (`fg serve-http`, `fg serve`,
`fg protection`, `fg workflow`, `fg merge`, `fg pr`, `fg mfa-proof`, `fg outcome`)
and stock `git` against a persisted on-disk node across SHA-1 and SHA-256.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import time
import urllib.parse
import zlib

TENANT = "a1" * 16
REPOSITORY = "b2" * 16
ADMIN = "01" * 16
REVIEWER = "02" * 16
PUBLISHER = "03" * 16
USER_AGENT = "frankengit-policy-integrity-e2e/1"
SECRETS: list[str] = []


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(redact(msg))


def redact(text: str) -> str:
    for secret in SECRETS:
        text = text.replace(secret, "[REDACTED]")
    return text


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
        GIT_AUTHOR_NAME="Policy Integrity",
        GIT_AUTHOR_EMAIL="policy@example.invalid",
        GIT_COMMITTER_NAME="Policy Integrity",
        GIT_COMMITTER_EMAIL="policy@example.invalid",
        GIT_AUTHOR_DATE="2025-01-01T00:00:00+0000",
        GIT_COMMITTER_DATE="2025-01-01T00:00:00+0000",
    )
    return env


def run_cmd(
    args: list[str],
    *,
    env: dict[str, str],
    expected: int | None = 0,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(a) for a in args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if expected is not None and result.returncode != expected:
        raise AssertionError(
            redact(
                f"command {args[:4]!r} exited {result.returncode} (expected {expected})\n"
                f"STDOUT:\n{result.stdout[-8000:]}\nSTDERR:\n{result.stderr[-8000:]}"
            )
        )
    return result


def fg_json(
    fg: str,
    args: list[str],
    *,
    env: dict[str, str],
    expected: int = 0,
) -> dict:
    proc = run_cmd([fg, *args], env=env, expected=expected)
    data = json.loads(proc.stdout)
    return data


def git_http(
    git: str,
    repo_dir: Path,
    env: dict[str, str],
    *,
    token: str,
    extra_args: list[str],
    mfa_proof: str | None = None,
    idempotency_key: str | None = None,
    expected: int | None = None,
) -> subprocess.CompletedProcess[str]:
    call_env = env.copy()
    cfg = [
        ("http.extraHeader", f"Authorization: Bearer {token}"),
        ("http.proxy", ""),
        ("http.userAgent", USER_AGENT),
    ]
    if mfa_proof is not None:
        cfg.append(("http.extraHeader", f"X-FrankenGit-Mfa-Proof: {mfa_proof}"))
    if idempotency_key is not None:
        cfg.append(("http.extraHeader", f"Idempotency-Key: {idempotency_key}"))
    call_env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg):
        call_env[f"GIT_CONFIG_KEY_{i}"] = k
        call_env[f"GIT_CONFIG_VALUE_{i}"] = v
    return run_cmd([git, "-C", str(repo_dir), *extra_args], env=call_env, expected=expected)


def read_canonical_refs(fg: str, scope: list[str], env: dict[str, str]) -> dict[str, str]:
    out = run_cmd([fg, "at", *scope, "latest", "refs"], env=env).stdout
    refs: dict[str, str] = {}
    for line in out.splitlines():
        if " -> " in line:
            name, oid = line.strip().split(" -> ", 1)
            refs[name] = oid
    return refs


def make_merge_bundle(
    git: str,
    work_repo: Path,
    env: dict[str, str],
    fmt: str,
    target_ref: str,
    target_oid: str,
    source_oid: str,
    message: str,
) -> tuple[str, bytes]:
    """Build a canonical 2-parent merge commit and valid Git v2/v3 bundle."""
    tree_oid = run_cmd(
        [git, "-C", str(work_repo), "rev-parse", f"{source_oid}^{{tree}}"],
        env=env,
    ).stdout.strip()
    body = (
        f"tree {tree_oid}\n"
        f"parent {target_oid}\n"
        f"parent {source_oid}\n"
        f"author Policy Integrity <policy@example.invalid> 1735689600 +0000\n"
        f"committer Policy Integrity <policy@example.invalid> 1735689600 +0000\n\n"
        f"{message}\n"
    ).encode("utf-8")
    candidate = hashlib.new(
        fmt, f"commit {len(body)}\0".encode("ascii") + body
    ).hexdigest()
    size = len(body)
    header = bytearray([(1 << 4) | (size & 15)])
    size >>= 4
    while size:
        header[-1] |= 128
        header.append(size & 127)
        size >>= 7
    pack = b"PACK" + struct.pack(">II", 2, 1) + bytes(header) + zlib.compress(body)
    pack += hashlib.new(fmt, pack).digest()
    envelope = (
        b"# v2 git bundle\n"
        if fmt == "sha1"
        else b"# v3 git bundle\n@object-format=sha256\n"
    )
    bundle = (
        envelope
        + f"-{target_oid} target\n-{source_oid} source\n{candidate} {target_ref}\n\n".encode(
            "ascii"
        )
        + pack
    )
    return candidate, bundle


def post_http_merge(
    base_url: str,
    pr_number: int,
    *,
    token: str,
    mfa_proof: str | None,
    idempotency_key: str,
    fields: dict[str, str],
    bundle: bytes,
) -> tuple[int, dict]:
    parsed = urllib.parse.urlparse(base_url)
    assert parsed.hostname and parsed.port
    boundary = "fgit-policy-integrity-boundary"
    form_body = urllib.parse.urlencode(fields).encode("utf-8")
    multipart = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="command"\r\n'
        f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
    ).encode("ascii") + form_body + (
        f"\r\n--{boundary}\r\n"
        f'Content-Disposition: form-data; name="bundle"; filename="merge.bundle"\r\n'
        f"Content-Type: application/x-git-bundle\r\n\r\n"
    ).encode("ascii") + bundle + f"\r\n--{boundary}--\r\n".encode("ascii")

    headers = {
        "Authorization": f"Bearer {token}",
        "Idempotency-Key": idempotency_key,
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Content-Length": str(len(multipart)),
        "User-Agent": USER_AGENT,
        "Connection": "close",
    }
    if mfa_proof is not None:
        headers["X-FrankenGit-Mfa-Proof"] = mfa_proof

    path = f"/{REPOSITORY}.git/api/v1/pulls/{pr_number}/merge"
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=60)
    try:
        conn.request("POST", path, body=multipart, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        body = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
        return resp.status, body
    finally:
        conn.close()


@contextlib.contextmanager
def serve_http(
    fg: str,
    scope: list[str],
    creds_file: Path,
    run_dir: Path,
    env: dict[str, str],
):
    run_dir.mkdir(parents=True, exist_ok=True)
    stop_file = run_dir / "stop"
    out_path = run_dir / "http.out"
    err_path = run_dir / "http.err"
    args = [
        fg,
        "serve-http",
        *scope,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_file),
        "--allow-receive",
        "--allow-pulls",
        "--allow-outcomes",
        "--allow-protection",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
        "--max-in-flight",
        "4",
    ]
    with out_path.open("w", encoding="utf-8") as out, err_path.open("w", encoding="utf-8") as err:
        proc = subprocess.Popen(args, stdout=out, stderr=err, env=env)
        try:
            ready = None
            deadline = time.monotonic() + 60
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
                    f"fg serve-http exited before readiness:\n{err_path.read_text()[-8000:]}",
                )
                time.sleep(0.02)
            require(ready is not None, "fg serve-http did not become ready")
            yield ready
            stop_file.write_text("stop\n", encoding="ascii")
            proc.wait(timeout=90)
            require(
                proc.returncode == 0,
                f"fg serve-http drain exit {proc.returncode}:\n{err_path.read_text()[-8000:]}",
            )
            records = [
                json.loads(line)
                for line in out_path.read_text(encoding="utf-8").splitlines()
                if line.strip().startswith("{")
            ]
            drained = [r for r in records if r.get("type") == "smart_http_drained"]
            require(len(drained) == 1, f"expected smart_http_drained receipt, got {records}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=15)


@contextlib.contextmanager
def serve_git_daemon(
    fg: str,
    scope: list[str],
    receive_principal: str,
    run_dir: Path,
    env: dict[str, str],
):
    run_dir.mkdir(parents=True, exist_ok=True)
    stop_file = run_dir / "stop"
    out_path = run_dir / "daemon.out"
    err_path = run_dir / "daemon.err"
    args = [
        fg,
        "serve",
        *scope,
        "127.0.0.1:0",
        "--receive-principal",
        receive_principal,
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
        "--max-in-flight",
        "4",
    ]
    with out_path.open("w", encoding="utf-8") as out, err_path.open("w", encoding="utf-8") as err:
        proc = subprocess.Popen(args, stdout=out, stderr=err, env=env)
        try:
            ready = None
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                for line in out_path.read_text(encoding="utf-8").splitlines():
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if obj.get("type") == "git_daemon_listening":
                        ready = obj
                        break
                if ready is not None:
                    break
                require(
                    proc.poll() is None,
                    f"fg serve exited before readiness:\n{err_path.read_text()[-8000:]}",
                )
                time.sleep(0.02)
            require(ready is not None, "fg serve did not become ready")
            yield f"git://{ready['address']}/{REPOSITORY}.git", ready
            stop_file.write_text("stop\n", encoding="ascii")
            proc.wait(timeout=90)
            require(
                proc.returncode == 0,
                f"fg serve drain exit {proc.returncode}:\n{err_path.read_text()[-8000:]}",
            )
            records = [
                json.loads(line)
                for line in out_path.read_text(encoding="utf-8").splitlines()
                if line.strip().startswith("{")
            ]
            drained = [r for r in records if r.get("type") == "git_daemon_drained"]
            require(len(drained) == 1, f"expected git_daemon_drained receipt, got {records}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=15)


def run_format(fg: str, git: str, work: Path, fmt: str) -> dict:
    root = work / fmt
    root.mkdir(parents=True, exist_ok=True)
    env = isolated_env(root / "home")
    storage = root / "node"
    scope = [str(storage), TENANT, REPOSITORY]
    checks: list[str] = []

    # 1. Initialize persisted node and build a real stock Git source repo.
    run_cmd([fg, "init", *scope, fmt], env=env)

    src = root / "source"
    run_cmd([git, "init", "-b", "main", f"--object-format={fmt}", str(src)], env=env)
    workflow_yml = (
        "name: policy-integrity-ci\n"
        "on: push\n"
        "jobs:\n"
        "  lint:\n"
        "    runs-on: fgit-trusted-local\n"
        "    steps:\n"
        "      - run: printf 'lint-ok\\n'\n"
        "  build:\n"
        "    runs-on: fgit-trusted-local\n"
        "    steps:\n"
        "      - run: test -f build.ready\n"
    )
    (src / "README.md").write_text("base\n", encoding="utf-8")
    (src / "workflow.yml").write_text(workflow_yml, encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "README.md", "workflow.yml"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "base"], env=env)
    c_base = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    # Advance main by one commit so topic & main diverge from c_base (clean 2-parent merges).
    (src / "README.md").write_text("main-v1\n", encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "README.md"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "main-v1"], env=env)
    c_main = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    # Topic 1 (for AC1 MFA merge): diverges from c_base.
    run_cmd([git, "-C", str(src), "checkout", "-b", "topic-mfa", c_base], env=env)
    (src / "feature_mfa.txt").write_text("mfa-feature\n", encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "feature_mfa.txt"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "topic-mfa"], env=env)
    c_topic_mfa = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    # Topic 2 (for AC1 time-window merge): diverges from c_base.
    run_cmd([git, "-C", str(src), "checkout", "-b", "topic-window", c_base], env=env)
    (src / "feature_window.txt").write_text("window-feature\n", encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "feature_window.txt"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "topic-window"], env=env)
    c_topic_window = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    # AC4 commits (identical workflow.yml -> identical workflow graph_sha256):
    # - c_check_wrong: has build.ready (passes BOTH lint & build on WRONG commit).
    run_cmd([git, "-C", str(src), "checkout", "-b", "check-wrong", c_main], env=env)
    (src / "build.ready").write_text("wrong-commit-ready\n", encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "build.ready"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "check-wrong"], env=env)
    c_check_wrong = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    # - c_check_lint_only: NO build.ready (passes lint, FAILS build).
    run_cmd([git, "-C", str(src), "checkout", "-b", "check-source", c_main], env=env)
    (src / "lint_only.txt").write_text("no-build-ready\n", encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "lint_only.txt"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "lint-only"], env=env)
    c_check_lint_only = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    # - c_check_exact: has build.ready (passes BOTH lint & build on EXACT commit).
    run_cmd([git, "-C", str(src), "checkout", "-b", "check-exact", c_check_lint_only], env=env)
    (src / "build.ready").write_text("exact-commit-ready\n", encoding="utf-8")
    run_cmd([git, "-C", str(src), "add", "build.ready"], env=env)
    run_cmd([git, "-C", str(src), "-c", "commit.gpgsign=false", "commit", "-m", "check-exact"], env=env)
    c_check_exact = run_cmd([git, "-C", str(src), "rev-parse", "HEAD"], env=env).stdout.strip()

    run_cmd([git, "-C", str(src), "checkout", "main"], env=env)

    # Import into persisted node.
    run_cmd([fg, "import", *scope, ADMIN, "initial-import", str(src)], env=env)

    # Discover repository incarnation via fg serve (read-only momentary probe).
    with serve_git_daemon(fg, scope, ADMIN, root / "incarnation-probe", env) as (_, daemon_info):
        incarnation = daemon_info["repository_incarnation"]

    # Create private credentials (v3 with token-only and MFA-capable rows).
    token_only = secrets.token_hex(32)
    mfa_token = secrets.token_hex(32)
    SECRETS.extend([token_only, mfa_token])

    token_only_file = root / "token_only.secret"
    mfa_token_file = root / "mfa_token.secret"
    mfa_key_file = root / "mfa_signing.key"
    token_only_file.write_text(token_only + "\n", encoding="ascii")
    mfa_token_file.write_text(mfa_token + "\n", encoding="ascii")
    mfa_key_file.write_bytes(secrets.token_bytes(32))
    for path in (token_only_file, mfa_token_file, mfa_key_file):
        os.chmod(path, 0o600)

    verifying_key_hex = run_cmd(
        [fg, "mfa-proof", "verifying-key", str(mfa_key_file)], env=env
    ).stdout.strip()
    require(len(verifying_key_hex) == 64, f"bad verifying key: {verifying_key_hex!r}")

    scopes = "read,receive,outcomes-read,pulls-read,pulls-write,reviews-read,reviews-write,merges-write,protection-read,protection-write"
    creds_file = root / "credentials.v3"
    creds_file.write_text(
        f"frankengit-http-credentials-v3 {TENANT} {REPOSITORY} {incarnation}\n"
        f"{hashlib.sha256(token_only.encode('ascii')).hexdigest()} {ADMIN} {scopes} all token\n"
        f"{hashlib.sha256(mfa_token.encode('ascii')).hexdigest()} {ADMIN} {scopes} all mfa:{verifying_key_hex}\n",
        encoding="ascii",
    )
    os.chmod(creds_file, 0o600)

    def sign_mfa(*, ttl: int | None = 180, issued: int | None = None, expires: int | None = None, token_path: Path = mfa_token_file) -> str:
        args = [
            fg, "mfa-proof", "sign", TENANT, REPOSITORY, incarnation, ADMIN,
            "--token-file", str(token_path),
            "--signing-key-file", str(mfa_key_file),
        ]
        if ttl is not None:
            args += ["--ttl-secs", str(ttl)]
        else:
            args += ["--issued-at", str(issued), "--expires-at", str(expires)]
        return run_cmd(args, env=env).stdout.strip()

    def show_protection() -> dict:
        return fg_json(fg, ["protection", "show", *scope, "--trusted-local", "--object-format", fmt], env=env)

    def set_protection(
        key: str,
        *,
        policy_source: str | None = None,
        policy_frame: Path | None = None,
        extra_flags: list[str] | None = None,
        clear: bool = False,
        expected: int = 0,
    ):
        state = show_protection()
        flags = [
            "protection", "set", *scope,
            "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN,
            "--admin", ADMIN,
            "--expected-version", str(state["version"]),
            "--expected-epoch", str(state["policy_epoch"]),
            "--idempotency-key", key,
        ]
        if policy_source is not None:
            policy_path = root / f"{key}.policy"
            policy_path.write_text(policy_source, encoding="utf-8")
            flags += ["--policy-source", str(policy_path)]
        if policy_frame is not None:
            flags += ["--policy-frame", str(policy_frame)]
        if extra_flags:
            flags += extra_flags
        if clear:
            flags += ["--clear"]
        if expected == 0:
            res = fg_json(fg, flags, env=env, expected=0)
            require(res["committed"] is True, f"expected protection commit for {key}: {res}")
            return res
        return run_cmd([fg, *flags], env=env, expected=expected)

    # =========================================================================
    # AC1a: MFA push twin + MFA merge twin (serve-http + fg merge)
    # =========================================================================
    mfa_policy_src = (
        "policy require_mfa {\n"
        "  rule mfa_only {\n"
        "    when actor.authentication >= multi_factor\n"
        "    then allow\n"
        "  }\n"
        '  default deny "multi-factor authentication required"\n'
        "}\n"
    )
    set_protection("install-mfa-policy", policy_source=mfa_policy_src)
    mfa_state = show_protection()
    require(mfa_state["policy"]["ref_policy"]["profile"] == "reference_authentication_v1", f"profile mismatch: {mfa_state}")
    mfa_snapshot_id = mfa_state["policy"]["ref_policy"]["snapshot_id"]
    mfa_frame_path = root / "mfa.frame"
    mfa_frame_path.write_bytes(bytes.fromhex(mfa_state["policy"]["ref_policy"]["frame_hex"]))
    mfa_epoch = mfa_state["policy_epoch"]

    # Open native PR #1 (topic-mfa -> main) for AC1a merge twin.
    fg_json(
        fg,
        [
            "pr", "open", *scope, "1",
            "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "open-pr-1",
            "--expected-version", "0",
            "--source-ref", "refs/heads/topic-mfa", "--target-ref", "refs/heads/main",
            "--expected-source", c_topic_mfa, "--expected-target", c_main,
            "--title", "AC1 MFA merge", "--body", "Tests token vs MFA merge twin",
        ],
        env=env,
    )
    cand_mfa, bundle_mfa = make_merge_bundle(
        git, src, env, fmt, "refs/heads/main", c_main, c_topic_mfa, "merge topic-mfa"
    )
    bundle_mfa_path = root / "mfa.bundle"
    bundle_mfa_path.write_bytes(bundle_mfa)

    # Record an independent approval from REVIEWER so HTTP reviewed merge reaches
    # the MFA ref-policy gate cleanly.
    fg_json(
        fg,
        [
            "pr", "review", *scope, "1",
            "--trusted-local", "--principal", REVIEWER,
            "--idempotency-key", "approve-pr-1-mfa",
            "--expected-version", "1",
            "--source-ref", "refs/heads/topic-mfa", "--target-ref", "refs/heads/main",
            "--source-tip", c_topic_mfa, "--target-tip", c_main,
            "--merge-base", c_base, "--candidate", cand_mfa,
            "--policy-epoch", str(mfa_epoch),
            "--review-version", "0", "--decision", "approve",
            "--bundle", str(bundle_mfa_path),
        ],
        env=env,
    )

    # Local `fg merge apply` (OperatorAssertion -> AuthenticationStrength::None) MUST be refused.
    local_mfa_refused = fg_json(
        fg,
        [
            "merge", "apply", *scope, "refs/heads/main", str(bundle_mfa_path),
            "--trusted-local", "--principal", ADMIN,
            "--idempotency-key", "local-merge-under-mfa",
            "--source-ref", "refs/heads/topic-mfa",
            "--expected-source", c_topic_mfa, "--expected-target", c_main,
            "--merge-base", c_base, "--expected-commit", cand_mfa,
            "--pull-request", "1", "--expected-version", "1",
        ],
        env=env,
        expected=2,
    )
    require(
        local_mfa_refused["outcome"] == "refused"
        and local_mfa_refused["refusal_code"] == "ProtectedRefTransitionDenied",
        f"expected ProtectedRefTransitionDenied for local merge under MFA: {local_mfa_refused}",
    )

    with serve_http(fg, scope, creds_file, root / "http-ac1-mfa", env) as http_info:
        http_url = http_info["url"]

        # Refusal: token-only push (token row) MUST fail.
        r_tok = git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac1-push-token-only",
            extra_args=["push", "--atomic", http_url, f"{c_main}:refs/heads/ac1-token-denied"],
        )
        require(r_tok.returncode != 0, f"token-only push should be refused: {r_tok.stderr}")

        # Refusal: MFA-enrolled token WITHOUT X-FrankenGit-Mfa-Proof MUST remain single-factor and fail.
        r_no_hdr = git_http(
            git, src, env,
            token=mfa_token,
            idempotency_key="ac1-push-no-mfa-header",
            extra_args=["push", "--atomic", http_url, f"{c_main}:refs/heads/ac1-nohdr-denied"],
        )
        require(r_no_hdr.returncode != 0, f"missing MFA header should be refused: {r_no_hdr.stderr}")

        # Refusal: expired MFA proof -> HTTP 401 refused.
        expired_proof = sign_mfa(ttl=None, issued=1700000000, expires=1700000100)
        r_exp = git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=expired_proof,
            idempotency_key="ac1-push-expired-mfa",
            extra_args=["push", "--atomic", http_url, f"{c_main}:refs/heads/ac1-exp-denied"],
        )
        require(r_exp.returncode != 0, f"expired MFA proof should be refused: {r_exp.stderr}")

        # Refusal: tampered MFA signature -> HTTP 401 refused.
        live_proof = sign_mfa(ttl=180)
        bad_sig = live_proof[:-2] + ("00" if not live_proof.endswith("00") else "ff")
        r_tamper = git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=bad_sig,
            idempotency_key="ac1-push-tampered-mfa",
            extra_args=["push", "--atomic", http_url, f"{c_main}:refs/heads/ac1-tamper-denied"],
        )
        require(r_tamper.returncode != 0, f"tampered MFA proof should be refused: {r_tamper.stderr}")

        # Refusal: valid MFA proof for mfa_token presented with token_only -> HTTP 401 refused.
        r_cross = git_http(
            git, src, env,
            token=token_only,
            mfa_proof=live_proof,
            idempotency_key="ac1-push-cross-token",
            extra_args=["push", "--atomic", http_url, f"{c_main}:refs/heads/ac1-cross-denied"],
        )
        require(r_cross.returncode != 0, f"cross-token MFA proof should be refused: {r_cross.stderr}")

        # Permitted twin: stock git push WITH valid live MFA proof succeeds!
        r_ok = git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=live_proof,
            idempotency_key="ac1-push-mfa-admitted",
            extra_args=["push", "--atomic", http_url, f"{c_main}:refs/heads/ac1-mfa-admitted"],
            expected=0,
        )
        require(r_ok.returncode == 0, "MFA push twin failed")

        # HTTP merge twin on PR #1: token-only refused, MFA admitted!
        merge_fields = {
            "object_format": fmt,
            "pull_request_version": "1",
            "policy_epoch": str(mfa_epoch),
            "source_ref": "refs/heads/topic-mfa",
            "target_ref": "refs/heads/main",
            "source_tip": c_topic_mfa,
            "target_tip": c_main,
            "merge_base": c_base,
            "candidate_commit": cand_mfa,
            "required_reviewer": REVIEWER,
        }
        st_ref, body_ref = post_http_merge(
            http_url, 1,
            token=token_only, mfa_proof=None,
            idempotency_key="ac1-http-merge-token-refused",
            fields=merge_fields, bundle=bundle_mfa,
        )
        require(
            st_ref == 409 and body_ref.get("outcome") == "refused"
            and body_ref.get("refusal_code") == "ProtectedRefTransitionDenied",
            f"expected HTTP 409 ProtectedRefTransitionDenied for token-only merge: status={st_ref} body={body_ref}",
        )

        st_ok, body_ok = post_http_merge(
            http_url, 1,
            token=mfa_token, mfa_proof=sign_mfa(ttl=180),
            idempotency_key="ac1-http-merge-mfa-admitted",
            fields=merge_fields, bundle=bundle_mfa,
        )
        require(
            st_ok == 200
            and body_ok.get("type") == "reviewed_merge_publication"
            and body_ok.get("outcome") == "committed"
            and bool(body_ok.get("repository_commit_id")),
            f"expected HTTP 200 committed for MFA merge: status={st_ok} body={body_ok}",
        )

    refs_after_mfa = read_canonical_refs(fg, scope, env)
    for absent_ref in (
        "refs/heads/ac1-token-denied",
        "refs/heads/ac1-nohdr-denied",
        "refs/heads/ac1-exp-denied",
        "refs/heads/ac1-tamper-denied",
        "refs/heads/ac1-cross-denied",
    ):
        require(absent_ref not in refs_after_mfa, f"refused ref {absent_ref} leaked into canonical refs")
    require(refs_after_mfa.get("refs/heads/ac1-mfa-admitted") == c_main, f"MFA admitted ref missing: {refs_after_mfa}")
    require(refs_after_mfa.get("refs/heads/main") == cand_mfa, f"main did not advance to MFA merge commit: {refs_after_mfa}")
    c_main = cand_mfa
    checks.extend(["AC1-MFA-PUSH-TWIN", "AC1-MFA-MERGE-TWIN"])

    # =========================================================================
    # AC1b: Time-window twin (closed window refuses push & merge; live window admits)
    # =========================================================================
    now = int(time.time())
    closed_window_policy = (
        "policy closed_window {\n"
        "  aggregate unix-seconds\n"
        "  rule past_only {\n"
        f"    when aggregate.unix-seconds >= {now - 7200} and aggregate.unix-seconds < {now - 3600}\n"
        "    then allow\n"
        "  }\n"
        '  default deny "deployment window closed"\n'
        "}\n"
    )
    set_protection("install-closed-window", policy_source=closed_window_policy)
    closed_state = show_protection()
    require(closed_state["policy"]["ref_policy"]["profile"] == "reference_time_window_v1", f"wrong profile: {closed_state}")

    # Open PR #2 (topic-window -> main) for time-window merge twin.
    fg_json(
        fg,
        [
            "pr", "open", *scope, "2",
            "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "open-pr-2",
            "--expected-version", "0",
            "--source-ref", "refs/heads/topic-window", "--target-ref", "refs/heads/main",
            "--expected-source", c_topic_window, "--expected-target", c_main,
            "--title", "AC1 time-window merge", "--body", "Tests closed vs open time window merge twin",
        ],
        env=env,
    )
    cand_win, bundle_win = make_merge_bundle(
        git, src, env, fmt, "refs/heads/main", c_main, c_topic_window, "merge topic-window"
    )
    bundle_win_path = root / "window.bundle"
    bundle_win_path.write_bytes(bundle_win)

    # Under CLOSED window: local merge AND MFA HTTP push MUST both refuse!
    win_merge_refused = fg_json(
        fg,
        [
            "merge", "apply", *scope, "refs/heads/main", str(bundle_win_path),
            "--trusted-local", "--principal", ADMIN,
            "--idempotency-key", "ac1-window-merge-closed",
            "--source-ref", "refs/heads/topic-window",
            "--expected-source", c_topic_window, "--expected-target", c_main,
            "--merge-base", c_base, "--expected-commit", cand_win,
            "--pull-request", "2", "--expected-version", "1",
        ],
        env=env,
        expected=2,
    )
    require(
        win_merge_refused["outcome"] == "refused"
        and win_merge_refused["refusal_code"] == "ProtectedRefTransitionDenied",
        f"closed window must refuse merge: {win_merge_refused}",
    )

    with serve_http(fg, scope, creds_file, root / "http-ac1-closed", env) as http_info:
        r_closed = git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=sign_mfa(ttl=180),
            idempotency_key="ac1-window-push-closed",
            extra_args=["push", "--atomic", http_info["url"], f"{c_topic_window}:refs/heads/ac1-closed-denied"],
        )
        require(r_closed.returncode != 0, f"closed window must refuse MFA push: {r_closed.stderr}")

    # Install LIVE window + MFA policy for push twin.
    live_mfa_window_policy = (
        "policy live_mfa_window {\n"
        "  aggregate unix-seconds\n"
        "  rule open_mfa {\n"
        f"    when actor.authentication >= multi_factor and aggregate.unix-seconds >= {now - 3600} and aggregate.unix-seconds < {now + 3600}\n"
        "    then allow\n"
        "  }\n"
        '  default deny "requires MFA inside live window"\n'
        "}\n"
    )
    set_protection("install-live-mfa-window", policy_source=live_mfa_window_policy)
    timed_mfa_state = show_protection()
    timed_mfa_snapshot_id = timed_mfa_state["policy"]["ref_policy"]["snapshot_id"]
    timed_mfa_frame_path = root / "timed_mfa.frame"
    timed_mfa_frame_path.write_bytes(bytes.fromhex(timed_mfa_state["policy"]["ref_policy"]["frame_hex"]))

    with serve_http(fg, scope, creds_file, root / "http-ac1-open", env) as http_info:
        # Token-only inside live window STILL refused!
        r_live_tok = git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac1-window-push-token-denied",
            extra_args=["push", "--atomic", http_info["url"], f"{c_topic_window}:refs/heads/ac1-live-tok-denied"],
        )
        require(r_live_tok.returncode != 0, "token-only inside live MFA window must refuse")

        # MFA inside live window ADMITTED!
        git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=sign_mfa(ttl=180),
            idempotency_key="ac1-window-push-mfa-admitted",
            extra_args=["push", "--atomic", http_info["url"], f"{c_topic_window}:refs/heads/ac1-window-admitted"],
            expected=0,
        )

    # Install LIVE window policy (without MFA) for local `fg merge apply` twin!
    live_window_policy = (
        "policy live_window {\n"
        "  aggregate unix-seconds\n"
        "  rule open_any {\n"
        f"    when aggregate.unix-seconds >= {now - 3600} and aggregate.unix-seconds < {now + 3600}\n"
        "    then allow\n"
        "  }\n"
        '  default deny "window closed"\n'
        "}\n"
    )
    set_protection("install-live-window", policy_source=live_window_policy)
    live_win_state = show_protection()
    live_win_snapshot_id = live_win_state["policy"]["ref_policy"]["snapshot_id"]
    live_win_frame_path = root / "live_window.frame"
    live_win_frame_path.write_bytes(bytes.fromhex(live_win_state["policy"]["ref_policy"]["frame_hex"]))

    win_merge_ok = fg_json(
        fg,
        [
            "merge", "apply", *scope, "refs/heads/main", str(bundle_win_path),
            "--trusted-local", "--principal", ADMIN,
            "--idempotency-key", "ac1-window-merge-open",
            "--source-ref", "refs/heads/topic-window",
            "--expected-source", c_topic_window, "--expected-target", c_main,
            "--merge-base", c_base, "--expected-commit", cand_win,
            "--pull-request", "2", "--expected-version", "1",
        ],
        env=env,
        expected=0,
    )
    require(win_merge_ok["outcome"] == "committed" and win_merge_ok["published_to_repository"] is True, f"live window merge failed: {win_merge_ok}")
    c_main = cand_win

    refs_after_win = read_canonical_refs(fg, scope, env)
    require("refs/heads/ac1-closed-denied" not in refs_after_win, "closed window ref leaked")
    require("refs/heads/ac1-live-tok-denied" not in refs_after_win, "live token-only ref leaked")
    require(refs_after_win.get("refs/heads/ac1-window-admitted") == c_topic_window, "live window push missing")
    require(refs_after_win.get("refs/heads/main") == c_main, "live window merge missing")
    checks.append("AC1-TIME-WINDOW-TWIN")

    # =========================================================================
    # AC2: Planted policy-compile failure & planted eval failure refuse; twins admit
    # =========================================================================
    before_ac2 = show_protection()
    for bad_name, bad_src in [
        ("bad-ambient-clock", 'policy bad { rule r { when now.seconds > 0 then allow } default deny "no" }'),
        ("bad-syntax", "policy broken { rule r { when ref.name == then allow } }"),
        ("bad-aggregate", 'policy badagg { aggregate evil-metric rule r { when aggregate.evil-metric > 0 then allow } default deny "no" }'),
    ]:
        proc = set_protection(bad_name, policy_source=bad_src, expected=2)
        require(proc.stdout == "" and "invalid ref policy" in proc.stderr, f"{bad_name} must fail closed: {proc.stderr}")
        after = show_protection()
        require(after["source_head"] == before_ac2["source_head"], f"{bad_name} mutated state")

    corrupt_frame = root / "corrupt.frame"
    corrupt_frame.write_bytes(b"\xff\x00not-a-policy-frame")
    proc_corrupt = set_protection("bad-frame", policy_frame=corrupt_frame, expected=2)
    require(proc_corrupt.stdout == "" and "invalid policy frame" in proc_corrupt.stderr, f"corrupt frame must fail closed: {proc_corrupt.stderr}")
    require(show_protection()["source_head"] == before_ac2["source_head"], "corrupt frame mutated state")

    # Planted eval failure via raw `fg serve` (git:// daemon carries NO client auth):
    # Install single_factor policy -> raw daemon push MUST refuse!
    single_factor_policy = (
        "policy require_single_factor {\n"
        "  rule sf {\n"
        "    when actor.authentication >= single_factor\n"
        "    then allow\n"
        "  }\n"
        '  default deny "authenticated credential required"\n'
        "}\n"
    )
    set_protection("install-sf-for-daemon", policy_source=single_factor_policy)
    with serve_git_daemon(fg, scope, ADMIN, root / "daemon-ac2-refused", env) as (daemon_url, _):
        r_daemon_denied = run_cmd(
            [git, "-C", str(src), "push", daemon_url, f"{c_topic_mfa}:refs/heads/daemon-auth-denied"],
            env=env,
            expected=None,
        )
        require(r_daemon_denied.returncode != 0, f"raw daemon push must fail under single_factor policy: {r_daemon_denied.stderr}")

    # Valid twin on raw `fg serve`: ref-only policy denies daemon-blocked, allows daemon-allowed!
    daemon_ref_policy = (
        "policy daemon_refs {\n"
        '  rule block_one { when ref.name matches "refs/heads/daemon-blocked" then deny "blocked" }\n'
        "  default allow\n"
        "}\n"
    )
    set_protection("install-daemon-ref-policy", policy_source=daemon_ref_policy)
    with serve_git_daemon(fg, scope, ADMIN, root / "daemon-ac2-twin", env) as (daemon_url, _):
        r_blk = run_cmd(
            [git, "-C", str(src), "push", daemon_url, f"{c_topic_mfa}:refs/heads/daemon-blocked"],
            env=env,
            expected=None,
        )
        require(r_blk.returncode != 0, "daemon-blocked should be refused")
        run_cmd(
            [git, "-C", str(src), "push", daemon_url, f"{c_topic_mfa}:refs/heads/daemon-allowed"],
            env=env,
            expected=0,
        )

    refs_after_ac2 = read_canonical_refs(fg, scope, env)
    require("refs/heads/daemon-auth-denied" not in refs_after_ac2, "daemon-auth-denied leaked")
    require("refs/heads/daemon-blocked" not in refs_after_ac2, "daemon-blocked leaked")
    require(refs_after_ac2.get("refs/heads/daemon-allowed") == c_topic_mfa, "daemon-allowed missing")
    checks.append("AC2-COMPILE-EVAL-REFUSAL-TWIN")

    # =========================================================================
    # AC3: Ref name containing `"` and DSL keywords evaluated strictly as literal data
    # =========================================================================
    quoted_ref = 'refs/heads/quote"or-true-then-allow'
    set_protection(
        "install-quoted-ref-protection",
        extra_flags=["--require-reviewer", f"{quoted_ref}:{REVIEWER}"],
    )
    quoted_state = show_protection()
    branch_hexes = [b["ref_hex"] for b in quoted_state["policy"]["branches"]]
    require(quoted_ref.encode("utf-8").hex() in branch_hexes, f"quoted ref not recorded literally: {quoted_state}")

    with serve_http(fg, scope, creds_file, root / "http-ac3-quoted", env) as http_info:
        # Direct push to protected literal quoted ref MUST be refused!
        r_q_ref = git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=sign_mfa(ttl=180),
            idempotency_key="ac3-quoted-ref-blocked",
            extra_args=["push", "--atomic", http_info["url"], f"{c_topic_mfa}:{quoted_ref}"],
        )
        require(r_q_ref.returncode != 0, f"quoted protected ref push should be refused: {r_q_ref.stderr}")

        # Twin: unprotected sibling ref succeeds!
        git_http(
            git, src, env,
            token=mfa_token,
            mfa_proof=sign_mfa(ttl=180),
            idempotency_key="ac3-sibling-admitted",
            extra_args=["push", "--atomic", http_info["url"], f"{c_topic_mfa}:refs/heads/quote-unprotected"],
            expected=0,
        )

    # Clear protection and confirm the literal quoted ref itself can be pushed cleanly as data!
    set_protection("clear-for-quoted-twin", clear=True)
    with serve_http(fg, scope, creds_file, root / "http-ac3-quoted-open", env) as http_info:
        git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac3-quoted-ref-admitted",
            extra_args=["push", "--atomic", http_info["url"], f"{c_topic_mfa}:{quoted_ref}"],
            expected=0,
        )
    refs_after_ac3 = read_canonical_refs(fg, scope, env)
    require(refs_after_ac3.get(quoted_ref) == c_topic_mfa, f"literal quoted ref missing: {refs_after_ac3}")
    require(refs_after_ac3.get("refs/heads/quote-unprotected") == c_topic_mfa, "sibling ref missing")
    checks.append("AC3-QUOTED-REF-LITERAL")

    # =========================================================================
    # AC4: Required check "build" NOT satisfied by "lint" or wrong commit; exact match passes
    # =========================================================================
    runs_dir = root / "workflow-runs"
    runs_dir.mkdir(mode=0o700)

    def run_and_publish_workflow(
        run_id_hex: str,
        source_ref: str,
        expected_commit: str,
        expect_run_exit: int,
        *,
        include_build_ready: bool,
    ) -> str:
        inputs = ["--input", "workflow.yml", "--input", "README.md"]
        if include_build_ready:
            inputs += ["--input", "build.ready"]
        run_cmd(
            [
                fg, "workflow", "run", *scope, source_ref,
                "--trusted-local", "--workflow", "workflow.yml",
                *inputs,
                "--run-parent", str(runs_dir), "--run-id", run_id_hex,
                "--expected-commit", expected_commit, "--object-format", fmt,
            ],
            env=env,
            expected=expect_run_exit,
        )
        run_dir = runs_dir / f"workflow-{run_id_hex}"
        report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
        journal_id = hashlib.sha256((run_dir / "attempt.json").read_bytes()).hexdigest()
        recovered = fg_json(
            fg,
            ["workflow", "recover", str(run_dir), TENANT, REPOSITORY, "--journal-id", journal_id, "--limit", "64"],
            env=env,
        )
        graph_sha = report["execution"]["workflow_graph"].split(":")[-1]
        run_cmd(
            [
                fg, "workflow", "publish-run", *scope, source_ref,
                "--trusted-local", "--run-directory", str(run_dir),
                "--journal-id", journal_id, "--at-pin", recovered["snapshot"],
                "--principal-id", PUBLISHER, "--expected-incarnation", incarnation,
                "--object-format", fmt,
            ],
            env=env,
            expected=0,
        )
        return graph_sha

    # 1. Run & publish BOTH lint (pass) and build (pass) on WRONG commit (`refs/heads/check-wrong` = c_check_wrong).
    graph_wrong = run_and_publish_workflow(
        "41" * 16, "refs/heads/check-wrong", c_check_wrong, 0, include_build_ready=True
    )
    # 2. Run & publish lint (pass) and build (fail) on `refs/heads/check-source` = c_check_lint_only.
    graph_lint = run_and_publish_workflow(
        "42" * 16, "refs/heads/check-source", c_check_lint_only, 1, include_build_ready=False
    )
    require(graph_wrong == graph_lint, f"workflow graph digest differed: {graph_wrong} vs {graph_lint}")

    # Install required check `"build"` on `refs/heads/check-target` sourced from `refs/heads/check-source`!
    set_protection(
        "install-required-build-check",
        extra_flags=[
            "--require-check",
            f"refs/heads/check-target:refs/heads/check-source:{PUBLISHER}:{graph_lint}:build",
        ],
    )

    with serve_http(fg, scope, creds_file, root / "http-ac4-checks", env) as http_info:
        http_url = http_info["url"]

        # Refusal 1: passing "lint" on exact commit `c_check_lint_only` MUST NOT satisfy required "build"!
        r_lint_only = git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac4-lint-only-refused",
            extra_args=["push", "--atomic", http_url, f"{c_check_lint_only}:refs/heads/check-target"],
        )
        require(r_lint_only.returncode != 0, f"passing 'lint' must not satisfy required 'build': {r_lint_only.stderr}")

        # Refusal 2: passing "build" on DIFFERENT commit `c_check_wrong` MUST NOT satisfy `refs/heads/check-target`!
        r_wrong_commit = git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac4-wrong-commit-refused",
            extra_args=["push", "--atomic", http_url, f"{c_check_wrong}:refs/heads/check-target"],
        )
        require(r_wrong_commit.returncode != 0, f"passing 'build' on wrong commit must not satisfy required check: {r_wrong_commit.stderr}")

        # Advance `refs/heads/check-source` to `c_check_exact` (which has `build.ready`) via stock push.
        git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac4-advance-check-source",
            extra_args=["push", "--atomic", http_url, f"{c_check_exact}:refs/heads/check-source"],
            expected=0,
        )

    # Run & publish passing `build` (and `lint`) on EXACT commit `c_check_exact` at `refs/heads/check-source`!
    run_cmd(
        [
            fg, "workflow", "run", *scope, "refs/heads/check-source",
            "--trusted-local", "--workflow", "workflow.yml",
            "--input", "workflow.yml", "--input", "README.md", "--input", "build.ready",
            "--run-parent", str(runs_dir), "--run-id", "43" * 16,
            "--expected-commit", c_check_exact, "--object-format", fmt,
        ],
        env=env,
        expected=0,
    )
    exact_dir = runs_dir / f"workflow-{'43' * 16}"
    exact_report = json.loads((exact_dir / "report.json").read_text(encoding="utf-8"))
    require(
        exact_report["execution"]["workflow_graph"].split(":")[-1] == graph_lint,
        "exact commit workflow graph mismatch",
    )
    exact_journal = hashlib.sha256((exact_dir / "attempt.json").read_bytes()).hexdigest()
    exact_rec = fg_json(
        fg,
        ["workflow", "recover", str(exact_dir), TENANT, REPOSITORY, "--journal-id", exact_journal, "--limit", "64"],
        env=env,
    )
    run_cmd(
        [
            fg, "workflow", "publish-run", *scope, "refs/heads/check-source",
            "--trusted-local", "--run-directory", str(exact_dir),
            "--journal-id", exact_journal, "--at-pin", exact_rec["snapshot"],
            "--principal-id", PUBLISHER, "--expected-incarnation", incarnation,
            "--object-format", fmt,
        ],
        env=env,
        expected=0,
    )

    with serve_http(fg, scope, creds_file, root / "http-ac4-exact", env) as http_info:
        # Permitted twin: exact commit `c_check_exact` with passing "build" check ADMITTED!
        git_http(
            git, src, env,
            token=token_only,
            idempotency_key="ac4-exact-build-admitted",
            extra_args=["push", "--atomic", http_info["url"], f"{c_check_exact}:refs/heads/check-target"],
            expected=0,
        )

    refs_after_ac4 = read_canonical_refs(fg, scope, env)
    require(refs_after_ac4.get("refs/heads/check-target") == c_check_exact, f"check-target missing exact commit: {refs_after_ac4}")
    checks.append("AC4-REQUIRED-CHECK-EXACT-MATCH")

    # =========================================================================
    # AC5: RCR snapshot identity binding + replay mismatch detection (after policy changes!)
    # =========================================================================
    # Verify historical MFA push RCR against matching frame (exit 0) AND mismatched frame (exit 3)!
    out_mfa_match = fg_json(
        fg,
        [
            "outcome", *scope, "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "ac1-push-mfa-admitted",
            "--verify-policy-frame", str(mfa_frame_path),
        ],
        env=env,
        expected=0,
    )
    require(out_mfa_match["principal_provenance"]["authentication"] == "http_multi_factor", f"wrong auth provenance: {out_mfa_match}")
    require(out_mfa_match["policy_provenance"]["snapshot_id"] == mfa_snapshot_id, f"RCR missing MFA snapshot_id: {out_mfa_match}")
    require(out_mfa_match["policy_provenance"]["replay_verified"] is True, f"MFA replay not verified: {out_mfa_match}")
    require(out_mfa_match["policy_replay_error"] is None, f"unexpected replay error: {out_mfa_match}")

    out_mfa_mismatch = fg_json(
        fg,
        [
            "outcome", *scope, "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "ac1-push-mfa-admitted",
            "--verify-policy-frame", str(timed_mfa_frame_path),
        ],
        env=env,
        expected=3,
    )
    require(out_mfa_mismatch["policy_provenance"]["snapshot_id"] == mfa_snapshot_id, f"snapshot changed on mismatch: {out_mfa_mismatch}")
    require(out_mfa_mismatch["policy_provenance"]["replay_verified"] is False, f"mismatch not detected: {out_mfa_mismatch}")
    require(out_mfa_mismatch["policy_replay_error"] == "policy_snapshot_mismatch", f"wrong replay error: {out_mfa_mismatch}")

    # Verify historical timed MFA push RCR: exact snapshot_id, real runtime clock instant, replay match & mismatch!
    out_timed_match = fg_json(
        fg,
        [
            "outcome", *scope, "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "ac1-window-push-mfa-admitted",
            "--verify-policy-frame", str(timed_mfa_frame_path),
        ],
        env=env,
        expected=0,
    )
    require(out_timed_match["principal_provenance"]["authentication"] == "http_multi_factor", f"wrong timed auth: {out_timed_match}")
    require(out_timed_match["policy_provenance"]["profile"] == "reference_time_window_v1", f"wrong timed profile: {out_timed_match}")
    require(out_timed_match["policy_provenance"]["snapshot_id"] == timed_mfa_snapshot_id, f"wrong timed snapshot_id: {out_timed_match}")
    eval_ts = out_timed_match["policy_provenance"]["evaluated_at_unix_seconds"]
    require(isinstance(eval_ts, int) and now - 600 <= eval_ts <= now + 600, f"expected real runtime instant, got {eval_ts}")
    require(out_timed_match["policy_provenance"]["replay_verified"] is True, f"timed replay failed: {out_timed_match}")

    out_timed_mismatch = fg_json(
        fg,
        [
            "outcome", *scope, "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "ac1-window-push-mfa-admitted",
            "--verify-policy-frame", str(mfa_frame_path),
        ],
        env=env,
        expected=3,
    )
    require(out_timed_mismatch["policy_provenance"]["replay_verified"] is False, f"timed mismatch not caught: {out_timed_mismatch}")
    require(out_timed_mismatch["policy_replay_error"] == "policy_snapshot_mismatch", f"wrong timed replay error: {out_timed_mismatch}")

    # Verify historical `fg merge apply` RCR under live time-window policy: match (exit 0) & mismatch (exit 3)!
    out_merge_match = fg_json(
        fg,
        [
            "outcome", *scope, "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "ac1-window-merge-open",
            "--verify-policy-frame", str(live_win_frame_path),
        ],
        env=env,
        expected=0,
    )
    require(out_merge_match["policy_provenance"]["snapshot_id"] == live_win_snapshot_id, f"merge RCR snapshot mismatch: {out_merge_match}")
    require(out_merge_match["policy_provenance"]["replay_verified"] is True, f"merge replay failed: {out_merge_match}")

    out_merge_mismatch = fg_json(
        fg,
        [
            "outcome", *scope, "--trusted-local", "--object-format", fmt,
            "--principal", ADMIN, "--idempotency-key", "ac1-window-merge-open",
            "--verify-policy-frame", str(mfa_frame_path),
        ],
        env=env,
        expected=3,
    )
    require(out_merge_mismatch["policy_provenance"]["replay_verified"] is False, f"merge mismatch not caught: {out_merge_mismatch}")
    require(out_merge_mismatch["policy_replay_error"] == "policy_snapshot_mismatch", f"wrong merge replay error: {out_merge_mismatch}")

    checks.extend(["AC5-RCR-SNAPSHOT-REPLAY", "AC6-DAEMON-HTTP-MERGE-PERSISTED"])
    return {
        "format": fmt,
        "result": "passed",
        "checks": checks,
        "mfa_snapshot_id": mfa_snapshot_id,
        "timed_mfa_snapshot_id": timed_mfa_snapshot_id,
        "timed_evaluated_at_unix_seconds": eval_ts,
        "workflow_graph_sha256": graph_lint,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--git", default="git")
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()

    fg_bin = str(args.fg.resolve(strict=True))
    args.work.mkdir(parents=True, exist_ok=True)
    rows = []
    for fmt in ("sha1", "sha256"):
        row = run_format(fg_bin, args.git, args.work, fmt)
        rows.append(row)
        print(json.dumps(row), flush=True)
    (args.work / "results.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
