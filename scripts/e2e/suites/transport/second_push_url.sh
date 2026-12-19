#!/usr/bin/env bash
# e2e: frankengit-epic-zy8q.37 dual push URL workflow keeping GitHub primary
# and mirroring pushes to a real `fg serve-http` listener on loopback, with
# divergence detection and explicit `--force-with-lease=<ref>:<old-oid>`
# recovery in both rejection directions, plus doc/snippet parity check.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init transport-second-push-url
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-epic-zy8q.37
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Local bare Git repository stands in for GitHub and real fg serve-http runs on loopback; no external network or GitHub API is contacted.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd SECOND-PUSH-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir transport-second-push-url)"
SUMMARY="$WORK/summary.json"
STEP_LOG="$WORK/steps.ndjson"

fge_phase action
CAMPAIGN_PY="$WORK/campaign.py"
cat > "$CAMPAIGN_PY" <<'PY'
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
REVIEWER = "44444444444444444444444444444444"


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, 0o600)


def run_cmd(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> tuple[subprocess.CompletedProcess, int]:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=120)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc, elapsed_ms


def checked(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    proc, _ = run_cmd(cmd, env, cwd=cwd)
    if proc.returncode != 0:
        # HTTP fixture URLs carry a one-run credential.
        detail = re.sub(r"(https?://)[^/\s]*@", r"\1", proc.stderr)
        raise RuntimeError(f"{cmd[0]} failed ({proc.returncode})\n{detail}")
    return proc


def ls_remote_tip(git: str, remote: str, ref: str, env: dict[str, str]) -> str | None:
    proc = checked([git, "ls-remote", remote, ref], env)
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == ref:
            return parts[0]
    return None


def log_step(log_fh, *, sha: str, git_version: str, step: str, remote: str, ref: str,
             old_oid: str, new_oid: str, exit_code: int, outcome: str,
             refusal_cause: str | None, elapsed_ms: int) -> None:
    rec = {
        "sha": sha,
        "git_version": git_version,
        "step": step,
        "remote": remote,
        "ref": ref,
        "old_oid": old_oid,
        "new_oid": new_oid,
        "exit_code": exit_code,
        "outcome": outcome,
        "refusal_cause": refusal_cause,
        "elapsed_ms": elapsed_ms,
    }
    log_fh.write(json.dumps(rec, sort_keys=True) + "\n")
    log_fh.flush()


def check_doc_parity(repo_root: Path) -> dict:
    snippet_path = repo_root / "docs/snippets/github_second_push_url.txt"
    doc_path = repo_root / "docs/GITHUB_SECOND_PUSH_URL.md"
    snippet = snippet_path.read_text(encoding="utf-8").strip()
    doc = doc_path.read_text(encoding="utf-8")
    m = re.search(
        r"<!-- BEGIN SNIPPET: docs/snippets/github_second_push_url\.txt -->\s*```text\n(.*?)\n```\s*<!-- END SNIPPET: docs/snippets/github_second_push_url\.txt -->",
        doc,
        re.DOTALL,
    )
    embedded_matches = bool(m and m.group(1).strip() == snippet)
    required_commands = [
        "git remote set-url --add --push origin <github-url>",
        "git remote set-url --add --push origin <frankengit-url>",
        "git ls-remote <github-url> refs/heads/<branch>",
        "git ls-remote <frankengit-url> refs/heads/<branch>",
        "git push --force-with-lease=refs/heads/<branch>:<frankengit-oid> <frankengit-url> <github-oid>:refs/heads/<branch>",
    ]
    commands_in_both = all(cmd in snippet and cmd in doc for cmd in required_commands)
    # Must never suggest a blind force push (`git push --force` or `-f` without `-with-lease`).
    blind_force_re = re.compile(r"git push\s+(--force(?!-with-lease)\b|-f\b)")
    blind_force_suggested = any(
        blind_force_re.search(line) and "never" not in line.lower()
        for line in (doc.splitlines() + snippet.splitlines())
    )
    return {
        "embedded_matches_snippet": embedded_matches,
        "commands_in_both": commands_in_both,
        "no_blind_force_suggestion": not blind_force_suggested,
    }


def start_fg_http(fg: str, node_dir: Path, cred_file: Path, stop_file: Path,
                  out_log: Path, err_log: Path, token: str, env: dict[str, str]):
    cmd = [
        fg, "serve-http", str(node_dir), TENANT, REPOSITORY, "127.0.0.1:0",
        "--trusted-local", "--credentials-file", str(cred_file),
        "--allow-receive", "--continuous", "--stop-file", str(stop_file),
    ]
    proc = subprocess.Popen(cmd, env=env, stdout=out_log.open("w"), stderr=err_log.open("w"))
    ready = None
    deadline = time.monotonic() + 60
    while ready is None and time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"serve-http exited early: {err_log.read_text()}")
        for line in out_log.read_text().splitlines():
            if line.startswith("{") and "smart_http_listening" in line:
                ready = json.loads(line)
                break
        time.sleep(0.05)
    if ready is None:
        proc.kill()
        raise RuntimeError("serve-http readiness timed out")
    remote = f"http://git:{token}@{ready['url'].split('://', 1)[1]}"
    return proc, remote


def stop_fg_http(proc: subprocess.Popen, stop_file: Path) -> int:
    stop_file.touch()
    proc.wait(timeout=60)
    return proc.returncode


def main() -> int:
    fg = sys.argv[1]
    repo_root = Path(sys.argv[2])
    work = Path(sys.argv[3])
    summary_path = Path(sys.argv[4])
    step_log_path = Path(sys.argv[5])
    git_bin = os.environ["GIT_ORACLE_BIN"]

    home = work / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ["PATH"],
        "GIT_EXEC_PATH": os.environ["GIT_EXEC_PATH"],
        "GIT_HTTP_USER_AGENT": os.environ["GIT_HTTP_USER_AGENT"],
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Dual Push Tester",
        "GIT_AUTHOR_EMAIL": "dual@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "Dual Push Tester",
        "GIT_COMMITTER_EMAIL": "dual@example.invalid",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    git_version = checked([git_bin, "--version"], env).stdout.strip()
    sha = checked([git_bin, "-C", str(repo_root), "rev-parse", "HEAD"], env).stdout.strip()

    doc_check = check_doc_parity(repo_root)

    # Set up GitHub stand-in bare repo + real fg node.
    github_bare = work / "github-standin.git"
    checked([git_bin, "init", "--bare", "-q", "-b", "main", str(github_bare)], env)
    github_url = str(github_bare)

    node_dir = work / "fg-node"
    checked([fg, "init", str(node_dir), TENANT, REPOSITORY, "sha1"], env)
    header = checked(
        [fg, "serve-http", str(node_dir), TENANT, REPOSITORY, "127.0.0.1:0",
         "--trusted-local", "--print-credentials-header"],
        env,
    ).stdout.strip()
    token = secrets.token_hex(32)
    cred_file = work / "credentials"
    write_private(
        cred_file,
        f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read,receive\n".encode("utf-8"),
    )

    client = work / "client"
    checked([git_bin, "init", "-q", "-b", "main", str(client)], env)
    (client / "README.txt").write_text("v1\n")
    checked([git_bin, "-C", str(client), "add", "README.txt"], env)
    checked([git_bin, "-C", str(client), "commit", "-qm", "c1"], env)
    c1 = checked([git_bin, "-C", str(client), "rev-parse", "HEAD"], env).stdout.strip()

    facts: dict = {}
    with step_log_path.open("w", encoding="utf-8") as log_fh:
        # Phase 1: Dual push succeeds and both tips match.
        stop1 = work / "stop1"
        proc1, fg_url1 = start_fg_http(fg, node_dir, cred_file, stop1, work / "h1.out", work / "h1.err", token, env)
        try:
            checked([git_bin, "-C", str(client), "remote", "add", "origin", github_url], env)
            checked([git_bin, "-C", str(client), "remote", "set-url", "--add", "--push", "origin", github_url], env)
            checked([git_bin, "-C", str(client), "remote", "set-url", "--add", "--push", "origin", fg_url1], env)

            p1, ms1 = run_cmd([git_bin, "-C", str(client), "push", "origin", "main"], env)
            gh1 = ls_remote_tip(git_bin, github_url, "refs/heads/main", env)
            fg1 = ls_remote_tip(git_bin, fg_url1, "refs/heads/main", env)
            log_step(log_fh, sha=sha, git_version=git_version, step="dual_push_success",
                     remote="origin", ref="refs/heads/main", old_oid="0"*40, new_oid=c1,
                     exit_code=p1.returncode, outcome="pass" if p1.returncode == 0 else "fail",
                     refusal_cause=None, elapsed_ms=ms1)
            facts["dual_push_exit_0"] = p1.returncode == 0
            facts["dual_push_tips_match"] = (gh1 == c1 and fg1 == c1)
        finally:
            facts["phase1_drain_0"] = stop_fg_http(proc1, stop1) == 0

        # Phase 2: fg rejects (protected refs/heads/main) while GitHub stand-in accepts.
        checked([
            fg, "protection", "set", str(node_dir), TENANT, REPOSITORY,
            "--trusted-local", "--principal", PRINCIPAL,
            "--idempotency-key", "protect-main-1",
            "--expected-version", "0", "--expected-epoch", "1",
            "--admin", PRINCIPAL,
            "--require-reviewer", f"refs/heads/main:{REVIEWER}",
        ], env)

        (client / "README.txt").write_text("v2-fg-protected\n")
        checked([git_bin, "-C", str(client), "add", "README.txt"], env)
        checked([git_bin, "-C", str(client), "commit", "-qm", "c2"], env)
        c2 = checked([git_bin, "-C", str(client), "rev-parse", "HEAD"], env).stdout.strip()

        stop2 = work / "stop2"
        proc2, fg_url2 = start_fg_http(fg, node_dir, cred_file, stop2, work / "h2.out", work / "h2.err", token, env)
        try:
            checked([git_bin, "-C", str(client), "remote", "set-url", "--push", "origin", fg_url2, fg_url1], env)
            p2, ms2 = run_cmd([git_bin, "-C", str(client), "push", "origin", "main"], env)
            gh2 = ls_remote_tip(git_bin, github_url, "refs/heads/main", env)
            fg2 = ls_remote_tip(git_bin, fg_url2, "refs/heads/main", env)
            log_step(log_fh, sha=sha, git_version=git_version, step="fg_rejects_github_accepts",
                     remote="origin", ref="refs/heads/main", old_oid=c1, new_oid=c2,
                     exit_code=p2.returncode, outcome="diverged_as_documented" if (p2.returncode != 0 and gh2 == c2 and fg2 == c1) else "unexpected",
                     refusal_cause="fg_protected_branch", elapsed_ms=ms2)
            facts["fg_reject_push_nonzero"] = p2.returncode != 0
            facts["fg_reject_github_advanced_fg_held"] = (gh2 == c2 and fg2 == c1)
        finally:
            facts["phase2_drain_0"] = stop_fg_http(proc2, stop2) == 0

        # Clear fg protection and recover fg back in line with GitHub using explicit --force-with-lease.
        checked([
            fg, "protection", "set", str(node_dir), TENANT, REPOSITORY,
            "--trusted-local", "--principal", PRINCIPAL,
            "--idempotency-key", "clear-main-2",
            "--expected-version", "1", "--expected-epoch", "2",
            "--admin", PRINCIPAL, "--clear",
        ], env)

        stop3 = work / "stop3"
        proc3, fg_url3 = start_fg_http(fg, node_dir, cred_file, stop3, work / "h3.out", work / "h3.err", token, env)
        try:
            checked([git_bin, "-C", str(client), "remote", "set-url", "--push", "origin", fg_url3, fg_url2], env)
            rec2, ms_rec2 = run_cmd([
                git_bin, "-C", str(client), "push",
                f"--force-with-lease=refs/heads/main:{fg2}",
                fg_url3, f"{gh2}:refs/heads/main",
            ], env)
            fg2_after = ls_remote_tip(git_bin, fg_url3, "refs/heads/main", env)
            log_step(log_fh, sha=sha, git_version=git_version, step="recover_after_fg_reject",
                     remote="frankengit", ref="refs/heads/main", old_oid=fg2 or "", new_oid=gh2 or "",
                     exit_code=rec2.returncode, outcome="reconciled" if (rec2.returncode == 0 and fg2_after == gh2) else "fail",
                     refusal_cause=None, elapsed_ms=ms_rec2)
            facts["fg_reject_recovery_restores_equal_tips"] = (rec2.returncode == 0 and fg2_after == c2)

            # Phase 3: GitHub stand-in rejects via pre-receive hook while fg accepts.
            hook = github_bare / "hooks/pre-receive"
            hook.write_text("#!/bin/sh\necho 'stand-in GitHub policy rejected push' >&2\nexit 1\n")
            os.chmod(hook, 0o755)

            (client / "README.txt").write_text("v3-github-rejected\n")
            checked([git_bin, "-C", str(client), "add", "README.txt"], env)
            checked([git_bin, "-C", str(client), "commit", "-qm", "c3"], env)
            c3 = checked([git_bin, "-C", str(client), "rev-parse", "HEAD"], env).stdout.strip()

            p3, ms3 = run_cmd([git_bin, "-C", str(client), "push", "origin", "main"], env)
            gh3 = ls_remote_tip(git_bin, github_url, "refs/heads/main", env)
            fg3 = ls_remote_tip(git_bin, fg_url3, "refs/heads/main", env)
            log_step(log_fh, sha=sha, git_version=git_version, step="github_rejects_fg_accepts",
                     remote="origin", ref="refs/heads/main", old_oid=c2, new_oid=c3,
                     exit_code=p3.returncode, outcome="diverged_as_documented" if (p3.returncode != 0 and gh3 == c2 and fg3 == c3) else "unexpected",
                     refusal_cause="github_pre_receive_hook", elapsed_ms=ms3)
            facts["gh_reject_push_nonzero"] = p3.returncode != 0
            facts["gh_reject_fg_advanced_github_held"] = (gh3 == c2 and fg3 == c3)

            # Wrong expected-old-oid lease must fail closed (proving lease safety, never blind force).
            bad_lease, ms_bad = run_cmd([
                git_bin, "-C", str(client), "push",
                f"--force-with-lease=refs/heads/main:{c1}",
                fg_url3, f"{gh3}:refs/heads/main",
            ], env)
            log_step(log_fh, sha=sha, git_version=git_version, step="stale_lease_refused",
                     remote="frankengit", ref="refs/heads/main", old_oid=c1, new_oid=gh3 or "",
                     exit_code=bad_lease.returncode, outcome="refused_stale_lease" if bad_lease.returncode != 0 else "fail",
                     refusal_cause="stale_lease", elapsed_ms=ms_bad)
            facts["stale_lease_refused"] = (bad_lease.returncode != 0 and ls_remote_tip(git_bin, fg_url3, "refs/heads/main", env) == c3)

            # Documented exact --force-with-lease recovery rewinds fg back to GitHub's tip c2.
            rec3, ms_rec3 = run_cmd([
                git_bin, "-C", str(client), "push",
                f"--force-with-lease=refs/heads/main:{fg3}",
                fg_url3, f"{gh3}:refs/heads/main",
            ], env)
            fg3_after = ls_remote_tip(git_bin, fg_url3, "refs/heads/main", env)
            gh3_after = ls_remote_tip(git_bin, github_url, "refs/heads/main", env)
            log_step(log_fh, sha=sha, git_version=git_version, step="recover_after_github_reject",
                     remote="frankengit", ref="refs/heads/main", old_oid=fg3 or "", new_oid=gh3 or "",
                     exit_code=rec3.returncode, outcome="reconciled" if (rec3.returncode == 0 and fg3_after == gh3_after == c2) else "fail",
                     refusal_cause=None, elapsed_ms=ms_rec3)
            facts["gh_reject_recovery_restores_equal_tips"] = (rec3.returncode == 0 and fg3_after == gh3_after == c2)
        finally:
            facts["phase3_drain_0"] = stop_fg_http(proc3, stop3) == 0

    summary = {
        "type": "second_push_url_summary",
        "sha": sha,
        "git_version": git_version,
        "doc_parity": doc_check,
        "facts": facts,
        "all_passed": all(doc_check.values()) and all(facts.values()),
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY

fge_run_timeout 300 campaign python3 "$CAMPAIGN_PY" "$FG_BIN" "$REPO_ROOT" "$WORK/campaign" "$SUMMARY" "$STEP_LOG" || true
fge_assert_exit SECOND-PUSH-002 0 "$FGE_LAST_EXIT" 'dual push URL campaign ran to completion'

fge_phase assert
query() {
  python3 - "$SUMMARY" "$@" <<'PY' 2>/dev/null || echo missing
import json, sys
val = json.load(open(sys.argv[1]))
for key in sys.argv[2:]:
    val = val[key]
print(val)
PY
}
fge_assert_eq SECOND-PUSH-003 True "$(query doc_parity embedded_matches_snippet)" 'docs/GITHUB_SECOND_PUSH_URL.md embeds docs/snippets/github_second_push_url.txt verbatim'
fge_assert_eq SECOND-PUSH-004 True "$(query doc_parity commands_in_both)" 'documented setup, ls-remote, and --force-with-lease commands appear identically in both files'
fge_assert_eq SECOND-PUSH-005 True "$(query doc_parity no_blind_force_suggestion)" 'neither doc nor snippet ever suggests a blind force push'
fge_assert_eq SECOND-PUSH-006 True "$(query facts dual_push_exit_0)" 'dual push to GitHub stand-in and fg serve-http exits 0'
fge_assert_eq SECOND-PUSH-007 True "$(query facts dual_push_tips_match)" 'dual push publishes identical tip OID on both remotes'
fge_assert_eq SECOND-PUSH-008 True "$(query facts fg_reject_push_nonzero)" 'when fg rejects a protected branch, stock git push exits non-zero'
fge_assert_eq SECOND-PUSH-009 True "$(query facts fg_reject_github_advanced_fg_held)" 'when fg rejects, GitHub stand-in advances while fg retains old tip'
fge_assert_eq SECOND-PUSH-010 True "$(query facts fg_reject_recovery_restores_equal_tips)" 'documented recovery restores equal tips after fg rejection'
fge_assert_eq SECOND-PUSH-011 True "$(query facts gh_reject_push_nonzero)" 'when GitHub stand-in pre-receive hook rejects, stock git push exits non-zero'
fge_assert_eq SECOND-PUSH-012 True "$(query facts gh_reject_fg_advanced_github_held)" 'when GitHub rejects, fg advances while GitHub retains old tip'
fge_assert_eq SECOND-PUSH-013 True "$(query facts stale_lease_refused)" 'stale --force-with-lease expected old OID is refused without moving fg'
fge_assert_eq SECOND-PUSH-014 True "$(query facts gh_reject_recovery_restores_equal_tips)" 'exact --force-with-lease recovery rewinds fg back to GitHub tip'
fge_assert_eq SECOND-PUSH-015 True "$(query all_passed)" 'every phase drained cleanly and every assertion passed'

if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" second-push-url-summary; fi
if [ -f "$STEP_LOG" ]; then fge_artifact "$STEP_LOG" second-push-url-steps; fi
fge_phase teardown
