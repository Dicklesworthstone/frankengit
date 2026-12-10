#!/usr/bin/env bash
# e2e: frankengit-ryqh. A repository written under a larger object ceiling and
# served under a smaller one. Stock git pushes a 33 MiB blob to fg serve-http
# while the receive and pack blob ceilings are 64 MiB. The same storage is then
# served with the default flags, whose stored-object ceiling is 32 MiB: every
# discovery must refuse as a size limit that names --pack-max-blob-mib, in the
# 503 body git prints and in the operator log. Before the fix it refused as
# MissingCanonicalObject with "retry the fetch". Served once more with
# --pack-max-blob-mib 34, the same storage clones and fsck is clean.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init storage-stored-object-ceiling
fge_kind e2e-binary
fge_context bead frankengit-ryqh
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$(git --version)"
fge_context non_claim 'Loopback fg serve-http with stock git on one host. Covers the default-flags stored-object ceiling at discovery; a commit or tree over the 32 MiB buffered ceiling and the git:// and SSH transports are covered by Rust tests only.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd CEILING-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir storage-stored-object-ceiling)"
SUMMARY="$WORK/summary.json"

fge_phase action
CAMPAIGN_PY="$WORK/campaign.py"
cat > "$CAMPAIGN_PY" <<'PY'
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
MIB = 1024 * 1024
BLOB_BYTES = 33 * MIB


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, 0o600)


def run(cmd, env, cwd=None, timeout=300):
    started = time.monotonic()
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return proc, int((time.monotonic() - started) * 1000)


def checked(cmd, env, cwd=None):
    proc, _ = run(cmd, env, cwd=cwd)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def serve(fg, node_dir, cred_file, label, work, token, env, flags):
    stop = work / f"{label}.stop"
    out_log = work / f"{label}.out"
    err_log = work / f"{label}.err"
    cmd = [
        fg, "serve-http", str(node_dir), TENANT, REPOSITORY, "127.0.0.1:0",
        "--trusted-local", "--credentials-file", str(cred_file),
        "--continuous", "--stop-file", str(stop), *flags,
    ]
    proc = subprocess.Popen(cmd, env=env, stdout=out_log.open("w"), stderr=err_log.open("w"))
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"serve-http ({label}) exited early: {err_log.read_text()}")
        for line in out_log.read_text().splitlines():
            if line.startswith("{") and "smart_http_listening" in line:
                url = json.loads(line)["url"].split("://", 1)[1]
                return proc, stop, err_log, f"http://git:{token}@{url}"
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError(f"serve-http ({label}) readiness timed out")


def drain(proc, stop):
    stop.touch()
    proc.wait(timeout=120)
    return proc.returncode


def main() -> int:
    fg, work, summary_path = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    git = os.environ.get("GIT_ORACLE_BIN", "git")
    work.mkdir(parents=True, exist_ok=True)
    home = work / "home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Ceiling Tester",
        "GIT_AUTHOR_EMAIL": "ceiling@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "Ceiling Tester",
        "GIT_COMMITTER_EMAIL": "ceiling@example.invalid",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    facts = {}
    record = {"git_version": checked([git, "--version"], env).stdout.strip()}

    node_dir = work / "fg-node"
    checked([fg, "init", str(node_dir), TENANT, REPOSITORY, "sha1"], env)
    header = checked(
        [fg, "serve-http", str(node_dir), TENANT, REPOSITORY, "127.0.0.1:0",
         "--trusted-local", "--print-credentials-header"], env,
    ).stdout.strip()
    token = secrets.token_hex(32)
    cred_file = work / "credentials"
    write_private(
        cred_file,
        f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read,receive\n".encode(),
    )

    client = work / "client"
    checked([git, "init", "-q", "-b", "main", str(client)], env)
    line = b"stored object ceiling line %08d\n"
    body = bytearray()
    index = 0
    while len(body) < BLOB_BYTES:
        body += line % index
        index += 1
    del body[BLOB_BYTES:]
    (client / "big.bin").write_bytes(body)
    (client / "README.txt").write_text("small\n")
    checked([git, "-C", str(client), "add", "big.bin", "README.txt"], env)
    checked([git, "-C", str(client), "commit", "-qm", "one blob over 32 MiB"], env)
    tip = checked([git, "-C", str(client), "rev-parse", "HEAD"], env).stdout.strip()
    big = checked([git, "-C", str(client), "rev-parse", "HEAD:big.bin"], env).stdout.strip()
    record.update(tip=tip, big_blob=big, big_blob_bytes=BLOB_BYTES)

    # 1. Written under a 64 MiB receive and pack blob ceiling.
    proc, stop, err_log, url = serve(fg, node_dir, cred_file, "write", work, token, env, [
        "--allow-receive", "--receive-max-input-mib", "64", "--receive-max-expanded-mib", "256",
        "--receive-max-blob-mib", "64", "--pack-max-blob-mib", "64", "--pack-max-expanded-mib", "256",
    ])
    try:
        pushed, ms = run([git, "-C", str(client), "push", url, "main"], env)
        record["push"] = {"exit": pushed.returncode, "ms": ms, "stderr": pushed.stderr[-2000:]}
        facts["push_under_64_mib_ceiling_exits_0"] = pushed.returncode == 0
    finally:
        facts["write_server_drains_0"] = drain(proc, stop) == 0

    # 2. The same storage under the default flags: 32 MiB stored-object ceiling.
    proc, stop, err_log, url = serve(fg, node_dir, cred_file, "default", work, token, env, [])
    try:
        listed, ms = run([git, "ls-remote", url], env)
        cloned, clone_ms = run([git, "clone", "-q", url, str(work / "refused-clone")], env)
    finally:
        facts["default_server_drains_0"] = drain(proc, stop) == 0
    operator_log = err_log.read_text()
    record["default"] = {
        "ls_remote_exit": listed.returncode, "ls_remote_ms": ms, "ls_remote_stderr": listed.stderr[-2000:],
        "clone_exit": cloned.returncode, "clone_ms": clone_ms, "clone_stderr": cloned.stderr[-2000:],
        "operator_log": operator_log[-4000:],
    }
    for name, proc_result in (("ls_remote", listed), ("clone", cloned)):
        stderr = proc_result.stderr
        facts[f"default_{name}_refuses"] = proc_result.returncode != 0
        facts[f"default_{name}_names_the_size_limit"] = (
            "remote: an object of " in stderr
            and "over this server's per-object limit (32 MiB)" in stderr
            and "--pack-max-blob-mib" in stderr
        )
        facts[f"default_{name}_gives_no_retry_advice"] = "retry the fetch" not in stderr
        facts[f"default_{name}_discloses_no_object_id"] = big not in stderr
    facts["operator_log_types_the_refusal"] = (
        "Smart HTTP upload discovery refused before response: an object of " in operator_log
        and "MissingCanonicalObject" not in operator_log
    )
    facts["refused_clone_left_no_repository"] = not (work / "refused-clone" / ".git" / "HEAD").exists()

    # 3. Twin: the same storage with a ceiling that admits the blob.
    proc, stop, err_log, url = serve(fg, node_dir, cred_file, "admitting", work, token, env, [
        "--pack-max-blob-mib", "34", "--pack-max-expanded-mib", "256",
    ])
    clone = work / "clone"
    try:
        cloned, clone_ms = run([git, "clone", "-q", url, str(clone)], env)
    finally:
        facts["admitting_server_drains_0"] = drain(proc, stop) == 0
    record["admitting"] = {"clone_exit": cloned.returncode, "clone_ms": clone_ms, "clone_stderr": cloned.stderr[-2000:]}
    facts["admitting_clone_exits_0"] = cloned.returncode == 0
    if cloned.returncode == 0:
        fsck, _ = run([git, "-C", str(clone), "fsck", "--full", "--strict"], env)
        facts["admitting_clone_fsck_clean"] = fsck.returncode == 0
        facts["admitting_clone_has_the_tip_and_blob"] = (
            checked([git, "-C", str(clone), "rev-parse", "HEAD"], env).stdout.strip() == tip
            and checked([git, "-C", str(clone), "rev-parse", "HEAD:big.bin"], env).stdout.strip() == big
            and (clone / "big.bin").read_bytes() == bytes(body)
        )
    else:
        facts["admitting_clone_fsck_clean"] = False
        facts["admitting_clone_has_the_tip_and_blob"] = False

    summary = {"type": "stored_object_ceiling_summary", "record": record, "facts": facts,
               "all_passed": all(facts.values())}
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"facts": facts, "all_passed": summary["all_passed"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY

fge_run_timeout 600 campaign python3 "$CAMPAIGN_PY" "$FG_BIN" "$WORK/campaign" "$SUMMARY" || true
fge_assert_exit CEILING-002 0 "$FGE_LAST_EXIT" 'stored-object ceiling campaign ran to completion'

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
fge_assert_eq CEILING-003 True "$(query facts push_under_64_mib_ceiling_exits_0)" 'stock git pushes a 33 MiB blob while the receive and pack blob ceilings are 64 MiB'
fge_assert_eq CEILING-004 True "$(query facts default_ls_remote_refuses)" 'under the default flags, ls-remote of that storage is refused'
fge_assert_eq CEILING-005 True "$(query facts default_ls_remote_names_the_size_limit)" 'git prints the size limit (32 MiB) and the --pack-max-blob-mib flag for ls-remote'
fge_assert_eq CEILING-006 True "$(query facts default_ls_remote_gives_no_retry_advice)" 'ls-remote is not told to retry a configured bound'
fge_assert_eq CEILING-007 True "$(query facts default_clone_refuses)" 'under the default flags, clone of that storage is refused'
fge_assert_eq CEILING-008 True "$(query facts default_clone_names_the_size_limit)" 'git prints the size limit and the flag for clone'
fge_assert_eq CEILING-009 True "$(query facts default_clone_gives_no_retry_advice)" 'clone is not told to retry a configured bound'
fge_assert_eq CEILING-010 True "$(query facts default_ls_remote_discloses_no_object_id)" 'the public refusal names no object identity (ls-remote)'
fge_assert_eq CEILING-011 True "$(query facts default_clone_discloses_no_object_id)" 'the public refusal names no object identity (clone)'
fge_assert_eq CEILING-012 True "$(query facts operator_log_types_the_refusal)" 'the operator log types the refusal as a size limit, never MissingCanonicalObject'
fge_assert_eq CEILING-013 True "$(query facts refused_clone_left_no_repository)" 'a refused clone leaves no repository behind'
fge_assert_eq CEILING-014 True "$(query facts admitting_clone_exits_0)" 'with --pack-max-blob-mib 34 the same storage clones'
fge_assert_eq CEILING-015 True "$(query facts admitting_clone_fsck_clean)" 'the admitted clone passes git fsck --full --strict'
fge_assert_eq CEILING-016 True "$(query facts admitting_clone_has_the_tip_and_blob)" 'the admitted clone has the pushed tip and the exact 33 MiB blob'
fge_assert_eq CEILING-017 True "$(query all_passed)" 'every server drained cleanly and every check passed'

if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" stored-object-ceiling-summary; fi
fge_phase teardown
