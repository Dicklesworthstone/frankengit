#!/usr/bin/env bash
# e2e: frankengit-ryqh. A repository written under a larger object ceiling and
# served under a smaller one. Stock git pushes a 33 MiB blob to fg serve-http
# while the receive and pack blob ceilings are 64 MiB. The same storage is then
# served with the default flags, whose stored-object ceiling is 32 MiB: every
# discovery must refuse as a size limit that names --pack-max-blob-mib, in the
# 503 body git prints and in the operator log. Before the fix it refused as
# MissingCanonicalObject with "retry the fetch". Served once more with
# --pack-max-blob-mib 34, the same storage clones and fsck is clean.
# frankengit-3w73 pairs real trees and blobs across both object formats at
# smaller selectable bounds so the input fits the native import ceiling.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init storage-stored-object-ceiling
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-ryqh
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'One host, loopback HTTP and local export. The tree and blob twins use 1 and 2 MiB limits. No live tree above 32 MiB, git:// or SSH claim.'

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
from urllib.parse import urlsplit

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
MIB = 1024 * 1024
BLOB_BYTES = 33 * MIB


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, 0o600)


def run(cmd, env, cwd=None, timeout=300, stdin=None):
    started = time.monotonic()
    proc = subprocess.run(cmd, env=env, cwd=cwd, stdin=stdin, capture_output=True, text=True, timeout=timeout)
    return proc, int((time.monotonic() - started) * 1000)


def checked(cmd, env, cwd=None, stdin=None):
    proc, _ = run(cmd, env, cwd=cwd, stdin=stdin)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def serve(fg, node_dir, cred_file, label, work, env, flags):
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
                return proc, stop, err_log, json.loads(line)["url"]
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError(f"serve-http ({label}) readiness timed out")


def drain(proc, stop):
    stop.touch()
    proc.wait(timeout=120)
    return proc.returncode


def client_env(env, url, token):
    # Keep the disposable grant out of command lines and retained clone URLs.
    endpoint = urlsplit(url)
    if endpoint.scheme != "http" or endpoint.hostname != "127.0.0.1" or endpoint.path != f"/{REPOSITORY}.git":
        raise RuntimeError("expected the loopback test repository")
    return dict(env, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0=f"http.{url}.extraHeader",
                GIT_CONFIG_VALUE_0=f"Authorization: Bearer {token}")


def selected_limit(fg, git, work, env, fmt, kind):
    """The two closures differ in which object needs the larger allowance."""
    work.mkdir()
    source, node = work / "source.git", work / "node"
    init = [git, "init", "--quiet", "--bare", "--initial-branch=main", "--object-format=" + fmt]
    checked([*init, source], env)
    # Many names reference one tiny blob. No checkout or filesystem path
    # expansion is needed, even for the large tree.
    body = b"x" if kind == "tree" else b"b" * (MIB + 1)
    with (work / "input").open("w+b") as stream:
        stream.write(f"blob\nmark :1\ndata {len(body)}\n".encode() + body)
        stream.write(b"\ncommit refs/heads/main\ncommitter Test <test@example.invalid> 1700000000 +0000\ndata 7\nfixture\n")
        if kind == "tree":
            for i in range(5000):
                stream.write(f"M 100644 :1 f{i:06d}".encode() + b"e" * 180 + b"\n")
        else:
            stream.write(b"M 100644 :1 b\n")
        stream.write(b"done\n")
        stream.seek(0)
        checked([git, "fast-import", "--quiet"], env, source, stdin=stream)
    tip = checked([git, "rev-parse", "HEAD"], env, source).stdout.strip()
    spec = "HEAD^{tree}" if kind == "tree" else "HEAD:b"
    oid = checked([git, "rev-parse", spec], env, source).stdout.strip()
    size = int(checked([git, "cat-file", "-s", oid], env, source).stdout)
    if not MIB < size < 2 * MIB or checked([git, "cat-file", "-t", oid], env, source).stdout.strip() != kind:
        raise RuntimeError("stock fixture missed the selected object boundary")
    scope = [node, TENANT, REPOSITORY]
    checked([fg, "init", *scope, fmt], env)
    checked([fg, "import", *scope, PRINCIPAL, "limit-" + kind, source, "--json"], env)
    header = checked([fg, "serve-http", *scope, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"], env).stdout.strip()
    token, creds = secrets.token_hex(32), work / "credentials"
    write_private(creds, f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read\n".encode())
    rows = []
    for bound in (1, 2):
        flags = ["--pack-max-blob-mib", str(bound)]
        pack, copy = work / f"{bound}.pack", work / f"{bound}.git"
        export, _ = run([fg, "export", *scope, pack, *flags], env)
        proc, stop, _, url = serve(fg, node, creds, str(bound), work, env, flags)
        try:
            clone, _ = run([git, "clone", "-q", "--bare", url, copy], client_env(env, url, token))
        finally:
            drained = drain(proc, stop)
        row = {"limit_mib": bound, "export": export.returncode, "clone": clone.returncode, "drain": drained}
        rows.append(row)
        if bound == 1:
            message = "buffered object limit (1 MiB)" if kind == "tree" else "per-object limit (1 MiB)"
            def explained(text, command):
                flag = ("fg export ... --pack-max-blob-mib <MiB>" if command == "export" else "fg serve --pack-max-blob-mib")
                return (f"an object of {size} bytes" in text and message in text
                        and (flag in text if kind == "blob" else "--pack-max-blob-mib" not in text)
                        and oid not in text and tip not in text and "retry the fetch" not in text)
            row["ok"] = (drained == 0 and export.returncode != 0 and clone.returncode != 0
                         and not pack.exists() and not copy.exists()
                         and explained(export.stderr, "export") and explained(clone.stderr, "serve"))
        elif export.returncode == clone.returncode == 0 and pack.is_file() and copy.is_dir():
            unpack = work / "unpack.git"
            checked([*init, unpack], env)
            with pack.open("rb") as stream:
                checked([git, "index-pack", "--stdin", "--strict"], env, unpack, stdin=stream)
            checked([git, "fsck", "--full", "--strict"], env, copy)
            row["ok"] = (drained == 0
                         and checked([git, "rev-parse", "refs/heads/main"], env, copy).stdout.strip() == tip
                         and checked([git, "rev-parse", spec], env, copy).stdout.strip() == oid
                         and checked([git, "cat-file", "-t", tip], env, unpack).stdout.strip() == "commit"
                         and checked([git, "cat-file", "-t", oid], env, unpack).stdout.strip() == kind)
        else:
            row["ok"] = False
        if not row["ok"]:
            row["diagnostic"] = (export.stderr + clone.stderr).replace(token, "[redacted]")[-2000:]
    return {"tip": tip, "oid": oid, "size": size, "cases": rows}


def main() -> int:
    fg, work, summary_path = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    git_bin = os.environ["GIT_ORACLE_BIN"]
    work.mkdir(parents=True, exist_ok=True)
    home = work / "home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_HTTP_USER_AGENT": "frankengit-e2e-ceiling (+https://github.com/Dicklesworthstone/frankengit)",
        "GIT_AUTHOR_NAME": "Ceiling Tester",
        "GIT_AUTHOR_EMAIL": "ceiling@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "Ceiling Tester",
        "GIT_COMMITTER_EMAIL": "ceiling@example.invalid",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    # Relocated pinned Git installs can use a separate HTTP helper directory.
    if os.environ.get("GIT_EXEC_PATH"):
        env["GIT_EXEC_PATH"] = os.environ["GIT_EXEC_PATH"]
    facts = {}
    record = {"git_version": checked([git_bin, "--version"], env).stdout.strip()}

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
    checked([git_bin, "init", "-q", "-b", "main", str(client)], env)
    line = b"stored object ceiling line %08d\n"
    body = bytearray()
    index = 0
    while len(body) < BLOB_BYTES:
        body += line % index
        index += 1
    del body[BLOB_BYTES:]
    (client / "big.bin").write_bytes(body)
    (client / "README.txt").write_text("small\n")
    checked([git_bin, "-C", str(client), "add", "big.bin", "README.txt"], env)
    checked([git_bin, "-C", str(client), "commit", "-qm", "one blob over 32 MiB"], env)
    tip = checked([git_bin, "-C", str(client), "rev-parse", "HEAD"], env).stdout.strip()
    big = checked([git_bin, "-C", str(client), "rev-parse", "HEAD:big.bin"], env).stdout.strip()
    record.update(tip=tip, big_blob=big, big_blob_bytes=BLOB_BYTES)

    # 1. Written under a 64 MiB receive and pack blob ceiling.
    proc, stop, err_log, url = serve(fg, node_dir, cred_file, "write", work, env, [
        "--allow-receive", "--receive-max-input-mib", "64", "--receive-max-expanded-mib", "256",
        "--receive-max-blob-mib", "64", "--pack-max-blob-mib", "64", "--pack-max-expanded-mib", "256",
    ])
    try:
        pushed, ms = run([git_bin, "-C", str(client), "push", url, "main"], client_env(env, url, token))
        record["push"] = {"exit": pushed.returncode, "ms": ms, "stderr": pushed.stderr[-2000:]}
        facts["push_under_64_mib_ceiling_exits_0"] = pushed.returncode == 0
    finally:
        facts["write_server_drains_0"] = drain(proc, stop) == 0

    # 2. The same storage under the default flags: 32 MiB stored-object ceiling.
    proc, stop, err_log, url = serve(fg, node_dir, cred_file, "default", work, env, [])
    try:
        client_settings = client_env(env, url, token)
        listed, ms = run([git_bin, "ls-remote", url], client_settings)
        cloned, clone_ms = run([git_bin, "clone", "-q", url, str(work / "refused-clone")], client_settings)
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
    proc, stop, err_log, url = serve(fg, node_dir, cred_file, "admitting", work, env, [
        "--pack-max-blob-mib", "34", "--pack-max-expanded-mib", "256",
    ])
    clone = work / "clone"
    try:
        cloned, clone_ms = run([git_bin, "clone", "-q", url, str(clone)], client_env(env, url, token))
    finally:
        facts["admitting_server_drains_0"] = drain(proc, stop) == 0
    record["admitting"] = {"clone_exit": cloned.returncode, "clone_ms": clone_ms, "clone_stderr": cloned.stderr[-2000:]}
    facts["admitting_clone_exits_0"] = cloned.returncode == 0
    if cloned.returncode == 0:
        fsck, _ = run([git_bin, "-C", str(clone), "fsck", "--full", "--strict"], env)
        facts["admitting_clone_fsck_clean"] = fsck.returncode == 0
        facts["admitting_clone_has_the_tip_and_blob"] = (
            checked([git_bin, "-C", str(clone), "rev-parse", "HEAD"], env).stdout.strip() == tip
            and checked([git_bin, "-C", str(clone), "rev-parse", "HEAD:big.bin"], env).stdout.strip() == big
            and (clone / "big.bin").read_bytes() == bytes(body)
        )
    else:
        facts["admitting_clone_fsck_clean"] = False
        facts["admitting_clone_has_the_tip_and_blob"] = False

    for fmt in ("sha1", "sha256"):
        for kind in ("tree", "blob"):
            key = f"{fmt}_{kind}"
            record[key] = selected_limit(fg, git_bin, work / key, env, fmt, kind)
            facts[key] = all(row["ok"] for row in record[key]["cases"])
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
  python3 - "$SUMMARY" "$@" <<'PY' || echo missing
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
fge_assert_eq CEILING-018 True "$(query facts sha1_tree)" 'SHA-1 HTTP and export identify the tree buffer limit and preserve the admitted tree'
fge_assert_eq CEILING-019 True "$(query facts sha1_blob)" 'SHA-1 HTTP and export name the applicable blob flag and preserve the admitted blob'
fge_assert_eq CEILING-020 True "$(query facts sha256_tree)" 'SHA-256 HTTP and export identify the tree buffer limit and preserve the admitted tree'
fge_assert_eq CEILING-021 True "$(query facts sha256_blob)" 'SHA-256 HTTP and export name the applicable blob flag and preserve the admitted blob'

if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" stored-object-ceiling-summary; fi
fge_phase teardown
