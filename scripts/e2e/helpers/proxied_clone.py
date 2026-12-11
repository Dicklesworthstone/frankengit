#!/usr/bin/env python3
"""Clone a prepared clone-ladder rung through idle_timeout_proxy.py (frankengit-bqhn).

Starts a separate `fg serve-http` on the rung's storage root with the upload
flags of the public forge serving --repository (a clone_ladder.tsv repository)
plus any --serve-flag, puts the idle-timeout proxy in front
of it, runs a stock `git clone --mirror` through the proxy, and prints one JSON
object: the clone's exit and stderr, the proxy's per-connection records, the
pack fetch's time to first byte and longest silence, the server's logged upload
outcome lines, and (on success) refs/object-set equality and `git fsck --strict`.

usage: proxied_clone.py --fg FG --rung-dir DIR --repository NAME --work DIR --idle-timeout S
                        [--serve-flag FLAG ...] [--wait-for-warmup S] [--no-warmup]
                        [--git GIT [--git-exec-path DIR]] [--timeout S]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clone_ladder as ladder  # noqa: E402

PROXY = Path(__file__).resolve().parent / "idle_timeout_proxy.py"


def merged_flags(base: tuple[str, ...], extra: list[str]) -> tuple[str, ...]:
    """The forge's (flag, value) pairs, with --serve-flag pairs replacing a flag's value.

    fg refuses a repeated flag, so an override (say a shorter --session-timeout-secs)
    must replace the forge's value rather than follow it.
    """
    if len(base) % 2 or len(extra) % 2:
        raise SystemExit("serve flags are flag/value pairs; give --serve-flag twice per flag")
    pairs = dict(zip(base[0::2], base[1::2]))
    for flag, value in zip(extra[0::2], extra[1::2]):
        pairs[flag] = value
    return tuple(item for pair in pairs.items() for item in pair)


def read_warmup_records(stderr_path: Path) -> list[dict]:
    records = []
    if not stderr_path.exists():
        return records
    for line in stderr_path.read_text(errors="replace").splitlines():
        if "\"visible_projection_warmup\"" not in line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "visible_projection_warmup":
            records.append(event)
    return records


def wait_for_startup_warmup(stderr_path: Path, timeout_s: float, proc: subprocess.Popen) -> dict | None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        for record in read_warmup_records(stderr_path):
            if record.get("trigger") == "startup":
                return record
        if proc.poll() is not None:
            return None
        time.sleep(0.05)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--fg", required=True)
    parser.add_argument("--rung-dir", required=True)
    parser.add_argument("--repository", required=True,
                        help="manifest repository whose live forge flags to serve with")
    parser.add_argument("--work", required=True)
    parser.add_argument("--idle-timeout", required=True)
    parser.add_argument("--serve-flag", action="append", default=[])
    parser.add_argument("--wait-for-warmup", type=float, default=None,
                        help="wait up to S seconds for the startup visible_projection_warmup record before cloning")
    parser.add_argument("--no-warmup", action="store_true",
                        help="pass --no-upload-visibility-warmup to fg serve-http")
    parser.add_argument("--git", default="git")
    parser.add_argument("--git-exec-path", help="GIT_EXEC_PATH for a relocated --git (its HTTP helper)")
    parser.add_argument("--timeout", type=float, default=1800)
    args = parser.parse_args(argv)

    rung_dir, work = Path(args.rung_dir), Path(args.work)
    work.mkdir(parents=True, exist_ok=False)
    prep = json.loads((rung_dir / "prepare.json").read_text())
    ids = ladder.RepoIds.from_preparation(prep)
    ids.validate()
    git = ladder.GitClient(args.git, args.git_exec_path, work)
    expected_refs = ladder.read_expected_refs(rung_dir)
    flags = merged_flags(ladder.serve_flags(args.repository), args.serve_flag)
    if args.no_warmup:
        flags = flags + ("--no-upload-visibility-warmup",)
    server = ladder.start_server(args.fg, rung_dir / "storage", work, "127.0.0.1:0", flags, ids)
    authority, _, path = server.url.split("://", 1)[1].partition("/")
    upstream_port = authority.rsplit(":", 1)[1]
    proxy_log = work / "proxy.ndjson"
    proxy = subprocess.Popen([sys.executable, str(PROXY), "--upstream", f"127.0.0.1:{upstream_port}",
                              "--idle-timeout", args.idle_timeout, "--log", str(proxy_log),
                              "--stop-file", str(work / "proxy.stop")],
                             stdout=subprocess.PIPE, text=True)
    result: dict = {"serve_flags": list(flags), "idle_timeout_s": float(args.idle_timeout)}
    try:
        if args.wait_for_warmup is not None:
            wait_started = time.monotonic()
            startup_record = wait_for_startup_warmup(
                server.stderr_path, args.wait_for_warmup, server.process
            )
            result["warmup_wait_ms"] = int((time.monotonic() - wait_started) * 1000)
            result["startup_warmup"] = startup_record
        proxy_port = json.loads(proxy.stdout.readline())["port"]
        remote = f"http://git:{server.token}@127.0.0.1:{proxy_port}/{path}"
        mirror = work / "mirror.git"
        start = time.monotonic()
        try:
            done = git.run("clone", "--mirror", "--quiet", remote, str(mirror), check=False,
                           timeout=args.timeout)
            result.update(clone_exit=done.returncode, clone_stderr_tail=done.stderr[-600:])
        except subprocess.TimeoutExpired:
            result.update(clone_exit=None, clone_stderr_tail="timeout")
        result["clone_elapsed_ms"] = int((time.monotonic() - start) * 1000)
        if result["clone_exit"] == 0:
            result["refs_equal"] = ladder.refs_of(git, mirror) == expected_refs
            source = Path(prep["source_git_dir"])
            tips = sorted(set(expected_refs.values()))
            result["objects_equal"] = (ladder.object_set_digest(git, mirror, [])
                                       == ladder.object_set_digest(git, source, tips))
            fsck_clean, fsck_result = ladder.fsck_strict(git, mirror, args.timeout)
            result["fsck_result"] = fsck_result
    finally:
        (work / "proxy.stop").write_text("")
        # How long the server takes to drain once asked: a preparation the client
        # abandoned must stop, not run to completion first.
        stopping = time.monotonic()
        result["server_exit"] = ladder.stop_server(server)
        result["server_stop_ms"] = int((time.monotonic() - stopping) * 1000)
        try:
            proxy.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proxy.kill()
    records = [json.loads(line) for line in proxy_log.read_text().splitlines()] if proxy_log.exists() else []
    result["proxy"] = records
    # The pack fetch is the connection that carried the most request bytes;
    # discovery/ls-refs connections are the earlier connections on the clone.
    fetch = max(records, key=lambda r: r["bytes_up"], default=None)
    result["fetch"] = fetch
    result["discovery"] = [r for r in records if r is not fetch]
    server_log = server.stderr_path.read_text(errors="replace")
    result["server_upload_lines"] = [m.group(0) for m in ladder.UPLOAD_CAUSE.finditer(server_log)]
    result["warmup_records"] = read_warmup_records(server.stderr_path)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
