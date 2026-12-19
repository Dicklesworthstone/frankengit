#!/usr/bin/env bash
# End-to-end verification of live `fg serve-http --repositories-file` catalog reload
# without restart (frankengit-epic-zy8q.67, frankengit-mdbx).
#
# Exercises real `fg` (via FG_BIN) and stock `git`:
#   - continuous stock `git clone` and `git push` loop on route A throughout reloads
#   - invalid reload refused (`catalog_reload_refused`) while A keeps serving
#   - valid add of route B via `--reload-file` while a large push on route A is
#     provably in flight (`in_flight >= 1`) -> route A's push commits cleanly and
#     route B serves stock git clone + push
#   - removal of route B via Unix `SIGHUP` while a large push on B is provably
#     in flight (`in_flight >= 1`) -> in-flight push commits or settles with
#     recoverable canonical outcome, B's open file descriptors release after
#     drain while A's remain open, and subsequent requests to B answer
#     identically to an unconfigured path
#   - re-add of exact route B path with a fresh incarnation -> new incarnation serves,
#     old incarnation token is refused
#   - zero route paths, filesystem paths, or identities in any reload JSON event

set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init transport-catalog-reload
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.67,frankengit-mdbx"
fge_context evidence_class "e2e_binary_stock_client"
fge_context non_claim "Exercises real fg serve-http --repositories-file on loopback with stock git clones and pushes across --reload-file and Unix SIGHUP catalog reloads (invalid refusal, add, remove under in-flight push, incarnation replacement); non-Unix platforms and >64-route table boundary are additionally covered by Rust unit/integration tests."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd RELOAD-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"

WORK_DIR="$(fge_tempdir catalog-reload)"
SUMMARY_JSON="$WORK_DIR/summary.json"
CAMPAIGN_LOG="$WORK_DIR/campaign.ndjson"

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 python3 - "$REPO_ROOT" "$FG_BIN" "$WORK_DIR" "$SUMMARY_JSON" "$CAMPAIGN_LOG" <<'PY'
import hashlib
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

IN_FLIGHT_BLOB_BYTES = int(os.environ.get("FG_RELOAD_INFLIGHT_MIB", "128")) * 1024 * 1024

repo_root = Path(sys.argv[1])
fg_bin = Path(sys.argv[2])
work = Path(sys.argv[3])
summary_path = Path(sys.argv[4])
log_path = Path(sys.argv[5])

try:
    sha = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
except Exception:
    sha = "unknown"

logs = []


def emit(
    *,
    reload_generation: int,
    routes_before: int,
    routes_after: int,
    added: int,
    removed: int,
    in_flight: int,
    stage: str,
    outcome: str,
    refusal_cause,
    elapsed_ms: int,
):
    logs.append(
        {
            "sha": sha,
            "reload_generation": reload_generation,
            "routes_before": routes_before,
            "routes_after": routes_after,
            "added": added,
            "removed": removed,
            "in_flight": in_flight,
            "stage": stage,
            "outcome": outcome,
            "refusal_cause": refusal_cause,
            "elapsed_ms": elapsed_ms,
        }
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_private(path: Path, text: str) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def replace_private(dest: Path, tag: str, text: str) -> None:
    tmp = work / f".tmp-{tag}"
    if tmp.exists():
        tmp.unlink()
    write_private(tmp, text)
    os.replace(tmp, dest)


def make_repo(name: str, route: str, tenant_hex: str, repo_hex: str, token: str, fmt: str):
    root = work / f"repo-{name}"
    root.mkdir(mode=0o700)
    subprocess.run(
        [str(fg_bin), "init", str(root), tenant_hex, repo_hex, fmt],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    hdr = subprocess.check_output(
        [
            str(fg_bin),
            "serve-http",
            str(root),
            tenant_hex,
            repo_hex,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ],
        text=True,
    ).strip().splitlines()[-1]
    incarnation = hdr.split()[-1]
    creds = work / f"{name}.credentials"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    principal = "44" * 16
    write_private(creds, f"{hdr}\n{digest} {principal} read,receive\n")
    row = f"{route} {root} {tenant_hex} {repo_hex} {incarnation} {creds} receive,outcomes -"
    return {
        "name": name,
        "route": route,
        "root": root,
        "tenant": tenant_hex,
        "repo": repo_hex,
        "incarnation": incarnation,
        "creds": creds,
        "token": token,
        "row": row,
        "fmt": fmt,
    }


def git_env(token: str) -> dict:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Reload Test",
            "GIT_AUTHOR_EMAIL": "reload@example.invalid",
            "GIT_COMMITTER_NAME": "Reload Test",
            "GIT_COMMITTER_EMAIL": "reload@example.invalid",
        }
    )
    return env


def git_url(port: int, route: str, token: str) -> str:
    return f"http://fg:{token}@127.0.0.1:{port}{route}"


def raw_info_refs(port: int, route: str, token: str) -> tuple[int, str]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{route}/info/refs?service=git-upload-pack",
        headers={
            "Authorization": f"Bearer {token}",
            "Git-Protocol": "version=2",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def seed_and_push_commit(url: str, token: str, branch: str, filename: str, content: str, clone_dir: Path, fmt: str = "sha1") -> str:
    env = git_env(token)
    subprocess.run(
        ["git", "init", f"--object-format={fmt}", "-b", branch, str(clone_dir)],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    (clone_dir / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(clone_dir), "add", filename], check=True, env=env)
    subprocess.run(
        ["git", "-C", str(clone_dir), "commit", "-m", f"commit {filename}"],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
    )
    tip = subprocess.check_output(
        ["git", "-C", str(clone_dir), "rev-parse", "HEAD"], text=True, env=env
    ).strip()
    subprocess.run(
        ["git", "-C", str(clone_dir), "remote", "add", "origin", url], check=True, env=env
    )
    subprocess.run(
        ["git", "-C", str(clone_dir), "push", "origin", f"HEAD:refs/heads/{branch}"],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    return tip


repo_a = make_repo("alpha", "/team/alpha.git", "11" * 16, "22" * 16, "a" * 64, "sha1")
repo_b1 = make_repo("beta1", "/team/beta.git", "33" * 16, "22" * 16, "b" * 64, "sha1")
repo_b2 = make_repo("beta2", "/team/beta.git", "55" * 16, "22" * 16, "c" * 64, "sha256")

table = work / "http-repositories"
write_private(table, f"frankengit-http-repositories-v1\n{repo_a['row']}\n")
stop_file = work / "http.stop"
reload_file = work / "http.reload"
port = free_port()

fg_proc = subprocess.Popen(
    [
        str(fg_bin),
        "serve-http",
        f"127.0.0.1:{port}",
        "--trusted-local",
        "--repositories-file",
        str(table),
        "--allow-receive",
        "--allow-outcomes",
        "--max-in-flight",
        "8",
        "--session-timeout-secs",
        "300",
        "--processing-timeout-secs",
        "300",
        "--receive-max-input-mib",
        "256",
        "--receive-max-expanded-mib",
        "512",
        "--receive-max-blob-mib",
        "256",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--reload-file",
        str(reload_file),
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)

stderr_events = []
stderr_cond = threading.Condition()


def pump_stderr():
    assert fg_proc.stderr is not None
    for line in fg_proc.stderr:
        line = line.strip()
        if not line:
            continue
        with stderr_cond:
            stderr_events.append(line)
            stderr_cond.notify_all()


stderr_thread = threading.Thread(target=pump_stderr, daemon=True)
stderr_thread.start()


def wait_reload_event(expected_type: str, start_idx: int) -> tuple[dict, int]:
    deadline = time.monotonic() + 15.0
    idx = start_idx
    with stderr_cond:
        while time.monotonic() < deadline:
            while idx < len(stderr_events):
                raw = stderr_events[idx]
                idx += 1
                if raw.startswith("{"):
                    try:
                        ev = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("type") == expected_type:
                        return ev, idx
            stderr_cond.wait(timeout=0.1)
    raise RuntimeError(f"timed out waiting for {expected_type}; events={stderr_events}")


def count_fds_under(pid: int, root: Path) -> int:
    """Count open file descriptors in /proc/<pid>/fd resolving inside `root`."""
    prefix = os.path.realpath(str(root))
    if not prefix.endswith(os.sep):
        prefix += os.sep
    fd_dir = Path(f"/proc/{pid}/fd")
    if not fd_dir.is_dir():
        return -1
    count = 0
    for entry in fd_dir.iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith(prefix) or target.rstrip(" (deleted)").startswith(prefix):
            count += 1
    return count


def wait_for_fds_released(pid: int, root: Path, timeout_s: float = 10.0) -> int:
    deadline = time.monotonic() + timeout_s
    last = count_fds_under(pid, root)
    while last > 0 and time.monotonic() < deadline:
        time.sleep(0.05)
        last = count_fds_under(pid, root)
    return last


def start_in_flight_push_and_wait_for_wire(
    repo_dir: Path,
    refspec: str,
    env: dict,
    timeout_s: float = 120.0,
) -> tuple[subprocess.Popen, list[bytes]]:
    """Start `git push --progress` and block until `Writing objects: 100%` is
    observed on unbuffered stderr (meaning the full multi-hundred-MiB pack is
    on the wire to fg and fg is actively receiving/admitting it).
    """
    proc = subprocess.Popen(
        [
            "git",
            "-C",
            str(repo_dir),
            "-c",
            "pack.compression=0",
            "-c",
            "core.compression=0",
            "push",
            "--progress",
            "origin",
            refspec,
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert proc.stderr is not None
    fd = proc.stderr.fileno()
    chunks: list[bytes] = []
    seen = b""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.1)
        if ready:
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
            seen += data
            if b"Writing objects: 100%" in seen:
                return proc, chunks
        elif proc.poll() is not None:
            break
    # Drain any remaining stderr for diagnostics before failing.
    try:
        rest = proc.stderr.read()
        if rest:
            chunks.append(rest)
    except Exception:
        pass
    raise RuntimeError(
        f"git push did not emit 'Writing objects: 100%' before exit/timeout "
        f"(rc={proc.poll()}): {b''.join(chunks).decode('utf-8', errors='replace')[-800:]}"
    )


def finish_push(proc: subprocess.Popen, prior_chunks: list[bytes], timeout_s: float = 180.0) -> tuple[int, str]:
    assert proc.stderr is not None
    rest = proc.stderr.read()
    proc.wait(timeout=timeout_s)
    text = (b"".join(prior_chunks) + (rest or b"")).decode("utf-8", errors="replace")
    return proc.returncode, text


def prepare_large_push_commit(clone_dir: Path, filename: str, env: dict, message: str) -> str:
    payload_path = clone_dir / filename
    remaining = IN_FLIGHT_BLOB_BYTES
    with payload_path.open("wb") as fh:
        while remaining > 0:
            chunk = min(remaining, 8 * 1024 * 1024)
            fh.write(os.urandom(chunk))
            remaining -= chunk
    subprocess.run(["git", "-C", str(clone_dir), "add", filename], check=True, env=env)
    subprocess.run(
        ["git", "-C", str(clone_dir), "commit", "-q", "-m", message],
        check=True,
        env=env,
    )
    return subprocess.check_output(
        ["git", "-C", str(clone_dir), "rev-parse", "HEAD"], text=True, env=env
    ).strip()


a_stop = threading.Event()
a_pause_push = threading.Event()
a_push_lock = threading.Lock()
a_ops_ok = 0
a_ops_err = []
a_ops_lock = threading.Lock()
a_url = git_url(port, repo_a["route"], repo_a["token"])

try:
    assert fg_proc.stdout is not None
    ready = json.loads(fg_proc.stdout.readline().strip())
    assert ready.get("type") == "smart_http_listening", ready
    assert ready.get("repositories") == 1, ready

    # Seed initial commit on route A so continuous clones + pushes run against real history.
    seed_a = work / "seed-a"
    seed_tip_a = seed_and_push_commit(a_url, repo_a["token"], "main", "init.txt", "alpha-0\n", seed_a, "sha1")

    # Continuous stock git clone + push worker on route A.
    def route_a_worker():
        global a_ops_ok
        env = git_env(repo_a["token"])
        seq = 0
        while not a_stop.is_set():
            seq += 1
            step_dir = work / f"a-cycle-{seq}"
            try:
                subprocess.run(
                    [
                        "git",
                        "clone",
                        "--quiet",
                        "--single-branch",
                        "--branch",
                        "main",
                        a_url,
                        str(step_dir),
                    ],
                    check=True,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                if not a_pause_push.is_set():
                    with a_push_lock:
                        if not a_pause_push.is_set():
                            (step_dir / f"tick-{seq}.txt").write_text(f"tick-{seq}\n", encoding="utf-8")
                            subprocess.run(["git", "-C", str(step_dir), "add", f"tick-{seq}.txt"], check=True, env=env)
                            subprocess.run(
                                ["git", "-C", str(step_dir), "commit", "-q", "-m", f"tick {seq}"],
                                check=True,
                                env=env,
                            )
                            subprocess.run(
                                ["git", "-C", str(step_dir), "push", "-q", "origin", "main"],
                                check=True,
                                env=env,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE,
                                text=True,
                            )
                with a_ops_lock:
                    a_ops_ok += 1
            except Exception as exc:
                with a_ops_lock:
                    a_ops_err.append(f"cycle {seq}: {exc}")
            finally:
                shutil.rmtree(step_dir, ignore_errors=True)

    worker_a = threading.Thread(target=route_a_worker)
    worker_a.start()

    # Wait until at least 2 clone+push cycles on A have succeeded.
    wait_start = time.monotonic()
    while time.monotonic() - wait_start < 30.0:
        with a_ops_lock:
            if a_ops_ok >= 2 or a_ops_err:
                break
        time.sleep(0.05)
    assert not a_ops_err, f"route A failed before reloads: {a_ops_err}"
    assert a_ops_ok >= 2, f"route A did not advance before reloads ({a_ops_ok})"

    # Baseline unconfigured response comparison.
    unconfigured_resp = raw_info_refs(port, "/team/never.git", repo_b1["token"])
    b_unconfigured_before = raw_info_refs(port, repo_b1["route"], repo_b1["token"])
    assert b_unconfigured_before == unconfigured_resp, (b_unconfigured_before, unconfigured_resp)

    ev_idx = 0

    # Stage 1: Invalid reload (bad header) refused while A keeps serving.
    replace_private(table, "invalid", "not-a-valid-header\n")
    t0 = time.monotonic()
    reload_file.write_text("reload-1-invalid\n", encoding="utf-8")
    refused_ev, ev_idx = wait_reload_event("catalog_reload_refused", ev_idx)
    assert refused_ev["cause"] == "invalid_table_syntax", refused_ev
    assert refused_ev["reload_generation"] == 0, refused_ev
    emit(
        reload_generation=refused_ev["reload_generation"],
        routes_before=refused_ev["routes_before"],
        routes_after=refused_ev["routes_before"],
        added=0,
        removed=0,
        in_flight=refused_ev["in_flight"],
        stage="invalid_reload",
        outcome="refused",
        refusal_cause=refused_ev["cause"],
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    assert raw_info_refs(port, repo_b1["route"], repo_b1["token"]) == unconfigured_resp

    # Stage 2: Valid add of route B1 via --reload-file while a large push on
    # route A is provably in flight (exercises acceptance 1: in-flight requests
    # on other routes complete cleanly across the swap). Pause worker_a's own
    # pushes briefly and wait for any active worker_a push to finish (its clones
    # keep running) so route A's single 128 MiB push does not contend on
    # authority-head CAS with worker_a.
    a_pause_push.set()
    with a_push_lock:
        pass
    try:
        a_inflight_clone = work / "clone-a-inflight"
        env_a = git_env(repo_a["token"])
        subprocess.run(
            [
                "git",
                "clone",
                "--quiet",
                "--single-branch",
                "--branch",
                "main",
                a_url,
                str(a_inflight_clone),
            ],
            check=True,
            env=env_a,
        )
        subprocess.run(
            ["git", "-C", str(a_inflight_clone), "checkout", "-q", "-b", "in-flight-add"],
            check=True,
            env=env_a,
        )
        a_in_flight_tip = prepare_large_push_commit(
            a_inflight_clone, "in-flight-add.bin", env_a, "in-flight route A push during add swap"
        )
        replace_private(
            table,
            "add-b1",
            f"frankengit-http-repositories-v1\n{repo_a['row']}\n{repo_b1['row']}\n",
        )
        t0 = time.monotonic()
        a_push_proc, a_push_chunks = start_in_flight_push_and_wait_for_wire(
            a_inflight_clone, "HEAD:refs/heads/in-flight-add", env_a
        )
        reload_file.write_text("reload-2-add-b1-payload\n", encoding="utf-8")
        add_ev, ev_idx = wait_reload_event("catalog_reloaded", ev_idx)
        a_push_rc, a_push_stderr = finish_push(a_push_proc, a_push_chunks)
    finally:
        a_pause_push.clear()
    assert add_ev["reload_generation"] == 1, add_ev
    assert add_ev["routes_before"] == 1 and add_ev["routes_after"] == 2, add_ev
    assert add_ev["added"] == 1 and add_ev["removed"] == 0, add_ev
    assert add_ev["in_flight"] >= 1, (
        f"add swap must observe route A push in flight (expected in_flight >= 1): {add_ev}"
    )
    assert a_push_rc == 0, (
        f"in-flight push on kept route A must complete across add swap (rc={a_push_rc}): {a_push_stderr[-600:]}; stderr={stderr_events[-8:]}"
    )
    canonical_a_head = subprocess.check_output(
        [
            str(fg_bin),
            "refs",
            str(repo_a["root"]),
            repo_a["tenant"],
            repo_a["repo"],
            "--trusted-local",
        ],
        text=True,
    )
    assert a_in_flight_tip in canonical_a_head, canonical_a_head
    emit(
        reload_generation=add_ev["reload_generation"],
        routes_before=add_ev["routes_before"],
        routes_after=add_ev["routes_after"],
        added=add_ev["added"],
        removed=add_ev["removed"],
        in_flight=add_ev["in_flight"],
        stage="add_route_b",
        outcome="pass",
        refusal_cause=None,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Stock git push + clone on newly added route B1.
    b1_url = git_url(port, repo_b1["route"], repo_b1["token"])
    b1_tip = seed_and_push_commit(b1_url, repo_b1["token"], "main", "b1.txt", "beta-1\n", work / "seed-b1", "sha1")
    b1_clone = work / "clone-b1"
    subprocess.run(
        ["git", "clone", "--quiet", b1_url, str(b1_clone)],
        check=True,
        env=git_env(repo_b1["token"]),
    )
    b1_cloned_tip = subprocess.check_output(
        ["git", "-C", str(b1_clone), "rev-parse", "HEAD"], text=True
    ).strip()
    assert b1_cloned_tip == b1_tip

    b1_fds_before = count_fds_under(fg_proc.pid, repo_b1["root"])
    a_fds_before = count_fds_under(fg_proc.pid, repo_a["root"])
    if b1_fds_before >= 0:
        assert b1_fds_before >= 1, f"expected open FDs under active route B1 root before removal: {b1_fds_before}"
        assert a_fds_before >= 1, f"expected open FDs under kept route A root before removal: {a_fds_before}"

    # Stage 3: Start a large push on B1, wait until `Writing objects: 100%`
    # confirms the pack is on the wire to fg, then remove B1 via SIGHUP.
    env_b1 = git_env(repo_b1["token"])
    in_flight_tip = prepare_large_push_commit(
        b1_clone, "in-flight.bin", env_b1, "in-flight push during route B1 removal"
    )

    replace_private(table, "remove-b1", f"frankengit-http-repositories-v1\n{repo_a['row']}\n")
    t0 = time.monotonic()
    push_proc, push_chunks = start_in_flight_push_and_wait_for_wire(
        b1_clone, "main", env_b1
    )
    # Trigger SIGHUP while fg is actively receiving/admitting B1's pack.
    os.kill(fg_proc.pid, signal.SIGHUP)
    rem_ev, ev_idx = wait_reload_event("catalog_reloaded", ev_idx)
    push_rc, push_stderr = finish_push(push_proc, push_chunks)
    assert rem_ev["reload_generation"] == 2, rem_ev
    assert rem_ev["routes_before"] == 2 and rem_ev["routes_after"] == 1, rem_ev
    assert rem_ev["added"] == 0 and rem_ev["removed"] == 1, rem_ev
    assert rem_ev["in_flight"] >= 1, (
        f"removal swap must observe B1 push in flight (expected in_flight >= 1, got 0): {rem_ev}"
    )

    # Verify canonical state of B1 is exact (either previous tip or committed in-flight tip).
    canonical_b1_head = subprocess.check_output(
        [
            str(fg_bin),
            "refs",
            str(repo_b1["root"]),
            repo_b1["tenant"],
            repo_b1["repo"],
            "--trusted-local",
        ],
        text=True,
    )
    if push_rc == 0:
        assert in_flight_tip in canonical_b1_head, canonical_b1_head
        in_flight_outcome = "committed"
    else:
        assert (b1_tip in canonical_b1_head) or (in_flight_tip in canonical_b1_head), canonical_b1_head
        in_flight_outcome = "refused_recoverable"

    # Verify fg releases the removed route's open file descriptors once the
    # in-flight request drains, while kept route A retains its pooled FDs.
    b1_fds_after = wait_for_fds_released(fg_proc.pid, repo_b1["root"])
    a_fds_after = count_fds_under(fg_proc.pid, repo_a["root"])
    if b1_fds_before >= 0:
        assert b1_fds_after == 0, (
            f"removed route B1 retained {b1_fds_after} open FDs after drain (before={b1_fds_before})"
        )
        assert a_fds_after >= 1, (
            f"positive control failed: kept route A has {a_fds_after} open FDs after removal"
        )

    # After removal, B must answer identically to an unconfigured path.
    b_unconfigured_after = raw_info_refs(port, repo_b1["route"], repo_b1["token"])
    assert b_unconfigured_after == unconfigured_resp, (b_unconfigured_after, unconfigured_resp)
    emit(
        reload_generation=rem_ev["reload_generation"],
        routes_before=rem_ev["routes_before"],
        routes_after=rem_ev["routes_after"],
        added=rem_ev["added"],
        removed=rem_ev["removed"],
        in_flight=rem_ev["in_flight"],
        stage=f"remove_route_b_{in_flight_outcome}",
        outcome="pass",
        refusal_cause=None,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Stage 4: Re-add `/team/beta.git` with a brand-new SHA-256 incarnation (B2).
    replace_private(
        table,
        "readd-b2",
        f"frankengit-http-repositories-v1\n{repo_a['row']}\n{repo_b2['row']}\n",
    )
    t0 = time.monotonic()
    os.kill(fg_proc.pid, signal.SIGHUP)
    readd_ev, ev_idx = wait_reload_event("catalog_reloaded", ev_idx)
    assert readd_ev["reload_generation"] == 3, readd_ev
    assert readd_ev["routes_after"] == 2 and readd_ev["added"] == 1 and readd_ev["removed"] == 0
    b2_url = git_url(port, repo_b2["route"], repo_b2["token"])
    b2_tip = seed_and_push_commit(b2_url, repo_b2["token"], "main", "b2.txt", "beta-2-sha256\n", work / "seed-b2", "sha256")
    assert len(b2_tip) == 64, b2_tip
    # Old B1 token must be refused (401) against the new incarnation.
    old_tok_status, _ = raw_info_refs(port, repo_b2["route"], repo_b1["token"])
    assert old_tok_status == 401, old_tok_status
    emit(
        reload_generation=readd_ev["reload_generation"],
        routes_before=readd_ev["routes_before"],
        routes_after=readd_ev["routes_after"],
        added=readd_ev["added"],
        removed=readd_ev["removed"],
        in_flight=readd_ev["in_flight"],
        stage="readd_new_incarnation",
        outcome="pass",
        refusal_cause=None,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # Stop continuous route A worker and verify zero errors across all reloads.
    a_stop.set()
    worker_a.join(timeout=30)
    assert not worker_a.is_alive(), "route A worker hung"
    assert not a_ops_err, f"route A errors during reloads: {a_ops_err}"
    assert a_ops_ok >= 3, f"expected >= 3 route A cycles, got {a_ops_ok}"

    # Stop listener cleanly via stop file.
    stop_file.write_text("stop\n", encoding="utf-8")
    fg_proc.wait(timeout=20)
    assert fg_proc.returncode == 0, f"fg exited with {fg_proc.returncode}"
    stderr_thread.join(timeout=5)

    # Privacy/non-disclosure audit on every reload event emitted on stderr.
    leaked = []
    sensitive = [
        repo_a["route"],
        repo_b1["route"],
        str(work),
        repo_a["tenant"],
        repo_b1["tenant"],
        repo_b2["tenant"],
        repo_a["incarnation"],
        repo_b1["incarnation"],
        repo_b2["incarnation"],
        repo_a["token"],
        repo_b1["token"],
        repo_b2["token"],
    ]
    for ev_raw in stderr_events:
        if "catalog_reload" in ev_raw:
            for needle in sensitive:
                if needle in ev_raw:
                    leaked.append((needle, ev_raw))
    assert not leaked, f"reload event disclosed sensitive data: {leaked}"

    summary_path.write_text(
        json.dumps(
            {
                "route_a_cycles_ok": a_ops_ok,
                "route_a_errors": a_ops_err,
                "add_in_flight": add_ev["in_flight"],
                "remove_in_flight": rem_ev["in_flight"],
                "in_flight_a_tip": a_in_flight_tip,
                "in_flight_b1_outcome": in_flight_outcome,
                "in_flight_b1_old_tip": b1_tip,
                "in_flight_b1_new_tip": in_flight_tip,
                "b1_fds_before": b1_fds_before,
                "b1_fds_after": b1_fds_after,
                "a_fds_before": a_fds_before,
                "a_fds_after": a_fds_after,
                "b2_sha256_tip_len": len(b2_tip),
                "old_b1_token_status_on_b2": old_tok_status,
                "leaked_reload_events": leaked,
                "reload_events_observed": sum(1 for e in stderr_events if "catalog_reload" in e),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    log_path.write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in logs) + "\n",
        encoding="utf-8",
    )
finally:
    a_stop.set()
    if fg_proc.poll() is None:
        fg_proc.terminate()
        try:
            fg_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fg_proc.kill()
PY
CAMPAIGN_RC=$?
set -e
fge_assert_exit RELOAD-002 0 "$CAMPAIGN_RC" 'live fg serve-http catalog reload under continuous stock git load (refuse invalid, add, remove with in-flight push, re-add new incarnation, zero disclosure) passed'
fge_assert_cmd RELOAD-003 'summary and NDJSON campaign logs were written' test -s "$SUMMARY_JSON" -a -s "$CAMPAIGN_LOG"

fge_artifact "$SUMMARY_JSON" transport-catalog-reload-summary
fge_artifact "$CAMPAIGN_LOG" transport-catalog-reload-ndjson
fge_phase teardown
