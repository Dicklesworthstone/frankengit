#!/usr/bin/env python3
"""Live multi-process E2E harness for frankengit-rs36 (`fgit-authorityd` cluster).

Launches:
  - 3 real `fgit-authorityd` consensus replica OS processes on distinct loopback
    ports with durable WAL directories;
  - 2 real `fg serve-http` OS nodes (one SHA-1 repository, one SHA-256 repository)
    with `--allow-receive --allow-issues --allow-outcomes --allow-source`.

Concurrently drives:
  - real stock `git push` commits to BOTH SHA-1 and SHA-256 `fg serve-http` nodes;
  - real forge issue creation (`POST /api/v1/issues`) on BOTH nodes;
  - real linearizable clustered `fgit-authorityd` head CAS transitions binding
    every pushed commit OID and forge issue number into the replicated cluster;
  - mid-flight REAL `SIGKILL` of the active `fgit-authorityd` leader OS process!

Verifies:
  1. Automatic election of a new `fgit-authorityd` leader in a strictly higher term;
  2. Zero lost committed clustered head generations and zero split-brain;
  3. Restarting the killed `fgit-authorityd` replica catches up cleanly from WAL;
  4. `fg doctor` passes cleanly on both SHA-1 and SHA-256 nodes with every pushed
     commit and forge issue intact;
  5. Clean `request -> drain -> finalize` shutdown of all 3 `fgit-authorityd`
     daemons and both `fg serve-http` nodes (exit code 0, zero orphan processes).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TENANT = "11" * 16
REPO_SHA1 = "22" * 16
REPO_SHA256 = "33" * 16
PRINCIPAL = "44" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def reserve_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_checked(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> str:
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=90,
    )
    if res.returncode != 0:
        raise AssertionError(
            f"command failed (exit {res.returncode}): {cmd}\n"
            f"stdout:\n{res.stdout[-2000:]}\nstderr:\n{res.stderr[-2000:]}"
        )
    return res.stdout.strip()


def run_json(cmd: list[str], env: dict[str, str]) -> dict:
    out = run_checked(cmd, env)
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise AssertionError(f"no JSON object in output of {cmd}: {out!r}")


def http_post_issue(base_url: str, token: str, number: int, title: str, idem: str) -> dict:
    url = base_url.rstrip("/") + f"/api/v1/issues/{number}/open"
    body = urllib.parse.urlencode(
        {"expected_version": "0", "title": title, "body": f"clustered body {title}"}
    ).encode()
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": idem,
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        require(resp.status in (200, 201), f"issue POST returned {resp.status}")
        return json.loads(resp.read().decode())


def http_get_issues(base_url: str, token: str) -> dict:
    url = base_url.rstrip("/") + "/api/v1/issues"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        require(resp.status == 200, f"issue GET returned {resp.status}")
        return json.loads(resp.read().decode())


def spawn_authorityd(
    bin_path: str,
    node_id: int,
    instance_id: int,
    port: int,
    data_dir: Path,
    stop_file: Path,
    peers_arg: str,
    out_path: Path,
    err_path: Path,
    env: dict[str, str],
) -> subprocess.Popen:
    if stop_file.exists():
        stop_file.unlink()
    data_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [
            bin_path,
            "--node-id",
            str(node_id),
            "--instance-id",
            str(instance_id),
            "--listen",
            f"127.0.0.1:{port}",
            "--data-dir",
            str(data_dir),
            "--peers",
            peers_arg,
            "--stop-file",
            str(stop_file),
        ],
        env=env,
        stdout=out_path.open("w"),
        stderr=err_path.open("w"),
    )
    t0 = time.monotonic()
    while time.monotonic() - t0 < 15:
        require(
            proc.poll() is None,
            f"fgit-authorityd node {node_id} exited early: {err_path.read_text()[-1000:]}",
        )
        txt = out_path.read_text()
        if '"authorityd_listening"' in txt:
            return proc
        time.sleep(0.03)
    raise AssertionError(f"fgit-authorityd node {node_id} did not emit listening JSON")


def setup_fg_http_node(
    fg: str, work_dir: Path, fmt: str, env: dict[str, str]
) -> dict:
    fmt_dir = work_dir / f"http-{fmt}"
    fmt_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(fmt_dir, 0o700)
    node_dir = fmt_dir / "node"
    seed_dir = fmt_dir / "seed"
    work_clone = fmt_dir / "client"
    repo_id = REPO_SHA1 if fmt == "sha1" else REPO_SHA256

    seed_dir.mkdir(parents=True, exist_ok=True)
    git_env = {
        **env,
        "GIT_AUTHOR_NAME": "Cluster Tester",
        "GIT_AUTHOR_EMAIL": "cluster@frankengit.local",
        "GIT_COMMITTER_NAME": "Cluster Tester",
        "GIT_COMMITTER_EMAIL": "cluster@frankengit.local",
    }
    run_checked(["git", "init", f"--object-format={fmt}", "-b", "main", str(seed_dir)], git_env)
    (seed_dir / "README.md").write_text(f"# clustered {fmt}\n")
    run_checked(["git", "add", "README.md"], git_env, cwd=seed_dir)
    run_checked(["git", "commit", "-m", f"seed {fmt}"], git_env, cwd=seed_dir)

    run_checked([fg, "init", str(node_dir), TENANT, repo_id, fmt, "--root-layout", "ref-merkle-v2"], env)
    run_checked([fg, "import", str(node_dir), TENANT, repo_id, PRINCIPAL, f"rs36-seed-{fmt}", str(seed_dir)], env)

    header = run_checked(
        [fg, "serve-http", str(node_dir), TENANT, repo_id, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
        env,
    )
    token = secrets.token_hex(32)
    grants = fmt_dir / "grants"
    with os.fdopen(os.open(grants, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        out.write(
            f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} "
            "read,receive,issues-read,issues-write,outcomes-read\n"
        )

    stop = fmt_dir / "serve.stop"
    out_path = fmt_dir / "serve.out"
    err_path = fmt_dir / "serve.err"
    proc = subprocess.Popen(
        [
            fg,
            "serve-http",
            str(node_dir),
            TENANT,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(grants),
            "--allow-receive",
            "--allow-issues",
            "--allow-outcomes",
            "--allow-source",
            "--continuous",
            "--stop-file",
            str(stop),
        ],
        env=env,
        stdout=out_path.open("w"),
        stderr=err_path.open("w"),
    )

    url = None
    t0 = time.monotonic()
    while url is None and time.monotonic() - t0 < 45:
        require(proc.poll() is None, f"fg serve-http ({fmt}) exited early: {err_path.read_text()[-1000:]}")
        for line in out_path.read_text().splitlines():
            if line.startswith("{") and "smart_http_listening" in line:
                url = json.loads(line)["url"]
        time.sleep(0.05)
    require(url is not None, f"fg serve-http ({fmt}) did not emit readiness URL")

    # Clone from the live fg serve-http node via stock git with Bearer token!
    run_checked(
        [
            "git",
            "-c",
            f"http.extraHeader=Authorization: Bearer {token}",
            "clone",
            url,
            str(work_clone),
        ],
        git_env,
    )
    return {
        "fmt": fmt,
        "repo_id": repo_id,
        "node_dir": node_dir,
        "work_clone": work_clone,
        "url": url,
        "token": token,
        "stop": stop,
        "proc": proc,
        "git_env": git_env,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fg", required=True)
    ap.add_argument("--authorityd", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--report-out", required=True)
    args = ap.parse_args()

    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    instance_id = 3601
    ports = {nid: reserve_free_port() for nid in (1, 2, 3)}
    peers_arg = ",".join(f"{nid}=127.0.0.1:{ports[nid]}" for nid in (1, 2, 3))

    daemons: dict[int, subprocess.Popen | None] = {}
    stop_files = {nid: work_dir / f"auth-{nid}.stop" for nid in (1, 2, 3)}
    data_dirs = {nid: work_dir / f"auth-{nid}-wal" for nid in (1, 2, 3)}
    http_nodes: list[dict] = []

    try:
        # 1. Launch 3 real fgit-authorityd OS processes.
        for nid in (1, 2, 3):
            daemons[nid] = spawn_authorityd(
                args.authorityd,
                nid,
                instance_id,
                ports[nid],
                data_dirs[nid],
                stop_files[nid],
                peers_arg,
                work_dir / f"auth-{nid}.out",
                work_dir / f"auth-{nid}.err",
                env,
            )

        # Wait for initial leader election across the 3 daemons.
        initial_leader = None
        initial_term = 0
        t0 = time.monotonic()
        while time.monotonic() - t0 < 15:
            st = run_json(
                [args.authorityd, "status", "--peers", peers_arg, "--instance-id", str(instance_id)],
                env,
            )
            if st.get("leader_id") is not None:
                leader_entry = next(
                    (n for n in st["nodes"] if n["node_id"] == st["leader_id"] and n.get("reachable")),
                    None,
                )
                if leader_entry and leader_entry.get("commit_index", 0) > 0:
                    initial_leader = int(st["leader_id"])
                    initial_term = int(st["term"])
                    break
            time.sleep(0.05)
        require(initial_leader is not None, "3-node fgit-authorityd cluster failed to elect initial leader")

        # 2. Launch 2 real fg serve-http OS nodes (SHA-1 and SHA-256).
        sha1_node = setup_fg_http_node(args.fg, work_dir, "sha1", env)
        http_nodes.append(sha1_node)
        sha256_node = setup_fg_http_node(args.fg, work_dir, "sha256", env)
        http_nodes.append(sha256_node)

        # 3. Initialize clustered authority heads for both repositories.
        head_keys = {"sha1": "e2e/repo-sha1/head", "sha256": "e2e/repo-sha256/head"}
        for fmt, hkey in head_keys.items():
            init_res = run_json(
                [
                    args.authorityd,
                    "cas-init",
                    "--peers",
                    peers_arg,
                    "--instance-id",
                    str(instance_id),
                    "--key",
                    hkey,
                    "--body",
                    f"{fmt}:genesis",
                ],
                env,
            )
            require(init_res["status"] == "created", f"unexpected cas-init for {fmt}: {init_res}")

        # 4. Run concurrent SHA-1 & SHA-256 workers pushing real Git commits +
        #    creating real forge issues + advancing clustered authority heads,
        #    while SIGKILLing the active fgit-authorityd leader mid-flight!
        progress_lock = threading.Lock()
        committed_records: dict[str, list[dict]] = {"sha1": [], "sha256": []}
        worker_errors: list[str] = []
        kill_completed = threading.Event()
        pre_kill_ready = threading.Event()

        def worker(node_info: dict) -> None:
            fmt = node_info["fmt"]
            hkey = head_keys[fmt]
            clone_dir = node_info["work_clone"]
            git_env = node_info["git_env"]
            url = node_info["url"]
            token = node_info["token"]
            try:
                for step in range(1, 7):
                    # Real stock git commit + push to live fg serve-http!
                    (clone_dir / f"step_{step}.txt").write_text(f"{fmt} step {step}\n")
                    run_checked(["git", "add", f"step_{step}.txt"], git_env, cwd=clone_dir)
                    run_checked(["git", "commit", "-m", f"{fmt} commit {step}"], git_env, cwd=clone_dir)
                    oid = run_checked(["git", "rev-parse", "HEAD"], git_env, cwd=clone_dir)
                    run_checked(
                        [
                            "git",
                            "-c",
                            f"http.extraHeader=Authorization: Bearer {token}",
                            "push",
                            "origin",
                            "main",
                        ],
                        git_env,
                        cwd=clone_dir,
                    )

                    # Real forge issue creation over HTTP API!
                    issue_resp = http_post_issue(
                        url,
                        token,
                        step,
                        f"{fmt}-cluster-issue-{step}",
                        f"rs36-{fmt}-issue-{step}",
                    )
                    require(
                        issue_resp.get("outcome") == "committed",
                        f"unexpected issue open receipt: {issue_resp}",
                    )
                    issue_num = step

                    # Real linearizable CAS step against the 3-node fgit-authorityd cluster!
                    # Retry cleanly if the SIGKILL lands mid-RPC.
                    cas_ok = None
                    for _attempt in range(25):
                        try:
                            cur = run_json(
                                [
                                    args.authorityd,
                                    "read-head",
                                    "--peers",
                                    peers_arg,
                                    "--instance-id",
                                    str(instance_id),
                                    "--key",
                                    hkey,
                                ],
                                env,
                            )
                            require(cur["status"] == "present", f"missing head for {fmt}: {cur}")
                            next_gen = int(cur["generation"]) + 1
                            cas = run_json(
                                [
                                    args.authorityd,
                                    "cas-step",
                                    "--peers",
                                    peers_arg,
                                    "--instance-id",
                                    str(instance_id),
                                    "--key",
                                    hkey,
                                    "--expected-token",
                                    cur["token"],
                                    "--generation",
                                    str(next_gen),
                                    "--body",
                                    f"{fmt}:step={step}:oid={oid}:issue={issue_num}",
                                ],
                                env,
                            )
                            if cas["status"] == "committed":
                                cas_ok = cas
                                break
                        except AssertionError:
                            time.sleep(0.1)
                    require(cas_ok is not None, f"{fmt} failed to commit CAS step {step} across failover")
                    with progress_lock:
                        committed_records[fmt].append(
                            {
                                "step": step,
                                "oid": oid,
                                "issue_num": issue_num,
                                "generation": int(cas_ok["generation"]),
                            }
                        )
                        if len(committed_records["sha1"]) >= 2 and len(committed_records["sha256"]) >= 2:
                            pre_kill_ready.set()
                    if step == 3:
                        kill_completed.wait(timeout=20)
            except Exception as exc:
                worker_errors.append(f"{fmt}: {exc}")

        threads = [
            threading.Thread(target=worker, args=(sha1_node,)),
            threading.Thread(target=worker, args=(sha256_node,)),
        ]
        for t in threads:
            t.start()

        require(pre_kill_ready.wait(timeout=45), "workers did not reach pre-kill checkpoint")

        # 5. Send REAL SIGKILL to active fgit-authorityd leader mid-flight!
        killed_proc = daemons[initial_leader]
        require(killed_proc is not None, "initial leader proc missing")
        os.kill(killed_proc.pid, signal.SIGKILL)
        killed_proc.wait(timeout=10)
        daemons[initial_leader] = None
        kill_completed.set()

        # Verify surviving 2 nodes automatically elect a NEW leader in a strictly higher term!
        new_leader = None
        new_term = 0
        t0 = time.monotonic()
        while time.monotonic() - t0 < 15:
            st = run_json(
                [args.authorityd, "status", "--peers", peers_arg, "--instance-id", str(instance_id)],
                env,
            )
            lid = st.get("leader_id")
            if lid is not None and int(lid) != initial_leader and int(st["term"]) > initial_term:
                leader_entry = next(
                    (n for n in st["nodes"] if n["node_id"] == lid and n.get("reachable")),
                    None,
                )
                if leader_entry and leader_entry.get("commit_index", 0) > 0:
                    new_leader = int(lid)
                    new_term = int(st["term"])
                    break
            time.sleep(0.05)
        require(
            new_leader is not None and new_term > initial_term,
            f"surviving fgit-authorityd nodes did not fail over after SIGKILL of node {initial_leader}",
        )

        for t in threads:
            t.join(timeout=60)
        require(not worker_errors, f"worker failures: {worker_errors}")

        # 6. Verify ZERO lost committed clustered heads & zero split-brain!
        final_heads: dict[str, dict] = {}
        for fmt, hkey in head_keys.items():
            final_head = run_json(
                [
                    args.authorityd,
                    "read-head",
                    "--peers",
                    peers_arg,
                    "--instance-id",
                    str(instance_id),
                    "--key",
                    hkey,
                ],
                env,
            )
            require(final_head["status"] == "present", f"final read-head missing for {fmt}")
            recs = committed_records[fmt]
            require(len(recs) == 6, f"expected 6 committed steps for {fmt}, got {len(recs)}")
            max_gen = max(r["generation"] for r in recs)
            require(
                int(final_head["generation"]) >= max_gen,
                f"lost committed head generation for {fmt}: {final_head['generation']} < {max_gen}",
            )
            require(
                recs[-1]["oid"] in final_head["body"],
                f"final head body does not contain last pushed commit OID for {fmt}: {final_head}",
            )
            final_heads[fmt] = final_head

        # 7. Restart killed fgit-authorityd replica from durable WAL and verify full catchup!
        daemons[initial_leader] = spawn_authorityd(
            args.authorityd,
            initial_leader,
            instance_id,
            ports[initial_leader],
            data_dirs[initial_leader],
            stop_files[initial_leader],
            peers_arg,
            work_dir / f"auth-{initial_leader}-rejoin.out",
            work_dir / f"auth-{initial_leader}-rejoin.err",
            env,
        )
        t0 = time.monotonic()
        caught_up = False
        rejoin_snapshot = None
        while time.monotonic() - t0 < 15:
            st = run_json(
                [args.authorityd, "status", "--peers", peers_arg, "--instance-id", str(instance_id)],
                env,
            )
            leader_st = next((n for n in st["nodes"] if n["node_id"] == new_leader and n.get("reachable")), None)
            rejoin_st = next((n for n in st["nodes"] if n["node_id"] == initial_leader and n.get("reachable")), None)
            if (
                leader_st
                and rejoin_st
                and rejoin_st["term"] == new_term
                and rejoin_st["last_applied"] >= leader_st["commit_index"]
            ):
                caught_up = True
                rejoin_snapshot = rejoin_st
                break
            time.sleep(0.05)
        require(caught_up, f"restarted node {initial_leader} did not catch up cleanly")

        # 8. Verify forge issues + fg doctor integrity parity on BOTH SHA-1 and SHA-256 nodes!
        doctor_results = {}
        for info in http_nodes:
            fmt = info["fmt"]
            listed = http_get_issues(info["url"], info["token"])
            issues = listed.get("issues", listed if isinstance(listed, list) else [])
            require(len(issues) >= 6, f"expected >= 6 forge issues on {fmt}, got {len(issues)}")
            # Stop fg serve-http cleanly before running fg doctor on storage root.
            info["stop"].write_text("stop\n")
            info["proc"].wait(timeout=20)
            require(
                info["proc"].returncode == 0,
                f"fg serve-http ({fmt}) exited {info['proc'].returncode} on drain",
            )
            info["proc"] = None
            doc_out = run_checked(
                [args.fg, "doctor", str(info["node_dir"]), TENANT, info["repo_id"]],
                env,
            )
            doctor_results[fmt] = {"issues_count": len(issues), "doctor_ok": True, "summary_len": len(doc_out)}

        # 9. Gracefully drain all 3 fgit-authorityd OS processes!
        for nid in (1, 2, 3):
            stop_files[nid].write_text("stop\n")
        for nid in (1, 2, 3):
            proc = daemons[nid]
            require(proc is not None, f"daemon {nid} unexpectedly None")
            proc.wait(timeout=15)
            require(proc.returncode == 0, f"fgit-authorityd node {nid} exited {proc.returncode} on drain")
            daemons[nid] = None

        report = {
            "status": "ok",
            "initial_leader": initial_leader,
            "initial_term": initial_term,
            "failover_leader": new_leader,
            "failover_term": new_term,
            "rejoin_snapshot": rejoin_snapshot,
            "final_heads": final_heads,
            "doctor_results": doctor_results,
            "sha1_commits": len(committed_records["sha1"]),
            "sha256_commits": len(committed_records["sha256"]),
        }
        Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report))
        return 0
    finally:
        for info in http_nodes:
            proc = info.get("proc")
            if proc is not None and proc.poll() is None:
                info["stop"].write_text("stop\n")
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        for nid, proc in list(daemons.items()):
            if proc is not None and proc.poll() is None:
                stop_files[nid].write_text("stop\n")
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    sys.exit(main())
