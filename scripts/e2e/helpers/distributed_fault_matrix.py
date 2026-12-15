#!/usr/bin/env python3
"""FG-036b product-level multi-process distributed fault matrix driver.

Drives real `fg` binaries (`fg init`, two concurrent `fg serve-http` OS cell
processes sharing one durable repository root, stock `git`, HTTP outcomes API,
real OS SIGSTOP/SIGCONT pause verified via /proc/<pid>/stat == 'T', and real
abrupt SIGKILL cell loss + cold restart + `git fsck --strict`) in both SHA-1
and SHA-256 object formats under an explicit deterministic seed.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TENANT = "d1" * 16
REPOSITORY = "d2" * 16
TIMEOUT = 120
UNKNOWN_MARKERS = (
    "outcome unknown",
    "error: 503",
    "returned error: 5",
    "unexpected disconnect",
    "the remote end hung up",
)


def principal(index: int) -> str:
    return f"{index:02x}" * 16


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def git_env(home: Path) -> dict[str, str]:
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
        GIT_AUTHOR_NAME="Distributed Fault Matrix",
        GIT_AUTHOR_EMAIL="dfm@example.invalid",
        GIT_COMMITTER_NAME="Distributed Fault Matrix",
        GIT_COMMITTER_EMAIL="dfm@example.invalid",
        GIT_AUTHOR_DATE="2000-01-01T00:00:00+0000",
        GIT_COMMITTER_DATE="2000-01-01T00:00:00+0000",
    )
    return env


def run(args: list[str], env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, env=env, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT)


def checked(args: list[str], env: dict[str, str], cwd: Path | None = None) -> str:
    res = run(args, env, cwd)
    require(res.returncode == 0, f"{args[:4]!r} failed (rc={res.returncode}): {res.stderr[-2000:]}")
    return res.stdout.strip()


def linux_proc_state(pid: int) -> str | None:
    stat_path = Path(f"/proc/{pid}/stat")
    if not stat_path.exists():
        return None
    raw = stat_path.read_text(encoding="utf-8", errors="replace")
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    rest = raw[rparen + 1 :].lstrip()
    return rest[0] if rest else None


def wait_for_stopped(pid: int) -> bool:
    if not Path("/proc").is_dir():
        return False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if linux_proc_state(pid) == "T":
            return True
        time.sleep(0.01)
    raise RuntimeError(f"pid {pid} never entered kernel stopped state 'T' (state={linux_proc_state(pid)!r})")


class LiveCell:
    def __init__(self, fg: str, node: Path, root: Path, grants: Path, ordinal: int) -> None:
        self.ordinal = ordinal
        self.stop = root / f"stop-cell-{ordinal}"
        self.out_path = root / f"cell-{ordinal}.out"
        self.err_path = root / f"cell-{ordinal}.err"
        self._out = self.out_path.open("wb")
        self._err = self.err_path.open("wb")
        args = [
            fg,
            "serve-http",
            str(node),
            TENANT,
            REPOSITORY,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(grants),
            "--allow-receive",
            "--allow-issues",
            "--allow-outcomes",
            "--max-in-flight",
            "16",
            "--session-timeout-secs",
            "120",
            "--processing-timeout-secs",
            "120",
            "--continuous",
            "--stop-file",
            str(self.stop),
        ]
        self.proc = subprocess.Popen(args, stdout=self._out, stderr=self._err)
        self.pid = self.proc.pid
        self.url = self._wait_ready()

    def _wait_ready(self) -> str:
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self.out_path.exists():
                for line in self.out_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    with contextlib.suppress(json.JSONDecodeError):
                        obj = json.loads(line)
                        if obj.get("type") == "smart_http_listening":
                            return str(obj["url"])
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"cell {self.ordinal} exited early rc={self.proc.returncode}: "
                    f"{self.err_path.read_text(encoding='utf-8', errors='replace')[-2000:]}"
                )
            time.sleep(0.02)
        raise RuntimeError(f"cell {self.ordinal} timed out waiting for readiness")

    def sigstop(self) -> bool:
        os.kill(self.pid, signal.SIGSTOP)
        return wait_for_stopped(self.pid)

    def sigcont(self) -> None:
        os.kill(self.pid, signal.SIGCONT)

    def sigkill(self) -> None:
        os.kill(self.pid, signal.SIGKILL)
        self.proc.wait(timeout=10)
        self._out.close()
        self._err.close()

    def drain(self) -> None:
        if self.proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(self.pid, signal.SIGCONT)
            self.stop.touch(exist_ok=True)
            self.proc.wait(timeout=30)
            require(
                self.proc.returncode == 0,
                f"cell {self.ordinal} did not drain cleanly (rc={self.proc.returncode}): "
                f"{self.err_path.read_text(encoding='utf-8', errors='replace')[-1000:]}",
            )
        self._out.close()
        self._err.close()

    def force_cleanup(self) -> None:
        if self.proc.poll() is None:
            with contextlib.suppress(Exception):
                os.kill(self.pid, signal.SIGCONT)
            with contextlib.suppress(Exception):
                self.proc.kill()
            with contextlib.suppress(Exception):
                self.proc.wait(timeout=10)
        with contextlib.suppress(Exception):
            self._out.close()
        with contextlib.suppress(Exception):
            self._err.close()


def http_api(
    url: str,
    path: str,
    token: str,
    *,
    fields: dict[str, str] | None = None,
    idempotency_key: str | None = None,
) -> tuple[int, str]:
    parsed = urllib.parse.urlsplit(url)
    headers = {"Connection": "close", "Authorization": f"Bearer {token}"}
    body = None
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if fields is not None:
        body = urllib.parse.urlencode(fields).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=TIMEOUT)
    try:
        conn.request("GET" if fields is None else "POST", parsed.path + path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def run_format(fg: str, obj_format: str, seed: int) -> dict:
    rng = random.Random(seed ^ (0x5A1 if obj_format == "sha1" else 0x256))
    with tempfile.TemporaryDirectory(prefix=f"fg036b-prod-{obj_format}-") as td:
        root = Path(td)
        node = root / "node"
        env = git_env(root / "home")

        checked(
            [
                fg,
                "init",
                str(node),
                TENANT,
                REPOSITORY,
                obj_format,
                "--root-layout",
                "ref-merkle-v2",
                "--initial-branch",
                "main",
            ],
            env,
        )
        header = checked(
            [
                fg,
                "serve-http",
                str(node),
                TENANT,
                REPOSITORY,
                "127.0.0.1:0",
                "--trusted-local",
                "--print-credentials-header",
            ],
            env,
        )
        tokens = {i: f"{rng.getrandbits(256):064x}" for i in range(6)}
        scopes = "read,receive,issues-read,issues-write,outcomes-read"
        grants = root / "grants"
        with os.fdopen(os.open(grants, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(header + "\n")
            for idx, tok in tokens.items():
                f.write(f"{hashlib.sha256(tok.encode()).hexdigest()} {principal(idx + 1)} {scopes}\n")

        cell1 = LiveCell(fg, node, root, grants, 1)
        cell2 = LiveCell(fg, node, root, grants, 2)
        cell3: LiveCell | None = None
        try:
            require(cell1.pid != cell2.pid, "two live cells must have distinct OS PIDs")
            admin_tok = tokens[0]
            admin_hdr = f"http.extraHeader=Authorization: Bearer {admin_tok}"

            # 1) Seeded base commit pushed to Cell 1, immediately observed on Cell 2.
            base = root / "base"
            checked(["git", "init", "-q", f"--object-format={obj_format}", "-b", "main", str(base)], env)
            base_nonce = f"{rng.getrandbits(64):016x}"
            (base / "README.md").write_text(f"fg036b base {obj_format} seed={seed:#x} nonce={base_nonce}\n")
            checked(["git", "-C", str(base), "add", "README.md"], env)
            checked(["git", "-C", str(base), "commit", "-qm", f"base {base_nonce}"], env)
            base_oid = checked(["git", "-C", str(base), "rev-parse", "HEAD"], env)
            checked(["git", "-c", admin_hdr, "-C", str(base), "push", cell1.url, "HEAD:refs/heads/main"], env)

            ls2 = checked(["git", "-c", admin_hdr, "ls-remote", cell2.url], env)
            require(base_oid in ls2, f"Cell 2 failed to observe base commit {base_oid}: {ls2}")

            # 2) Synchronized 4-writer concurrent push race across BOTH Cell 1 and Cell 2.
            order = [1, 2, 3, 4]
            rng.shuffle(order)
            clones = []
            for slot, writer_id in enumerate(order):
                w = root / f"racer-{writer_id}"
                checked(["git", "clone", "-q", str(base), str(w)], env)
                payload = f"racer={writer_id} nonce={rng.getrandbits(64):016x}\n"
                (w / f"racer-{writer_id}.txt").write_text(payload)
                checked(["git", "-C", str(w), "add", f"racer-{writer_id}.txt"], env)
                checked(["git", "-C", str(w), "commit", "-qm", f"racer {writer_id}"], env)
                tip = checked(["git", "-C", str(w), "rev-parse", "HEAD"], env)
                target_url = cell1.url if slot % 2 == 0 else cell2.url
                clones.append((writer_id, w, tip, target_url, tokens[writer_id]))

            barrier = threading.Barrier(len(clones))

            def race_push(item):
                writer_id, wpath, tip, url, tok = item
                hdr = f"http.extraHeader=Authorization: Bearer {tok}"
                barrier.wait(timeout=30)
                res = run(["git", "-c", hdr, "-C", str(wpath), "push", "--porcelain", url, "HEAD:refs/heads/main"], env)
                return writer_id, tip, res.returncode, res.stdout, res.stderr

            with ThreadPoolExecutor(max_workers=len(clones)) as pool:
                results = list(pool.map(race_push, clones))

            winners = [r for r in results if r[2] == 0]
            losers = [r for r in results if r[2] != 0]
            require(len(winners) == 1, f"expected strictly 1 concurrent winner across 2 cells, got {len(winners)}: {results}")
            require(len(losers) == 3, f"expected strictly 3 losers, got {len(losers)}")
            for writer_id, _, rc, out, err in losers:
                combined = (out + "\n" + err).lower()
                for marker in UNKNOWN_MARKERS:
                    require(marker not in combined, f"loser {writer_id} hit transport/unknown error {marker!r}: {combined}")

            race_tip = winners[0][1]
            ls1_after_race = checked(["git", "-c", admin_hdr, "ls-remote", cell1.url], env)
            ls2_after_race = checked(["git", "-c", admin_hdr, "ls-remote", cell2.url], env)
            require(race_tip in ls1_after_race and race_tip in ls2_after_race, "both cells must agree on winning race tip")

            # 3) Real OS SIGSTOP/SIGCONT pause on Cell 1 while Cell 2 commits 2 pushes + 1 issue.
            stopped_verified = cell1.sigstop()
            w_pause = root / "pause-writer"
            checked(["git", "-c", admin_hdr, "clone", "-q", cell2.url, str(w_pause)], env)
            pause_tips = []
            for step in (1, 2):
                (w_pause / f"pause-{step}.txt").write_text(f"during-sigstop-{step}-{rng.getrandbits(64):016x}\n")
                checked(["git", "-C", str(w_pause), "add", f"pause-{step}.txt"], env)
                checked(["git", "-C", str(w_pause), "commit", "-qm", f"pause step {step}"], env)
                checked(["git", "-c", admin_hdr, "-C", str(w_pause), "push", "origin", "HEAD:refs/heads/main"], env)
                pause_tips.append(checked(["git", "-C", str(w_pause), "rev-parse", "HEAD"], env))
            pause_tip = pause_tips[-1]

            issue_key = f"fg036b-issue-{obj_format}-{seed:016x}"
            issue_title = f"Created during Cell 1 SIGSTOP ({obj_format} {seed:#x})"
            st, issue_body = http_api(
                cell2.url,
                "/api/v1/issues/1/open",
                tokens[5],
                fields={"expected_version": "0", "title": issue_title, "body": "durable multi-cell proof"},
                idempotency_key=issue_key,
            )
            require(st == 200, f"issue open on Cell 2 during Cell 1 pause failed: {st} {issue_body}")
            issue_json = json.loads(issue_body)
            require(
                issue_json.get("type") == "issue_publication"
                and issue_json.get("outcome") == "committed"
                and isinstance(issue_json.get("tx_id"), str)
                and bool(issue_json["tx_id"])
                and isinstance(issue_json.get("decision_sequence"), int)
                and isinstance(issue_json.get("repository_commit_id"), str)
                and bool(issue_json["repository_commit_id"]),
                f"issue open on Cell 2 returned malformed publication receipt: {issue_json}",
            )

            if stopped_verified:
                require(linux_proc_state(cell1.pid) == "T", "Cell 1 must remain kernel-stopped during Cell 2 writes")

            # Resume Cell 1; stale push parented at base_oid MUST be refused, and Cell 1 observes pause_tip!
            cell1.sigcont()
            stale_w = root / "stale-after-resume"
            checked(["git", "clone", "-q", str(base), str(stale_w)], env)
            (stale_w / "stale.txt").write_text("must-be-refused\n")
            checked(["git", "-C", str(stale_w), "add", "stale.txt"], env)
            checked(["git", "-C", str(stale_w), "commit", "-qm", "stale push"], env)
            stale_res = run(["git", "-c", admin_hdr, "-C", str(stale_w), "push", cell1.url, "HEAD:refs/heads/main"], env)
            require(stale_res.returncode != 0, "resumed Cell 1 must refuse stale non-ff push")
            ls1_after_resume = checked(["git", "-c", admin_hdr, "ls-remote", cell1.url], env)
            require(pause_tip in ls1_after_resume, f"resumed Cell 1 missed pause_tip {pause_tip}")

            # Idempotent retry of the same issue open key on Cell 1 recovers exact terminal without duplicating!
            st_retry, retry_body = http_api(
                cell1.url,
                "/api/v1/issues/1/open",
                tokens[5],
                fields={"expected_version": "0", "title": issue_title, "body": "durable multi-cell proof"},
                idempotency_key=issue_key,
            )
            require(st_retry == 200, f"idempotent issue replay on Cell 1 failed: {st_retry} {retry_body}")
            retry_json = json.loads(retry_body)
            require(
                retry_json.get("type") == "issue_publication"
                and retry_json.get("outcome") == "committed"
                and retry_json.get("tx_id") == issue_json["tx_id"]
                and retry_json.get("decision_sequence") == issue_json["decision_sequence"]
                and retry_json.get("repository_commit_id") == issue_json["repository_commit_id"],
                f"idempotent issue replay on Cell 1 diverged from Cell 2 decision: orig={issue_json} replay={retry_json}",
            )

            # 4) Abrupt SIGKILL on Cell 1; surviving Cell 2 commits & serves clean fsck clone.
            cell1_pid = cell1.pid
            cell2_pid = cell2.pid
            cell1.sigkill()

            (w_pause / "survivor.txt").write_text(f"after-sigkill-{rng.getrandbits(64):016x}\n")
            checked(["git", "-C", str(w_pause), "add", "survivor.txt"], env)
            checked(["git", "-C", str(w_pause), "commit", "-qm", "survivor commit"], env)
            checked(["git", "-c", admin_hdr, "-C", str(w_pause), "push", "origin", "HEAD:refs/heads/main"], env)
            survivor_tip = checked(["git", "-C", str(w_pause), "rev-parse", "HEAD"], env)

            verify_clone = root / "verify-survivor"
            checked(["git", "-c", admin_hdr, "clone", "-q", cell2.url, str(verify_clone)], env)
            checked(["git", "-C", str(verify_clone), "fsck", "--strict"], env)
            require(
                checked(["git", "-C", str(verify_clone), "rev-parse", "HEAD"], env) == survivor_tip,
                "survivor clone tip must match committed survivor_tip",
            )

            # Drain Cell 2 cleanly, verify `fg outcome` exact-key recovery on disk, and cold-start Cell 3.
            cell2.drain()
            outcome_raw = checked(
                [
                    fg,
                    "outcome",
                    str(node),
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--principal",
                    principal(6),
                    "--idempotency-key",
                    issue_key,
                    "--object-format",
                    obj_format,
                ],
                env,
            )
            outcome_json = json.loads(outcome_raw)
            require(
                outcome_json.get("type") == "transaction_outcome"
                and outcome_json.get("state") == "committed"
                and outcome_json.get("terminal") is True
                and outcome_json.get("read_only") is True
                and outcome_json.get("request_reexecuted") is False
                and outcome_json.get("transaction", {}).get("tx_id") == issue_json["tx_id"]
                and outcome_json.get("decision", {}).get("kind") == "committed"
                and outcome_json.get("decision", {}).get("decision_sequence") == issue_json["decision_sequence"]
                and outcome_json.get("decision", {}).get("repository_commit_id") == issue_json["repository_commit_id"],
                f"fg outcome failed to recover exact committed issue decision: expected_tx={issue_json['tx_id']} got={outcome_json}",
            )

            cell3 = LiveCell(fg, node, root, grants, 3)
            cell3_pid = cell3.pid
            require(cell3_pid not in (cell1_pid, cell2_pid), "cold-restarted Cell 3 must have distinct PID")
            cold_clone = root / "verify-cold"
            checked(["git", "-c", admin_hdr, "clone", "-q", cell3.url, str(cold_clone)], env)
            checked(["git", "-C", str(cold_clone), "fsck", "--strict"], env)
            require(
                checked(["git", "-C", str(cold_clone), "rev-parse", "HEAD"], env) == survivor_tip,
                "cold-restarted Cell 3 must serve exact survivor_tip",
            )
            st_get, get_body = http_api(cell3.url, "/api/v1/issues/1", tokens[5])
            require(st_get == 200 and issue_title in get_body, f"cold Cell 3 lost issue #1: {st_get} {get_body}")
            cell3.drain()

            schedule_digest = hashlib.sha256(
                json.dumps({"format": obj_format, "seed": seed, "order": order, "base_nonce": base_nonce}, sort_keys=True).encode()
            ).hexdigest()

            return {
                "object_format": obj_format,
                "seed": f"{seed:#018x}",
                "schedule_digest": schedule_digest,
                "cell_pids": [cell1_pid, cell2_pid, cell3_pid],
                "race_winners": len(winners),
                "race_typed_refusals": len(losers),
                "sigstop_kernel_t_verified": stopped_verified,
                "stale_push_refused_after_sigcont": True,
                "idempotent_issue_replay_ok": True,
                "fg_outcome_recovered": True,
                "survivor_fsck_strict": True,
                "cold_restart_fsck_strict": True,
                "survivor_tip": survivor_tip,
            }
        finally:
            cell1.force_cleanup()
            cell2.force_cleanup()
            if cell3 is not None:
                cell3.force_cleanup()


def verify_fsqlite_ndjson(path: Path) -> None:
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    require(len(lines) >= 12, f"expected >=12 evidence records, got {len(lines)}")
    planted = [r for r in lines if r.get("scenario") == "planted_double_success_negative_control"]
    require(len(planted) == 1, f"expected 1 planted negative control, got {len(planted)}")
    require(
        planted[0].get("checker", {}).get("verdict") == "not_linearizable",
        f"planted control must report not_linearizable: {planted[0]}",
    )
    positive = [r for r in lines if r.get("scenario") != "planted_double_success_negative_control"]
    require(len(positive) >= 11, f"expected >=11 positive multi-process records, got {len(positive)}")
    for record in positive:
        require(record.get("backend") == "fsqlite", f"record must use fsqlite backend: {record}")
        pids = record.get("pids", [])
        require(
            len(set(pids)) >= 2,
            f"scenario {record.get('scenario')} must span >=2 distinct OS PIDs: {pids}",
        )
        require(
            record.get("checker", {}).get("verdict") == "linearizable",
            f"scenario {record.get('scenario')} was not linearizable: {record}",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="FG-036b product-level multi-process distributed fault matrix")
    parser.add_argument("--fg", help="path to prebuilt fg binary")
    parser.add_argument("--seed", help="hexadecimal campaign seed")
    parser.add_argument("--summary", help="output JSON summary path")
    parser.add_argument("--verify-fsqlite-ndjson", help="validate durable multi-process NDJSON evidence file")
    args = parser.parse_args()

    if args.verify_fsqlite_ndjson:
        verify_fsqlite_ndjson(Path(args.verify_fsqlite_ndjson))
        return 0

    require(bool(args.fg and args.seed and args.summary), "--fg, --seed, and --summary are required")
    seed_clean = args.seed.strip().removeprefix("0x").removeprefix("0X")
    seed = int(seed_clean, 16)

    results = {}
    for fmt in ("sha1", "sha256"):
        results[fmt] = run_format(args.fg, fmt, seed)

    summary = {
        "schema": "fgit.e2e.distributed-fault-matrix-product.v1",
        "seed": f"{seed:#018x}",
        "formats": results,
    }
    Path(args.summary).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
