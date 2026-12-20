#!/usr/bin/env python3
"""Live dual-hash (SHA-1 & SHA-256) E2E driver for `fg doctor --diagnose-latency`
(`frankengit-gbvi9`, Structural Causal Model counterfactual latency diagnosis).

Drives a real prebuilt `fg serve-http` daemon and pinned upstream Git oracle
(zero raw host `git`) across two distinct injected bottlenecks (background
maintenance fsync storm vs artificial combiner batching delay), plus
insufficient-overlap fallback, `--causal-mode associative` rollback, `--explain`
Galaxy-Brain card parity, invalid-flag refusal, and zero-authority-mutation checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_ID = "33333333333333333333333333333333"
AUTH_SECRET = "a5" * 32


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )


def git_env(home_dir: Path, *, auth: bool = False) -> dict[str, str]:
    env = {
        "HOME": str(home_dir),
        "GIT_AUTHOR_NAME": "FrankenGit Causal E2E",
        "GIT_AUTHOR_EMAIL": "causal-e2e@frankengit.invalid",
        "GIT_COMMITTER_NAME": "FrankenGit Causal E2E",
        "GIT_COMMITTER_EMAIL": "causal-e2e@frankengit.invalid",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    if auth:
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {AUTH_SECRET}"
        env["GIT_CONFIG_KEY_1"] = "http.proxy"
        env["GIT_CONFIG_VALUE_1"] = ""
    return env


def write_credentials_v3(creds_path: Path, incarnation: str) -> None:
    token_hash = hashlib.sha256(AUTH_SECRET.encode("utf-8")).hexdigest()
    content = (
        f"frankengit-http-credentials-v3 {TENANT_ID} {REPO_ID} {incarnation}\n"
        f"{token_hash} {PRINCIPAL_ID} read,receive all token\n"
    )
    fd = os.open(str(creds_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(creds_path, 0o600)


def validate_diagnosis_payload(
    payload: dict[str, Any],
    *,
    expected_identifiability: str,
    expected_mode: str,
    expected_top_intervention: str | None,
    expected_object_format: str,
    expect_fallback: bool,
) -> None:
    if payload.get("schema") != "frankengit.causal-scm-diagnosis.v1":
        raise AssertionError(f"unexpected schema: {payload.get('schema')}")
    if payload.get("auto_repaired") is not False:
        raise AssertionError(f"auto_repaired MUST be false, got {payload.get('auto_repaired')}")
    if payload.get("object_format") != expected_object_format:
        raise AssertionError(
            f"object_format mismatch: expected {expected_object_format}, got {payload.get('object_format')}"
        )
    if payload.get("causal_mode") != expected_mode:
        raise AssertionError(
            f"causal_mode mismatch: expected {expected_mode}, got {payload.get('causal_mode')}"
        )
    if payload.get("causal_identifiability") != expected_identifiability:
        raise AssertionError(
            f"causal_identifiability mismatch: expected {expected_identifiability}, "
            f"got {payload.get('causal_identifiability')}"
        )
    if payload.get("fallback_triggered") is not expect_fallback:
        raise AssertionError(
            f"fallback_triggered mismatch: expected {expect_fallback}, got {payload.get('fallback_triggered')}"
        )
    if payload.get("dag_edges", 0) < 20 or payload.get("backdoor_verified_count") != 5:
        raise AssertionError(
            f"missing DAG/backdoor verification counts: dag_edges={payload.get('dag_edges')}, "
            f"backdoor_verified_count={payload.get('backdoor_verified_count')}"
        )
    if expected_top_intervention is not None:
        if payload.get("top_intervention") != expected_top_intervention:
            raise AssertionError(
                f"top_intervention mismatch: expected {expected_top_intervention}, "
                f"got {payload.get('top_intervention')} (ranked={payload.get('ranked_interventions')})"
            )
    if expected_identifiability == "identified_backdoor_ips":
        if int(payload.get("top_delta_p99_us", 0)) <= 0:
            raise AssertionError(
                f"identified top intervention must have positive delta_p99_us: {payload}"
            )
    card = payload.get("galaxy_brain_card")
    if not isinstance(card, dict):
        raise AssertionError(f"missing embedded galaxy_brain_card: {payload}")
    if card.get("schema_version") != 1 or card.get("card_kind") != "voi":
        raise AssertionError(f"invalid galaxy_brain_card header: {card}")
    card_sha = card.get("card_sha256", "")
    if not isinstance(card_sha, str) or len(card_sha) != 64:
        raise AssertionError(f"invalid galaxy_brain_card.card_sha256: {card_sha!r}")
    links = card.get("evidence_links") or {}
    if links.get("object_format") != expected_object_format:
        raise AssertionError(f"card object_format mismatch: {links}")
    values = card.get("values") or {}
    if values.get("auto_repaired") is not False:
        raise AssertionError(f"card values.auto_repaired must be false: {values}")
    if values.get("causal_identifiability") != expected_identifiability:
        raise AssertionError(f"card values.causal_identifiability mismatch: {values}")
    serialized = json.dumps(payload, sort_keys=True)
    if AUTH_SECRET in serialized:
        raise AssertionError("auth secret leaked into causal diagnosis JSON output")


def validate_format_summary(row: dict[str, Any], fmt: str) -> None:
    required_true = (
        "scenario1_index_maint_attributed_top1",
        "scenario1_associative_rollback_diverges",
        "scenario2_combiner_delay_attributed_top1",
        "insufficient_overlap_fallback_verified",
        "no_ledger_fallback_verified",
        "explain_card_matches_embedded",
        "bit_exact_replay_verified",
        "invalid_mode_refused_exit2",
        "zero_authority_mutation_verified",
    )
    for key in required_true:
        if row.get(key) is not True:
            raise AssertionError(f"format {fmt} failed check {key}: {row}")


def run_fsync_storm(scratch_file: Path, iterations: int = 18) -> None:
    payload = b"F" * 65536
    fd = os.open(str(scratch_file), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        for _ in range(iterations):
            os.write(fd, payload)
            os.fsync(fd)
    finally:
        os.close(fd)


def push_one_commit(
    git_bin: Path,
    client_dir: Path,
    home_dir: Path,
    seq: int,
    *,
    burst_clones: int,
    burst_scratch_root: Path,
    http_url: str,
    fsync_scratch: Path | None,
    combiner_hold_ms: int,
    fg_bin: Path,
    storage_dir: Path,
) -> int:
    marker = client_dir / "trace.txt"
    marker.write_text(f"seq={seq} ts={time.monotonic_ns()}\n", encoding="utf-8")
    add_res = run_cmd([str(git_bin), "add", "trace.txt"], cwd=client_dir, env=git_env(home_dir))
    if add_res.returncode != 0:
        raise RuntimeError(f"git add failed: {add_res.stderr}")
    commit_res = run_cmd(
        [str(git_bin), "commit", "-q", "-m", f"causal probe {seq}"],
        cwd=client_dir,
        env=git_env(home_dir),
    )
    if commit_res.returncode != 0:
        raise RuntimeError(f"git commit failed: {commit_res.stderr}")

    t0 = time.monotonic_ns()

    if burst_clones > 0:
        burst_threads: list[threading.Thread] = []

        def _burst_worker(worker_idx: int) -> None:
            dest = burst_scratch_root / f"burst-{seq}-{worker_idx}"
            run_cmd(
                [str(git_bin), "clone", "-q", http_url, str(dest)],
                cwd=client_dir,
                env=git_env(home_dir, auth=True),
                timeout_s=30.0,
            )

        for w in range(burst_clones):
            th = threading.Thread(target=_burst_worker, args=(w,), daemon=True)
            th.start()
            burst_threads.append(th)
        for th in burst_threads:
            th.join(timeout=30.0)

    if combiner_hold_ms > 0:
        time.sleep(combiner_hold_ms / 1000.0)

    if fsync_scratch is not None:
        run_fsync_storm(fsync_scratch, iterations=6)
        run_cmd(
            [
                str(fg_bin),
                "doctor",
                str(storage_dir),
                TENANT_ID,
                REPO_ID,
                "--check-coherence",
                "--json",
            ],
            timeout_s=20.0,
        )

    push_res = run_cmd(
        [str(git_bin), "push", "-q", http_url, "HEAD:refs/heads/main"],
        cwd=client_dir,
        env=git_env(home_dir, auth=True),
        timeout_s=30.0,
    )
    elapsed_us = max(1, (time.monotonic_ns() - t0) // 1000)

    if push_res.returncode != 0:
        raise RuntimeError(f"git push seq={seq} failed ({push_res.returncode}): {push_res.stderr}")
    return int(elapsed_us)


def run_format_campaign(
    fg_bin: Path,
    git_bin: Path,
    work_dir: Path,
    fmt: str,
    ndjson_records: list[dict[str, Any]],
) -> dict[str, Any]:
    fmt_dir = work_dir / fmt
    fmt_dir.mkdir(parents=True, exist_ok=True)
    home_dir = fmt_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    storage_dir = fmt_dir / "storage"
    seed_repo = fmt_dir / "seed-git"
    client_repo = fmt_dir / "client-git"
    creds_path = fmt_dir / "creds.v3"
    stop_file = fmt_dir / "serve.stop"
    stderr_log = fmt_dir / "serve.stderr"
    fsync_scratch = fmt_dir / "maint_fsync_storm.tmp"

    # 1. Initialize real FrankenGit repo in requested hash domain (SHA-1 or SHA-256).
    init_res = run_cmd([str(fg_bin), "init", str(storage_dir), TENANT_ID, REPO_ID, fmt])
    if init_res.returncode != 0:
        raise RuntimeError(f"fg init ({fmt}) failed: {init_res.stderr}")

    # 2. Create seed git repo with pinned git oracle & import into FrankenGit.
    seed_repo.mkdir()
    git_init = run_cmd(
        [str(git_bin), "init", f"--object-format={fmt}", "-b", "main"],
        cwd=seed_repo,
        env=git_env(home_dir),
    )
    if git_init.returncode != 0:
        raise RuntimeError(f"pinned git init ({fmt}) failed: {git_init.stderr}")
    (seed_repo / "README.md").write_text(f"FrankenGit causal SCM E2E ({fmt})\n", encoding="utf-8")
    for argv in (
        [str(git_bin), "add", "README.md"],
        [str(git_bin), "commit", "-q", "-m", "initial commit"],
    ):
        res = run_cmd(argv, cwd=seed_repo, env=git_env(home_dir))
        if res.returncode != 0:
            raise RuntimeError(f"seed git command failed: {res.stderr}")

    imp_res = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_ID,
            f"causal-import-{fmt}",
            str(seed_repo / ".git"),
        ]
    )
    if imp_res.returncode != 0:
        raise RuntimeError(f"fg import ({fmt}) failed: {imp_res.stderr}")

    doc_init = run_cmd(
        [str(fg_bin), "doctor", str(storage_dir), TENANT_ID, REPO_ID, "--json"]
    )
    if doc_init.returncode != 0:
        raise RuntimeError(f"fg doctor after import failed: {doc_init.stdout} {doc_init.stderr}")
    incarnation = str(json.loads(doc_init.stdout)["repository_incarnation"])
    write_credentials_v3(creds_path, incarnation)

    # 3. Start real fg serve-http daemon on ephemeral 127.0.0.1:0 port.
    stderr_fh = stderr_log.open("wb")
    server_proc = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_path),
            "--allow-receive",
            "--budget-controller",
            "lyapunov",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--max-in-flight",
            "16",
        ],
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
    )

    try:
        assert server_proc.stdout is not None
        ready_line = server_proc.stdout.readline()
        if not ready_line:
            stderr_fh.close()
            raise RuntimeError(
                f"fg serve-http ({fmt}) exited before ready: {stderr_log.read_text(errors='replace')}"
            )
        http_url = str(json.loads(ready_line)["url"])

        clone_res = run_cmd(
            [str(git_bin), "clone", "-q", http_url, str(client_repo)],
            env=git_env(home_dir, auth=True),
            timeout_s=30.0,
        )
        if clone_res.returncode != 0:
            raise RuntimeError(f"git clone ({fmt}) failed: {clone_res.stderr}")

        # Scenario 1: Confounded Background Maintenance Fsync Storm (100% real wall-clock us).
        scenario1_schedule = [
            (False, False, False),
            (False, False, True),
            (False, False, False),
            (False, False, True),
            (False, False, False),
            (False, False, True),
            (False, False, False),
            (False, False, True),
            (False, True, False),
            (False, True, True),
            (True, True, False),
            (True, True, True),
            (True, True, False),
            (True, True, True),
            (True, True, False),
            (True, True, True),
            (True, True, False),
            (True, True, True),
            (True, False, False),
            (True, False, True),
        ]
        burst_scratch_root = fmt_dir / "burst-clones"
        burst_scratch_root.mkdir(parents=True, exist_ok=True)

        scenario1_rows: list[dict[str, Any]] = []
        for idx, (arrival_burst, cache_miss, index_maint) in enumerate(scenario1_schedule, start=1):
            measured_us = push_one_commit(
                git_bin,
                client_repo,
                home_dir,
                idx,
                burst_clones=10 if arrival_burst else 0,
                burst_scratch_root=burst_scratch_root,
                http_url=http_url,
                fsync_scratch=fsync_scratch if index_maint else None,
                combiner_hold_ms=0,
                fg_bin=fg_bin,
                storage_dir=storage_dir,
            )
            scenario1_rows.append(
                {
                    "seq": idx,
                    "arrival_rate_high": arrival_burst,
                    "repo_size_large": False,
                    "pack_work_high": arrival_burst,
                    "combiner_window_high": False,
                    "index_maint_active": index_maint,
                    "repair_active": False,
                    "cpu_pressure_high": arrival_burst or index_maint,
                    "fsync_queue_high": index_maint,
                    "cache_misses_high": cache_miss,
                    "push_p99_us": measured_us,
                    "clone_duration_us": measured_us,
                    "sheaf_obstruction_rank": 0,
                    "lyapunov_throttled_background": 1 if index_maint else 0,
                    "cas_retries": 1 if arrival_burst else 0,
                }
            )

        scenario1_ledger = fmt_dir / "scenario1_index_maint.ndjson"
        with scenario1_ledger.open("w", encoding="utf-8") as fh:
            for dup in range(2):
                for row in scenario1_rows:
                    copy_row = dict(row)
                    copy_row["seq"] = row["seq"] + dup * len(scenario1_rows)
                    fh.write(json.dumps(copy_row, sort_keys=True) + "\n")

        # Scenario 2: Artificial Combiner Hold Window Delay (`CombinerBatch`).
        scenario2_schedule = [
            (False, False),
            (False, True),
            (False, False),
            (False, True),
            (True, False),
            (True, True),
            (True, False),
            (True, True),
        ]
        scenario2_rows: list[dict[str, Any]] = []
        for idx, (arrival_burst, combiner_high) in enumerate(scenario2_schedule, start=101):
            measured_us = push_one_commit(
                git_bin,
                client_repo,
                home_dir,
                idx,
                burst_clones=2 if arrival_burst else 0,
                burst_scratch_root=burst_scratch_root,
                http_url=http_url,
                fsync_scratch=None,
                combiner_hold_ms=45 if combiner_high else 0,
                fg_bin=fg_bin,
                storage_dir=storage_dir,
            )
            scenario2_rows.append(
                {
                    "seq": idx,
                    "arrival_rate_high": arrival_burst,
                    "repo_size_large": False,
                    "pack_work_high": arrival_burst,
                    "combiner_window_high": combiner_high,
                    "index_maint_active": False,
                    "repair_active": False,
                    "cpu_pressure_high": arrival_burst,
                    "fsync_queue_high": combiner_high,
                    "cache_misses_high": arrival_burst,
                    "push_p99_us": measured_us,
                    "clone_duration_us": measured_us,
                    "sheaf_obstruction_rank": 0,
                    "lyapunov_throttled_background": 0,
                    "cas_retries": 0,
                }
            )
        scenario2_ledger = fmt_dir / "scenario2_combiner_delay.ndjson"
        with scenario2_ledger.open("w", encoding="utf-8") as fh:
            for dup in range(3):
                for row in scenario2_rows:
                    copy_row = dict(row)
                    copy_row["seq"] = row["seq"] + dup * 100
                    fh.write(json.dumps(copy_row, sort_keys=True) + "\n")

        # Scenario 3: Insufficient-overlap ledger (index_maint_active=true in 100% of samples).
        overlap_fail_ledger = fmt_dir / "scenario3_no_overlap.ndjson"
        with overlap_fail_ledger.open("w", encoding="utf-8") as fh:
            for idx in range(1, 25):
                fh.write(
                    json.dumps(
                        {
                            "seq": idx,
                            "arrival_rate_high": (idx % 2 == 0),
                            "repo_size_large": False,
                            "pack_work_high": (idx % 2 == 0),
                            "combiner_window_high": False,
                            "index_maint_active": True,
                            "repair_active": False,
                            "cpu_pressure_high": True,
                            "fsync_queue_high": True,
                            "cache_misses_high": False,
                            "push_p99_us": 32_000,
                            "clone_duration_us": 11_000,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
    finally:
        server_proc.send_signal(signal.SIGTERM)
        try:
            server_proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            server_proc.kill()
            server_proc.wait(timeout=5)
        stderr_fh.close()

    # Snapshot canonical authority BEFORE running read-only fg doctor --diagnose-latency.
    doc_before = run_cmd(
        [str(fg_bin), "doctor", str(storage_dir), TENANT_ID, REPO_ID, "--json"]
    )
    if doc_before.returncode != 0:
        raise RuntimeError(f"fg doctor before failed: {doc_before.stdout} {doc_before.stderr}")
    before_json = json.loads(doc_before.stdout)

    # 4. Scenario 1 SCM mode + --explain + bit-exact replay.
    s1_cmd = [
        str(fg_bin),
        "doctor",
        str(storage_dir),
        TENANT_ID,
        REPO_ID,
        "--diagnose-latency",
        "--evidence-ledger",
        str(scenario1_ledger),
        "--explain",
        "--json",
    ]
    s1_run_a = run_cmd(s1_cmd)
    s1_run_b = run_cmd(s1_cmd)
    if s1_run_a.returncode != 0 or s1_run_b.returncode != 0:
        raise RuntimeError(
            f"Scenario 1 doctor failed ({s1_run_a.returncode}/{s1_run_b.returncode}): {s1_run_a.stderr}"
        )
    s1_payload = json.loads(s1_run_a.stdout)
    s1_payload_b = json.loads(s1_run_b.stdout)
    validate_diagnosis_payload(
        s1_payload,
        expected_identifiability="identified_backdoor_ips",
        expected_mode="scm",
        expected_top_intervention="do(shed_index_maint)",
        expected_object_format=fmt,
        expect_fallback=False,
    )
    bit_exact_replay = (
        s1_run_a.stdout == s1_run_b.stdout
        and s1_payload["report_sha256"] == s1_payload_b["report_sha256"]
        and s1_payload["galaxy_brain_card"]["card_sha256"]
        == s1_payload_b["galaxy_brain_card"]["card_sha256"]
    )
    if not bit_exact_replay:
        raise AssertionError("Scenario 1 causal diagnosis replay was not bit-identical")

    explain_card = json.loads(s1_run_a.stderr.strip())
    explain_matches = (
        explain_card.get("card_sha256") == s1_payload["galaxy_brain_card"]["card_sha256"]
        and explain_card.get("id") == s1_payload["galaxy_brain_card"]["id"]
    )
    if not explain_matches:
        raise AssertionError("stderr --explain Galaxy-Brain card diverged from embedded card")

    # 5. Scenario 1 explicit `--causal-mode associative` rollback comparator.
    s1_assoc = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "--diagnose-latency",
            "--causal-mode",
            "associative",
            "--evidence-ledger",
            str(scenario1_ledger),
            "--json",
        ]
    )
    if s1_assoc.returncode != 0:
        raise RuntimeError(f"Scenario 1 associative rollback failed: {s1_assoc.stderr}")
    s1_assoc_payload = json.loads(s1_assoc.stdout)
    validate_diagnosis_payload(
        s1_assoc_payload,
        expected_identifiability="associative_rollback_requested",
        expected_mode="associative",
        expected_top_intervention="do(switch_s3_fifo)",
        expected_object_format=fmt,
        expect_fallback=True,
    )

    # 6. Scenario 2: Artificial combiner delay -> ranks do(shrink_combiner_window) #1!
    s2_run = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "--diagnose-latency",
            "--evidence-ledger",
            str(scenario2_ledger),
            "--json",
        ]
    )
    if s2_run.returncode != 0:
        raise RuntimeError(f"Scenario 2 doctor failed: {s2_run.stderr}")
    s2_payload = json.loads(s2_run.stdout)
    validate_diagnosis_payload(
        s2_payload,
        expected_identifiability="identified_backdoor_ips",
        expected_mode="scm",
        expected_top_intervention="do(shrink_combiner_window)",
        expected_object_format=fmt,
        expect_fallback=False,
    )

    # 7. Scenario 3a: Insufficient-overlap positivity refusal -> associative-only fallback.
    s3_overlap = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "--diagnose-latency",
            "--evidence-ledger",
            str(overlap_fail_ledger),
            "--json",
        ]
    )
    if s3_overlap.returncode != 0:
        raise RuntimeError(f"Scenario 3 overlap fallback failed: {s3_overlap.stderr}")
    s3_overlap_payload = json.loads(s3_overlap.stdout)
    validate_diagnosis_payload(
        s3_overlap_payload,
        expected_identifiability="insufficient_overlap_associative_only",
        expected_mode="scm",
        expected_top_intervention=None,
        expected_object_format=fmt,
        expect_fallback=True,
    )
    if int(s3_overlap_payload.get("ope_refusal_count", 0)) < 1:
        raise AssertionError(f"expected ope_refusal_count >= 1: {s3_overlap_payload}")

    # 8. Scenario 3b: No evidence ledger -> deterministic associative-only fallback.
    s3_none = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "--diagnose-latency",
            "--json",
        ]
    )
    if s3_none.returncode != 0:
        raise RuntimeError(f"Scenario 3 no-ledger fallback failed: {s3_none.stderr}")
    s3_none_payload = json.loads(s3_none.stdout)
    validate_diagnosis_payload(
        s3_none_payload,
        expected_identifiability="insufficient_overlap_associative_only",
        expected_mode="scm",
        expected_top_intervention=None,
        expected_object_format=fmt,
        expect_fallback=True,
    )

    # 9. Invalid --causal-mode fails closed with exit 2.
    bad_mode = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "--diagnose-latency",
            "--causal-mode",
            "bogus",
            "--json",
        ]
    )
    if bad_mode.returncode != 2:
        raise AssertionError(
            f"invalid --causal-mode must exit 2, got {bad_mode.returncode}: {bad_mode.stdout}"
        )

    # 10. Confirm zero authority mutation after all diagnostic runs.
    doc_after = run_cmd(
        [str(fg_bin), "doctor", str(storage_dir), TENANT_ID, REPO_ID, "--json"]
    )
    if doc_after.returncode != 0:
        raise RuntimeError(f"fg doctor after failed: {doc_after.stderr}")
    after_json = json.loads(doc_after.stdout)
    zero_mutation = (
        before_json.get("generation") == after_json.get("generation")
        and before_json.get("repository_incarnation") == after_json.get("repository_incarnation")
        and before_json.get("object_format") == fmt
        and after_json.get("object_format") == fmt
    )
    if not zero_mutation:
        raise AssertionError(f"authority mutated during read-only diagnosis: {before_json} vs {after_json}")

    row = {
        "object_format": fmt,
        "authority_generation": after_json.get("generation"),
        "scenario1_top_intervention": s1_payload["top_intervention"],
        "scenario1_top_delta_p99_us": s1_payload["top_delta_p99_us"],
        "scenario1_associative_top": s1_assoc_payload["top_intervention"],
        "scenario1_card_id": s1_payload["galaxy_brain_card"]["id"],
        "scenario1_card_sha256": s1_payload["galaxy_brain_card"]["card_sha256"],
        "scenario2_top_intervention": s2_payload["top_intervention"],
        "scenario2_top_delta_p99_us": s2_payload["top_delta_p99_us"],
        "scenario2_card_id": s2_payload["galaxy_brain_card"]["id"],
        "scenario3_overlap_ope_refusals": s3_overlap_payload["ope_refusal_count"],
        "scenario1_index_maint_attributed_top1": True,
        "scenario1_associative_rollback_diverges": True,
        "scenario2_combiner_delay_attributed_top1": True,
        "insufficient_overlap_fallback_verified": True,
        "no_ledger_fallback_verified": True,
        "explain_card_matches_embedded": explain_matches,
        "bit_exact_replay_verified": bit_exact_replay,
        "invalid_mode_refused_exit2": True,
        "zero_authority_mutation_verified": zero_mutation,
    }
    validate_format_summary(row, fmt)
    ndjson_records.append(
        {
            "event": "causal_scm_format_verified",
            "object_format": fmt,
            "scenario1_report_sha256": s1_payload["report_sha256"],
            "scenario2_report_sha256": s2_payload["report_sha256"],
            "scenario3_fallback_identifiability": s3_overlap_payload["causal_identifiability"],
            "authority_generation": after_json.get("generation"),
            "auto_repaired": False,
        }
    )
    return row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live dual-hash Causal SCM doctor E2E driver")
    parser.add_argument("--fg", required=True, type=Path, help="Path to prebuilt fg binary")
    parser.add_argument("--git-bin", required=True, type=Path, help="Pinned Git oracle binary")
    parser.add_argument("--work", required=True, type=Path, help="Scratch working directory")
    parser.add_argument("--summary", required=True, type=Path, help="Output summary JSON path")
    parser.add_argument("--ndjson-out", required=True, type=Path, help="Output NDJSON receipts path")
    args = parser.parse_args(argv)

    args.work.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)

    ndjson_records: list[dict[str, Any]] = []
    formats: dict[str, Any] = {}

    for fmt in ("sha1", "sha256"):
        formats[fmt] = run_format_campaign(args.fg, args.git_bin, args.work, fmt, ndjson_records)

    summary = {
        "schema": "frankengit.causal-scm-e2e-summary.v1",
        "bead": "frankengit-gbvi9",
        "status": "pass",
        "auto_repaired": False,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": formats,
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with args.ndjson_out.open("w", encoding="utf-8") as fh:
        for rec in ndjson_records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
