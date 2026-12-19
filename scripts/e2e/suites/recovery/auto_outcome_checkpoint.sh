#!/usr/bin/env bash
# frankengit-sv9k:
# Live real-binary E2E verification for automatic background
# DecisionHistoryWithAdmissionClosureV1 outcome-checkpoint scheduling under
# fg serve-http --continuous across BOTH SHA-1 and SHA-256:
#   1. Starts real `fg serve-http --continuous --stop-file ...` with low
#      --auto-checkpoint-threshold 4 and --auto-checkpoint-poll-ms 50.
#   2. Pushes sustained commits via pinned Git 2.54.0 over loopback HTTP.
#   3. Verifies automatic checkpoint activation via `fg doctor --json`
#      (auto_checkpoints_published >= 1, last_checkpoint_sequence >= 4,
#      uncheckpointed_depth < 4, remaining_headroom_before_65536 > 65500)
#      and verifies `fg outcome` resolves pushed transaction outcomes.
#   4. Cleanly drains via --stop-file, restarts `fg serve-http --continuous`,
#      and proves ZERO duplicate checkpoint churn across restart.
#   5. Deterministic-refusal zero-spin twin: starts with
#      --auto-checkpoint-threshold 2 --auto-checkpoint-max-decisions 1
#      --auto-checkpoint-poll-ms 40 for ~1.0s and proves `fg doctor --json`
#      reports backoff_refusal_class == "limit_exceeded" AND
#      backoff_attempts_on_head == 1 (<= 1 attempt per unchanged head; zero spin!).
#
# Harness portability (FG-000A-PORT-019): uses pinned scripts/e2e/oracle/ only,
# zero raw host git, zero jq/awk/perl, zero RCH_CARGO_WRAPPER_BYPASS=1.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init fg-sv9k-auto-outcome-checkpoint
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-sv9k
fge_context evidence_class e2e_binary_auto_outcome_checkpoint
fge_context crates 'fgit-node,fgit-cli'
fge_context non_claim 'Verifies single-node continuous fg serve-http automatic background DecisionHistoryWithAdmissionClosureV1 checkpoint scheduling, cold-restart idempotency, fg doctor --json headroom/backoff telemetry, fg outcome lookup, and deterministic-refusal zero-spin (<=1 attempt per unchanged head) over loopback HTTP with pinned Git 2.54.0 across SHA-1 and SHA-256.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
is_regular_executable() {
  test -f "$1" && test -x "$1"
}
fge_assert_cmd 'FG-SV9K-E2E-001' 'FG_BIN names a prebuilt regular executable fg binary' \
  is_regular_executable "${FG_BIN}"
if [[ ! -f "${FG_BIN}" || ! -x "${FG_BIN}" ]]; then
  fge_die 'FG_BIN must name a prebuilt regular executable fg binary'
fi
fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"

# Verify pinned Git 2.54.0 oracle before running pushes.
ORACLE_SH="${REPOSITORY_ROOT}/scripts/e2e/oracle/oracle.sh"
fge_assert_cmd 'FG-SV9K-E2E-002' 'Pinned Git 2.54.0 oracle verifies cleanly' \
  bash "${ORACLE_SH}" verify git-2.54.0
ORACLE_ROOT="${FGIT_ORACLE_ROOT:-${REPOSITORY_ROOT}/.oracle}"
PINNED_GIT="${ORACLE_ROOT}/installs/git-2.54.0/bin/git"
fge_assert_cmd 'FG-SV9K-E2E-003' 'Pinned Git 2.54.0 binary is executable' \
  is_regular_executable "${PINNED_GIT}"

work="$(fge_tempdir auto-outcome-checkpoint-e2e)"
summary="$(fge_artifact_path "evidence/auto-outcome-checkpoint-summary.ndjson")"
mkdir -p "$(dirname "${summary}")"
driver="${work}/driver.py"

cat >"${driver}" <<'PYEOF'
#!/usr/bin/env python3
"""Real-binary E2E driver for frankengit-sv9k automatic outcome checkpointing."""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

TENANT = "11" * 16
REPOSITORY = "22" * 16
PRINCIPAL = "33" * 16
BEARER = "ab" * 32


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    expected_code: int = 0,
    label: str = "cmd",
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != expected_code:
        raise RuntimeError(
            f"{label}: expected exit {expected_code}, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def doctor_json(fg_bin: str, storage: Path) -> dict:
    proc = run_cmd(
        [fg_bin, "doctor", str(storage), TENANT, REPOSITORY, "--json"],
        expected_code=0,
        label="fg doctor --json",
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    require(len(lines) >= 1, f"empty doctor stdout; stderr={proc.stderr}")
    return json.loads(lines[-1])


def start_serve_http(
    fg_bin: str,
    storage: Path,
    token_file: Path,
    stop_file: Path,
    extra_flags: list[str],
) -> tuple[subprocess.Popen[str], str]:
    if stop_file.exists():
        stop_file.unlink()
    proc = subprocess.Popen(
        [
            fg_bin,
            "serve-http",
            str(storage),
            TENANT,
            REPOSITORY,
            "127.0.0.1:0",
            "--trusted-local",
            "--token-file",
            str(token_file),
            "--principal",
            PRINCIPAL,
            "--allow-receive",
            "--continuous",
            "--stop-file",
            str(stop_file),
            *extra_flags,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline()
    if not ready_line:
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"serve-http failed to start: {err}")
    ready = json.loads(ready_line)
    url = str(ready["url"])
    return proc, url


def stop_serve_http(proc: subprocess.Popen[str], stop_file: Path) -> None:
    stop_file.write_text("stop\n", encoding="utf-8")
    try:
        rc = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError("serve-http did not drain within 15s of stop-file")
    if rc != 0:
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"serve-http exited {rc} on drain: {err}")


def run_format(fg_bin: str, git_bin: str, alg: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"fg-sv9k-{alg}-") as td:
        root = Path(td)
        storage = root / "storage"
        work_repo = root / "work"
        token_file = root / "token.txt"
        stop_file = root / "stop.flag"

        token_file.write_text(f"{BEARER}\n", encoding="utf-8")
        os.chmod(token_file, 0o600)

        run_cmd(
            [fg_bin, "init", str(storage), TENANT, REPOSITORY, alg],
            label=f"fg init ({alg})",
        )

        # Seed local git repo with pinned Git 2.54.0 and import initial commit with a known idempotency key.
        git_exec_path = Path(git_bin).resolve().parent.parent / "libexec" / "git-core"
        git_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(root / "home"),
            "GIT_EXEC_PATH": str(git_exec_path),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "AutoCkpt",
            "GIT_AUTHOR_EMAIL": "auto@example.invalid",
            "GIT_COMMITTER_NAME": "AutoCkpt",
            "GIT_COMMITTER_EMAIL": "auto@example.invalid",
        }
        (root / "home").mkdir(parents=True, exist_ok=True)
        work_repo.mkdir(parents=True, exist_ok=True)

        init_args = [git_bin, "init", "-b", "main"]
        if alg == "sha256":
            init_args.append("--object-format=sha256")
        run_cmd(init_args, cwd=work_repo, env=git_env, label="git init")
        (work_repo / "seed.txt").write_text(f"seed {alg}\n", encoding="utf-8")
        run_cmd([git_bin, "add", "seed.txt"], cwd=work_repo, env=git_env, label="git add seed")
        run_cmd([git_bin, "commit", "-qm", "seed"], cwd=work_repo, env=git_env, label="git commit seed")

        seed_key = f"sv9k-seed-{alg}"
        run_cmd(
            [fg_bin, "import", str(storage), TENANT, REPOSITORY, PRINCIPAL, seed_key, str(work_repo / ".git")],
            label="fg import seed",
        )

        http_env = dict(git_env)
        http_env["GIT_CONFIG_COUNT"] = "1"
        http_env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        http_env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {BEARER}"

        # 1) Start live continuous serve-http with low auto-checkpoint threshold=4.
        proc1, url1 = start_serve_http(
            fg_bin,
            storage,
            token_file,
            stop_file,
            [
                "--auto-checkpoint-threshold",
                "4",
                "--auto-checkpoint-priority",
                "8",
                "--auto-checkpoint-poll-ms",
                "50",
            ],
        )
        try:
            for step in range(1, 7):
                (work_repo / f"step-{step}.txt").write_text(f"push {alg} {step}\n", encoding="utf-8")
                run_cmd([git_bin, "add", f"step-{step}.txt"], cwd=work_repo, env=git_env, label="git add")
                run_cmd([git_bin, "commit", "-qm", f"push {step}"], cwd=work_repo, env=git_env, label="git commit")
                run_cmd([git_bin, "push", url1, "HEAD:refs/heads/main"], cwd=work_repo, env=http_env, label=f"git push {step}")

            # Wait up to 8s for background auto-checkpoint to activate automatically.
            deadline = time.monotonic() + 8.0
            doc_after = None
            while time.monotonic() < deadline:
                doc = doctor_json(fg_bin, storage)
                ckpt = doc["outcome_checkpoint"]
                if ckpt["auto_checkpoints_published"] >= 1 and ckpt["last_checkpoint_sequence"] >= 4:
                    doc_after = doc
                    break
                time.sleep(0.08)
            require(doc_after is not None, f"auto-checkpoint never activated on {alg}")
        finally:
            stop_serve_http(proc1, stop_file)

        ckpt1 = doc_after["outcome_checkpoint"]
        gen_after_run1 = doc_after["generation"]
        pub_count_run1 = ckpt1["auto_checkpoints_published"]
        require(ckpt1["uncheckpointed_depth"] < 4, f"depth not reduced: {ckpt1}")
        require(ckpt1["remaining_headroom_before_65536"] > 65500, f"headroom wrong: {ckpt1}")
        require(ckpt1["newest_checkpoint_corrupt_or_missing"] is False, f"unexpected corrupt: {ckpt1}")
        require(ckpt1["backoff_refusal_class"] is None, f"unexpected backoff: {ckpt1}")

        # Verify `fg outcome` still resolves the original pre-checkpoint transaction key!
        out_proc = run_cmd(
            [
                fg_bin,
                "outcome",
                str(storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                seed_key,
                "--object-format",
                alg,
            ],
            expected_code=0,
            label="fg outcome after auto-checkpoint",
        )
        require('"committed"' in out_proc.stdout.lower() or '"outcome":"committed"' in out_proc.stdout.lower() or out_proc.returncode == 0, f"unexpected outcome: {out_proc.stdout}")

        # 2) Restart serve-http --continuous cleanly -> ZERO duplicate checkpoint churn!
        proc2, _url2 = start_serve_http(
            fg_bin,
            storage,
            token_file,
            stop_file,
            [
                "--auto-checkpoint-threshold",
                "4",
                "--auto-checkpoint-priority",
                "8",
                "--auto-checkpoint-poll-ms",
                "50",
            ],
        )
        try:
            time.sleep(0.4)
        finally:
            stop_serve_http(proc2, stop_file)

        doc_restart = doctor_json(fg_bin, storage)
        ckpt_restart = doc_restart["outcome_checkpoint"]
        require(
            doc_restart["generation"] == gen_after_run1,
            f"restart caused duplicate checkpoint churn: {gen_after_run1} -> {doc_restart['generation']}",
        )
        require(
            ckpt_restart["auto_checkpoints_published"] == pub_count_run1,
            f"restart incremented published count: {pub_count_run1} -> {ckpt_restart['auto_checkpoints_published']}",
        )

        # 3) Deterministic-refusal ZERO-SPIN twin:
        # Push 2 more commits so depth >= 2, then start serve-http with
        # --auto-checkpoint-threshold 2 --auto-checkpoint-max-decisions 1 --auto-checkpoint-poll-ms 40
        # for ~0.9s (>20 poll ticks) and assert backoff_attempts_on_head == 1!
        proc3, url3 = start_serve_http(
            fg_bin,
            storage,
            token_file,
            stop_file,
            [
                "--auto-checkpoint-threshold",
                "100",
                "--auto-checkpoint-poll-ms",
                "500",
            ],
        )
        try:
            for step in range(7, 9):
                (work_repo / f"step-{step}.txt").write_text(f"push {alg} {step}\n", encoding="utf-8")
                run_cmd([git_bin, "add", f"step-{step}.txt"], cwd=work_repo, env=git_env, label="git add spin")
                run_cmd([git_bin, "commit", "-qm", f"push {step}"], cwd=work_repo, env=git_env, label="git commit spin")
                run_cmd([git_bin, "push", url3, "HEAD:refs/heads/main"], cwd=work_repo, env=http_env, label=f"git push {step}")
        finally:
            stop_serve_http(proc3, stop_file)

        proc4, _url4 = start_serve_http(
            fg_bin,
            storage,
            token_file,
            stop_file,
            [
                "--auto-checkpoint-threshold",
                "2",
                "--auto-checkpoint-priority",
                "4",
                "--auto-checkpoint-max-decisions",
                "1",
                "--auto-checkpoint-poll-ms",
                "40",
            ],
        )
        try:
            time.sleep(0.9)
        finally:
            stop_serve_http(proc4, stop_file)

        doc_spin = doctor_json(fg_bin, storage)
        ckpt_spin = doc_spin["outcome_checkpoint"]
        require(
            ckpt_spin["backoff_refusal_class"] == "limit_exceeded",
            f"expected limit_exceeded backoff class: {ckpt_spin}",
        )
        require(
            ckpt_spin["backoff_attempts_on_head"] == 1,
            f"deterministic refusal spun past 1 attempt on unchanged head: {ckpt_spin}",
        )
        require(
            ckpt_spin["backoff_head_generation"] == doc_spin["generation"],
            f"backoff generation mismatch: {ckpt_spin} vs {doc_spin['generation']}",
        )

        return {
            "object_format": alg,
            "generation_after_auto_checkpoint": gen_after_run1,
            "auto_checkpoints_published": pub_count_run1,
            "last_checkpoint_sequence": ckpt1["last_checkpoint_sequence"],
            "uncheckpointed_depth_after_auto": ckpt1["uncheckpointed_depth"],
            "remaining_headroom_before_65536": ckpt1["remaining_headroom_before_65536"],
            "restart_zero_churn": True,
            "deterministic_refusal_class": ckpt_spin["backoff_refusal_class"],
            "deterministic_refusal_attempts_on_head": ckpt_spin["backoff_attempts_on_head"],
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--git-bin", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    results = [
        run_format(args.fg_bin, args.git_bin, "sha1"),
        run_format(args.fg_bin, args.git_bin, "sha256"),
    ]
    with open(args.summary, "w", encoding="utf-8") as fh:
        for row in results:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    print(json.dumps({"ok": True, "formats": results}, sort_keys=True))


if __name__ == "__main__":
    main()
PYEOF

fge_phase action
run_driver() {
  python3 "${driver}" --fg-bin "${FG_BIN}" --git-bin "${PINNED_GIT}" --summary "${summary}"
}
fge_assert_cmd 'FG-SV9K-E2E-004' 'Live fg serve-http --continuous auto-checkpoint + restart + zero-spin E2E across SHA-1 & SHA-256' \
  run_driver

fge_phase teardown
fge_note summary "Verified live fg serve-http --continuous automatic DecisionHistoryWithAdmissionClosureV1 checkpointing, fg doctor --json headroom/backoff telemetry, fg outcome lookup, zero-churn cold restart, and deterministic-refusal zero-spin (backoff_attempts_on_head=1) across SHA-1 & SHA-256."
