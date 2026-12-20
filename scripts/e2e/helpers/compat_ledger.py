#!/usr/bin/env python3
"""Collect FG-090 inputs for fg compat-ledger. Only the Rust CLI grades them."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess

# These are executable suites, each using FG_BIN. No nested Cargo or oracle substitutes.
SUITES = (
    "node/first_clone",
    "node/first_push",
    "node/sha256_repo_roundtrip",
    "node/source_tree_archive",
    "node/tag_lifecycle",
    "transport/smart_http_smoke",
    "node/stock_http_receive",
    "transport/stock_http_push_faults",
    "transport/stock_push_verdicts",
    "forge/webhook_delivery",
    "forge/release_attachment_records",
    "workflow/merge_queue_races",
    "policy/degradation_matrix",
    "transport/atp_transfer_e2e",
)
# The two multi-producer rows in the README share one run_all.sh receipt.
RUNNER_SUITES = (
    "forge/issues_notifications",
    "forge/pr_workflow_gaps",
    "smokes/candidate_review",
    "smokes/source_review",
)


def sha256_file(path: pathlib.Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_toolchain(repo_root: pathlib.Path) -> str:
    tc_path = repo_root / "rust-toolchain.toml"
    if not tc_path.is_file():
        raise RuntimeError(f"rust-toolchain.toml missing at {tc_path}")
    m = re.search(r'channel\s*=\s*"(nightly-20\d{2}-\d{2}-\d{2})"', tc_path.read_text(encoding="utf-8"))
    if not m:
        raise RuntimeError(f"rust-toolchain.toml missing dated nightly-YYYY-MM-DD channel at {tc_path}")
    return m.group(1)


def run_live_suite_to_ndjson(
    repo_root: pathlib.Path,
    suite_rel: str,
    fg_bin: pathlib.Path,
    artifact_dir: pathlib.Path,
    env_base: dict[str, str],
) -> tuple[int, pathlib.Path, str]:
    artifact_dir.mkdir(parents=True, exist_ok=False)
    env = dict(env_base, FG_BIN=str(fg_bin), FGE_RUN_DIR=str(artifact_dir))
    # Let the harness trap TERM and drain its children before the hard deadline.
    stderr_path = artifact_dir / "stderr.log"
    with (artifact_dir / "stdout.log").open("xb") as stdout, stderr_path.open("xb") as stderr:
        # Give each producer time to finish its own bounded client runs and cleanup.
        # The fault suite runs three separate 900 second cases and a relay preflight.
        deadline = {
            "stock_http_receive.sh": "950s",
            "stock_http_push_faults.sh": "2800s",
            "stock_push_verdicts.sh": "950s",
            "webhook_delivery.sh": "1250s",
            # The degradation suite has a 120s unit phase and a 600s live
            # phase. The ATP suite owns a 420s dual-format campaign.
            "degradation_matrix.sh": "750s",
            "atp_transfer_e2e.sh": "450s",
        }.get(pathlib.Path(suite_rel).name, "120s")
        proc = subprocess.run(
            ["timeout", "-k", "15s", deadline, "bash", str(repo_root / suite_rel)],
            cwd=repo_root, env=env, stdout=stdout, stderr=stderr,
        )
    with stderr_path.open("r", encoding="utf-8", errors="replace") as stream:
        return proc.returncode, artifact_dir / "e2e.ndjson", stream.read(1024)


def collect(repo: pathlib.Path, fg: pathlib.Path, work: pathlib.Path,
            oracle_root: pathlib.Path | None) -> None:
    work.mkdir(parents=True, exist_ok=False)
    original_digest = sha256_file(fg)
    env = {k: v for k, v in os.environ.items() if not k.startswith("FGE_")}
    env.update(FG_BIN=str(fg), FGE_RELEASE_PROFILE="single-node", FGE_QUIET="1")
    if oracle_root is not None:
        env["FGIT_ORACLE_ROOT"] = str(oracle_root)
    for selection in ("partial", "regressed", "withdrawn"):
        (work / selection).mkdir()

    def retain(suite: str, log: pathlib.Path) -> None:
        script = f"scripts/e2e/suites/{suite}.sh"
        slug = suite.replace("/", "_")
        print(json.dumps({"producer": script, "sha256": sha256_file(log)}), flush=True)
        shutil.copyfile(log, work / "partial" / f"{slug}.ndjson")
        if suite != "node/tag_lifecycle":
            shutil.copyfile(log, work / "regressed" / f"{slug}.ndjson")
        if suite != "workflow/merge_queue_races":
            shutil.copyfile(log, work / "withdrawn" / f"{slug}.ndjson")

    # Use the same child bytes for both input forms. The runner owns each
    # process group, its timeout and the first-attempt directory layout.
    runner = work / "runner"
    subprocess.run(
        ["scripts/e2e/run_all.sh", "--out", str(runner), "--timeout", "1550",
         *(f"scripts/e2e/suites/{suite}.sh" for suite in RUNNER_SUITES)],
        cwd=repo, env=env, check=True,
    )
    for suite in RUNNER_SUITES:
        retain(suite, runner / "scripts" / pathlib.Path(suite).name / "attempt-1" / "e2e.ndjson")

    for suite in SUITES:
        script = f"scripts/e2e/suites/{suite}.sh"
        rc, log, detail = run_live_suite_to_ndjson(
            repo, script, fg, work / "producers" / suite.replace("/", "_"), env,
        )
        if rc != 0 or not log.is_file():
            raise RuntimeError(f"{script} failed ({rc}): {detail}")
        retain(suite, log)

    # Keep the original and the actual failed first attempt in separate selections.
    seeded = work / "refuse-import.sh"
    seeded.write_text(
        '#!/usr/bin/env bash\n'
        'if [[ ${1:-} == import ]]; then echo "seeded tag import refusal" >&2; exit 42; fi\n'
        f'exec {shlex.quote(str(fg))} "$@"\n', encoding="utf-8",
    )
    seeded.chmod(0o700)
    rc, log, detail = run_live_suite_to_ndjson(
        repo, "scripts/e2e/suites/node/tag_lifecycle.sh", seeded,
        work / "producers" / "seeded_tag_regression", env,
    )
    if rc != 1 or not log.is_file():
        raise RuntimeError(f"expected a real failed tag run, got {rc}: {detail}")
    shutil.copyfile(log, work / "regressed" / "node_tag_lifecycle.ndjson")
    if sha256_file(fg) != original_digest:
        raise RuntimeError("FG_BIN changed during the producer campaign")
    print(json.dumps({"fg_sha256": original_digest, "toolchain": read_toolchain(repo),
                      "seeded_exit": rc, "seeded_sha256": sha256_file(log)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--fg-bin", required=True, type=pathlib.Path)
    parser.add_argument("--workdir", required=True, type=pathlib.Path)
    parser.add_argument("--oracle-root", type=pathlib.Path)
    args = parser.parse_args()
    collect(args.repo_root.resolve(), args.fg_bin.resolve(), args.workdir.resolve(), args.oracle_root)
