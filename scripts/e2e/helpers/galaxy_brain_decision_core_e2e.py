#!/usr/bin/env python3
"""Companion E2E & Counterfactual-Replay verifier for A11 (frankengit-6mj0m).

Exercises a real prebuilt `fg` binary end-to-end across SHA-1 and SHA-256:
  1. CLI registration (`fg --help`, `fg witness --help`, `fg witness matrices --json`)
     and all 8 Galaxy-Brain CardKinds (`posterior_core`..`voi`).
  2. Counterfactual Truthfulness Audit across ALL 5 compiled Loss Matrices
     (`policy_delivery`, `ivm_maintenance`, `s3_fifo_admission`, `combiner_batching`,
     `storage_repair`) in BOTH SHA-1 (40-hex) and SHA-256 (64-hex):
       - Tight threshold check: `shift_ppm - 1` MUST NOT flip `a*`;
       - Exact flip check: `shift_ppm` MUST flip `a*` to `counterfactual_target_action`;
       - Planted non-vacuity mutant control: contradicting counterfactual card MUST fail!
  3. Bit-Exact Offline Replay Reproducibility from logged `frankengit.e2e.v1` NDJSON:
       - Replays every logged decision through `fg witness verify-card --json` (pass + 1-hex tamper fail);
       - Live SHA-1 & SHA-256 `fg init` + `fg doctor` default vs `--explain`/`--galaxy-brain`;
       - Live `fg compat-ledger --help` & `--explain`/`--galaxy-brain` default backward compatibility.
  4. Adversarial, Fail-Closed Conservative Fallback & Constitutional Source Audits:
       - Zero `f64`/`f32` arithmetic & `#![forbid(unsafe_code)]` in `decision_core.rs`,
         `galaxy_brain.rs`, and `witness_cli.rs`;
       - Unnormalized ppm posteriors, empty posterior, wrong-length posterior, `u64::MAX`
         overflow, under-calibrated samples, all 5 explicit fallback triggers, and NaN/float
         tokens fail closed to each matrix's exact `conservative_action` (or clean exit 2);
       - Oversized claim/card budget cap (>16 KiB) & cross-hash-domain SHA mismatch refused;
       - Secret bearer-token non-leakage check in `--explain`/`--galaxy-brain`;
       - `SIGTERM` cancellation cleanup check (`orphans == []`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


SHA1_GIT_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
SHA256_GIT_SHA = (
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
TENANT_HEX = "11111111111111111111111111111111"
REPO_SHA1_HEX = "22222222222222222222222222222222"
REPO_SHA256_HEX = "33333333333333333333333333333333"

ALL_CARD_KINDS = [
    "posterior_core",
    "conformal_budget",
    "e_fdr",
    "obstruction_witness",
    "regime_transition",
    "rewrite_cert",
    "info_budget",
    "voi",
]

BOUNDARY_POSTERIORS: dict[str, list[int]] = {
    "policy_delivery": [900_000, 50_000, 50_000],
    "ivm_maintenance": [920_000, 50_000, 30_000],
    "s3_fifo_admission": [850_000, 100_000, 50_000],
    "combiner_batching": [880_000, 80_000, 40_000],
    "storage_repair": [900_000, 60_000, 40_000],
}

FALLBACK_TRIGGERS = [
    "evidence_gap",
    "support_failure",
    "regime_alarm",
    "numeric_bound_violation",
    "stale_window",
]

SECRET_CANARY = "fgit-secret-canary-bearer-6mj0m-DO-NOT-LEAK"


def run_fg(
    fg_bin: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [str(fg_bin), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        check=False,
    )


def assert_no_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise AssertionError(f"floating-point value forbidden at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            assert_no_floats(v, f"{path}[{i}]")


def verify_counterfactual_on_fg(
    fg_bin: Path,
    domain: str,
    states: list[str],
    base_posterior: list[int],
    base_action: str,
    card: dict[str, Any],
    object_format: str,
    git_sha: str,
) -> dict[str, Any]:
    """Perturbs posterior just before and at `shift_ppm` and verifies exact flip."""
    vals = card["values"]
    from_state = vals["counterfactual_from_state"]
    to_state = vals["counterfactual_to_state"]
    shift_ppm = int(vals["counterfactual_shift_ppm"])
    target_action = vals["counterfactual_target_action"]

    from_idx = states.index(from_state)
    to_idx = states.index(to_state)
    if shift_ppm <= 0 or shift_ppm > base_posterior[from_idx]:
        raise AssertionError(
            f"{domain}: invalid shift_ppm={shift_ppm} for posterior={base_posterior}"
        )

    # 1. Tightness check: shift_ppm - 1 MUST NOT flip to target_action yet.
    if shift_ppm > 1:
        sub_post = list(base_posterior)
        sub_post[from_idx] -= shift_ppm - 1
        sub_post[to_idx] += shift_ppm - 1
        sub_res = run_fg(
            fg_bin,
            [
                "witness",
                "decide",
                "--domain",
                domain,
                "--posterior",
                ",".join(str(x) for x in sub_post),
                "--object-format",
                object_format,
                "--git-sha",
                git_sha,
                "--json",
            ],
        )
        if sub_res.returncode != 0:
            raise AssertionError(
                f"{domain}: sub-threshold decide failed: {sub_res.stderr}"
            )
        sub_json = json.loads(sub_res.stdout)
        if sub_json["action"] != base_action:
            raise AssertionError(
                f"{domain}: flipped prematurely at shift_ppm-1={shift_ppm - 1}: "
                f"{base_action} -> {sub_json['action']} (expected stay {base_action})"
            )

    # 2. Exact flip check: shift_ppm MUST flip a* to target_action!
    flip_post = list(base_posterior)
    flip_post[from_idx] -= shift_ppm
    flip_post[to_idx] += shift_ppm
    flip_res = run_fg(
        fg_bin,
        [
            "witness",
            "decide",
            "--domain",
            domain,
            "--posterior",
            ",".join(str(x) for x in flip_post),
            "--object-format",
            object_format,
            "--git-sha",
            git_sha,
            "--json",
        ],
    )
    if flip_res.returncode != 0:
        raise AssertionError(f"{domain}: flip decide failed: {flip_res.stderr}")
    flip_json = json.loads(flip_res.stdout)
    if flip_json["action"] != target_action:
        raise AssertionError(
            f"{domain} ({object_format}): counterfactual lied! Shifting {shift_ppm} ppm "
            f"{from_state}->{to_state} yielded {flip_json['action']!r}, expected {target_action!r}"
        )
    return {
        "domain": domain,
        "object_format": object_format,
        "base_action": base_action,
        "target_action": target_action,
        "from_state": from_state,
        "to_state": to_state,
        "shift_ppm": shift_ppm,
        "tight_at_minus_one": True,
        "flipped_at_exact_shift": True,
    }


def check_constitutional_source_hygiene(repo_root: Path) -> dict[str, Any]:
    """Checks zero f64/f32 arithmetic and #![forbid(unsafe_code)] in A11 sources."""
    decision_core = repo_root / "crates/fgit-statistics/src/decision_core.rs"
    galaxy_brain = repo_root / "crates/fgit-evidence/src/galaxy_brain.rs"
    witness_cli = repo_root / "crates/fgit-cli/src/witness_cli.rs"
    lib_files = [
        repo_root / "crates/fgit-statistics/src/lib.rs",
        repo_root / "crates/fgit-evidence/src/lib.rs",
        repo_root / "crates/fgit-cli/src/lib.rs",
    ]
    for lf in lib_files:
        txt = lf.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in txt:
            raise AssertionError(f"missing #![forbid(unsafe_code)] in {lf}")

    float_pat = re.compile(r"\b(f32|f64)\b")
    for src in (decision_core, galaxy_brain, witness_cli):
        # Strip comments and string literals before scanning for f32/f64 tokens.
        code_lines: list[str] = []
        for line in src.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            no_comment = line.split("//", 1)[0]
            no_strings = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_comment)
            code_lines.append(no_strings)
        joined = "\n".join(code_lines)
        match = float_pat.search(joined)
        if match:
            raise AssertionError(
                f"forbidden floating-point type `{match.group(1)}` found in {src}"
            )
    return {
        "forbid_unsafe_crates": [str(p.relative_to(repo_root)) for p in lib_files],
        "zero_float_files": [
            str(p.relative_to(repo_root))
            for p in (decision_core, galaxy_brain, witness_cli)
        ],
    }


def check_sigterm_cancellation(fg_bin: Path, work: Path) -> dict[str, Any]:
    """Spawns a witness decision worker in its own process group, sends SIGTERM, verifies clean reap & 0 orphans."""
    loop_script = work / "sigterm_worker.py"
    loop_script.write_text(
        "import os, signal, subprocess, sys\n"
        "fg = sys.argv[1]\n"
        "stop = False\n"
        "active_pid = None\n"
        "def on_term(_sig, _frame):\n"
        "    global stop\n"
        "    stop = True\n"
        "    pid = active_pid\n"
        "    if pid is not None:\n"
        "        try:\n"
        "            os.kill(pid, signal.SIGTERM)\n"
        "        except ProcessLookupError:\n"
        "            pass\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "print('READY', flush=True)\n"
        "while not stop:\n"
        "    proc = subprocess.Popen(\n"
        "        [fg, 'witness', 'decide', '--domain', 'policy_delivery',\n"
        "         '--posterior', '900000,50000,50000', '--json', '--galaxy-brain'],\n"
        "        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
        "    )\n"
        "    active_pid = proc.pid\n"
        "    if stop:\n"
        "        try:\n"
        "            os.kill(proc.pid, signal.SIGTERM)\n"
        "        except ProcessLookupError:\n"
        "            pass\n"
        "    proc.wait()\n"
        "    active_pid = None\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, "-IB", str(loop_script), str(fg_bin)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    ready_line = proc.stdout.readline().strip()
    if ready_line != "READY":
        proc.kill()
        stderr_out = proc.stderr.read()
        proc.wait()
        raise AssertionError(
            f"cancellation worker failed to signal READY: {ready_line!r} stderr={stderr_out!r}"
        )

    time.sleep(0.05)
    t0 = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=10)
    drain_ms = int((time.monotonic() - t0) * 1000)
    stderr_out = proc.stderr.read()
    if rc not in (0, -signal.SIGTERM):
        raise AssertionError(f"unexpected SIGTERM exit code: {rc}; stderr={stderr_out!r}")

    # Confirm zero orphan `fg witness` processes left in the worker process group or with our parent PID.
    ps_out = subprocess.run(
        ["ps", "-o", "pid=,ppid=,pgid=,args=", "-g", str(proc.pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    orphans = [ln.strip() for ln in ps_out.stdout.splitlines() if ln.strip()]
    if orphans:
        raise AssertionError(f"orphan process-group members remained after SIGTERM: {orphans}")
    return {"sigterm_exit": rc, "drain_ms": drain_ms, "orphans": orphans}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--ndjson-out", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    fg_bin = Path(args.fg).resolve()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    ndjson_path = Path(args.ndjson_out).resolve()
    summary_path = Path(args.summary).resolve()

    fg_sha256 = hashlib.sha256(fg_bin.read_bytes()).hexdigest()
    summary: dict[str, Any] = {
        "schema": "frankengit.e2e.v1",
        "schema_version": 1,
        "bead": "frankengit-6mj0m",
        "fg_bin": str(fg_bin),
        "fg_sha256": fg_sha256,
    }

    # 1. Constitutional source audit (zero f32/f64, #![forbid(unsafe_code)]).
    summary["source_audit"] = check_constitutional_source_hygiene(repo_root)

    # 2. CLI registration checks (`fg --help`, `fg witness --help`, `fg witness matrices --json`).
    fg_help = run_fg(fg_bin, ["--help"])
    fg_help_text = fg_help.stdout + fg_help.stderr
    if "fg witness" not in fg_help_text:
        raise AssertionError(
            f"`fg --help` must register `fg witness`; got:\n{fg_help_text[:400]}"
        )
    w_help = run_fg(fg_bin, ["witness", "--help"])
    if w_help.returncode != 0 or "--galaxy-brain" not in w_help.stdout:
        raise AssertionError(f"`fg witness --help` failed: rc={w_help.returncode}")

    mat_res = run_fg(fg_bin, ["witness", "matrices", "--json"])
    if mat_res.returncode != 0:
        raise AssertionError(f"`fg witness matrices --json` failed: {mat_res.stderr}")
    mat_payload = json.loads(mat_res.stdout)
    assert_no_floats(mat_payload)
    matrices = mat_payload["matrices"]
    if len(matrices) != 5:
        raise AssertionError(f"expected 5 compiled loss matrices, got {len(matrices)}")
    matrix_by_domain = {m["domain"]: m for m in matrices}
    expected_domains = set(BOUNDARY_POSTERIORS.keys())
    if set(matrix_by_domain.keys()) != expected_domains:
        raise AssertionError(f"unexpected domains: {set(matrix_by_domain.keys())}")
    summary["matrices_count"] = len(matrices)
    summary["policy_ids"] = {d: m["policy_id"] for d, m in matrix_by_domain.items()}

    # 3. Counterfactual Truthfulness Audit (all 5 matrices x SHA-1 & SHA-256) +
    #    NDJSON evidence logging for offline bit-exact replay!
    ndjson_records: list[dict[str, Any]] = []
    counterfactual_verdicts: list[dict[str, Any]] = []
    planted_mutant_rejected = False

    for object_format, git_sha in [("sha1", SHA1_GIT_SHA), ("sha256", SHA256_GIT_SHA)]:
        for domain, posterior in BOUNDARY_POSTERIORS.items():
            m = matrix_by_domain[domain]
            claim_id = f"CLM-A11-{domain.upper()}"
            evidence_id = f"ev-6mj0m-{domain}-{object_format}"
            trace_id = f"trace-6mj0m-{domain}-{object_format}"
            res = run_fg(
                fg_bin,
                [
                    "witness",
                    "decide",
                    "--domain",
                    domain,
                    "--posterior",
                    ",".join(str(x) for x in posterior),
                    "--calibration-samples",
                    "48",
                    "--min-calibration-samples",
                    "8",
                    "--card-kind",
                    "posterior_core",
                    "--claim-id",
                    claim_id,
                    "--evidence-id",
                    evidence_id,
                    "--trace-id",
                    trace_id,
                    "--object-format",
                    object_format,
                    "--git-sha",
                    git_sha,
                    "--json",
                    "--galaxy-brain",
                ],
                env_extra={
                    "FGIT_API_TOKEN": SECRET_CANARY,
                    "AUTHORIZATION": f"Bearer {SECRET_CANARY}",
                },
            )
            if res.returncode != 0:
                raise AssertionError(
                    f"decide failed for {domain}/{object_format}: {res.stderr}"
                )
            if SECRET_CANARY in res.stdout or SECRET_CANARY in res.stderr:
                raise AssertionError(
                    f"secret canary leaked in `fg witness decide --galaxy-brain` for {domain}"
                )
            payload = json.loads(res.stdout)
            assert_no_floats(payload)
            if payload["fallback_triggered"]:
                raise AssertionError(
                    f"calibrated boundary posterior unexpectedly triggered fallback on {domain}"
                )
            card = payload["galaxy_brain_card"]
            links = card["evidence_links"]
            assert links["claim_id"] == claim_id
            assert links["evidence_id"] == evidence_id
            assert links["policy_id"] == m["policy_id"]
            assert links["trace_id"] == trace_id
            assert links["git_sha"] == git_sha
            assert links["object_format"] == object_format
            assert card["card_sha256"] == payload["card_sha256"]
            assert card["id"] == payload["card_id"]
            assert card["id"].startswith("gb-post-")

            # Verify default (without --galaxy-brain) stays backward-compatible (omits card body).
            default_res = run_fg(
                fg_bin,
                [
                    "witness",
                    "decide",
                    "--domain",
                    domain,
                    "--posterior",
                    ",".join(str(x) for x in posterior),
                    "--calibration-samples",
                    "48",
                    "--min-calibration-samples",
                    "8",
                    "--object-format",
                    object_format,
                    "--git-sha",
                    git_sha,
                    "--json",
                ],
            )
            if default_res.returncode != 0:
                raise AssertionError(f"default decide failed for {domain}")
            default_payload = json.loads(default_res.stdout)
            if "galaxy_brain_card" in default_payload:
                raise AssertionError(
                    f"default `fg witness decide --json` (without --galaxy-brain) must omit galaxy_brain_card"
                )
            if default_payload["action"] != payload["action"]:
                raise AssertionError("default vs --galaxy-brain decision diverged")

            # Verify tight + exact counterfactual flip!
            verdict = verify_counterfactual_on_fg(
                fg_bin,
                domain,
                m["states"],
                posterior,
                payload["action"],
                card,
                object_format,
                git_sha,
            )
            counterfactual_verdicts.append(verdict)

            # Planted non-vacuity mutant control (once on policy_delivery/sha1):
            # contradict the real shift_ppm with bogus shift=1 and wrong target action -> MUST fail!
            if domain == "policy_delivery" and object_format == "sha1":
                bogus_card = json.loads(json.dumps(card))
                bogus_card["values"]["counterfactual_shift_ppm"] = 1
                bogus_card["values"]["counterfactual_target_action"] = "rollback"
                try:
                    verify_counterfactual_on_fg(
                        fg_bin,
                        domain,
                        m["states"],
                        posterior,
                        payload["action"],
                        bogus_card,
                        object_format,
                        git_sha,
                    )
                except AssertionError:
                    planted_mutant_rejected = True
                else:
                    raise AssertionError(
                        "planted bogus counterfactual card was NOT rejected by verifier!"
                    )

            ndjson_records.append(
                {
                    "schema": "frankengit.e2e.v1",
                    "schema_version": 1,
                    "kind": "witness_decision_evidence",
                    "domain": domain,
                    "posterior": posterior,
                    "calibration_samples": 48,
                    "min_calibration_samples": 8,
                    "card_kind": "posterior_core",
                    "claim_id": claim_id,
                    "evidence_id": evidence_id,
                    "trace_id": trace_id,
                    "object_format": object_format,
                    "git_sha": git_sha,
                    "card_id": card["id"],
                    "card_sha256": card["card_sha256"],
                    "policy_id": m["policy_id"],
                }
            )

    if not planted_mutant_rejected:
        raise AssertionError("planted counterfactual mutant test did not execute")

    # Persist NDJSON evidence log and run bit-exact offline replay verification on EVERY line!
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    with ndjson_path.open("w", encoding="utf-8") as fh:
        for rec in ndjson_records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    replayed_count = 0
    tamper_rejected = False
    for line in ndjson_path.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        v_args = [
            "witness",
            "verify-card",
            "--domain",
            rec["domain"],
            "--posterior",
            ",".join(str(x) for x in rec["posterior"]),
            "--calibration-samples",
            str(rec["calibration_samples"]),
            "--min-calibration-samples",
            str(rec["min_calibration_samples"]),
            "--card-kind",
            rec["card_kind"],
            "--claim-id",
            rec["claim_id"],
            "--evidence-id",
            rec["evidence_id"],
            "--trace-id",
            rec["trace_id"],
            "--object-format",
            rec["object_format"],
            "--git-sha",
            rec["git_sha"],
            "--expected-card-id",
            rec["card_id"],
            "--expected-card-sha256",
            rec["card_sha256"],
            "--json",
        ]
        v_res = run_fg(fg_bin, v_args)
        if v_res.returncode != 0:
            raise AssertionError(
                f"offline replay verify-card failed on {rec['evidence_id']}: {v_res.stdout} {v_res.stderr}"
            )
        v_json = json.loads(v_res.stdout)
        if not v_json.get("verified"):
            raise AssertionError(f"verify-card returned verified=false: {v_json}")
        replayed_count += 1

        if not tamper_rejected:
            bad_sha = ("0" if rec["card_sha256"][0] != "0" else "1") + rec["card_sha256"][1:]
            t_args = [bad_sha if x == rec["card_sha256"] else x for x in v_args]
            t_res = run_fg(fg_bin, t_args)
            if t_res.returncode != 3:
                raise AssertionError(
                    f"tampered card digest must exit 3, got {t_res.returncode}: {t_res.stdout}"
                )
            t_json = json.loads(t_res.stdout)
            if t_json.get("verified") is not False:
                raise AssertionError(f"tampered card must report verified=false: {t_json}")
            tamper_rejected = True

    assert replayed_count == 10
    assert tamper_rejected

    # 4. Verify all 8 Galaxy-Brain CardKinds in JSON + Unicode box + verify-card.
    for ck in ALL_CARD_KINDS:
        ck_json_res = run_fg(
            fg_bin,
            [
                "witness",
                "decide",
                "--domain",
                "storage_repair",
                "--posterior",
                "900000,60000,40000",
                "--card-kind",
                ck,
                "--object-format",
                "sha256",
                "--git-sha",
                SHA256_GIT_SHA,
                "--json",
                "--galaxy-brain",
            ],
        )
        if ck_json_res.returncode != 0:
            raise AssertionError(f"card-kind {ck} JSON failed: {ck_json_res.stderr}")
        ck_payload = json.loads(ck_json_res.stdout)
        assert ck_payload["galaxy_brain_card"]["card_kind"] == ck

        ck_box_res = run_fg(
            fg_bin,
            [
                "witness",
                "decide",
                "--domain",
                "storage_repair",
                "--posterior",
                "900000,60000,40000",
                "--card-kind",
                ck,
                "--object-format",
                "sha256",
                "--git-sha",
                SHA256_GIT_SHA,
                "--explain",
            ],
        )
        if (
            ck_box_res.returncode != 0
            or "╭" not in ck_box_res.stdout
            or "╰" not in ck_box_res.stdout
            or "│" not in ck_box_res.stdout
        ):
            raise AssertionError(
                f"card-kind {ck} Unicode box rendering failed: rc={ck_box_res.returncode}"
            )

    # 5. Live SHA-1 & SHA-256 `fg init` + `fg doctor` default vs `--explain`/`--galaxy-brain`
    #    and `fg compat-ledger --explain` / `--galaxy-brain` backward compatibility!
    doctor_cards: dict[str, str] = {}
    for fmt, repo_hex in [("sha1", REPO_SHA1_HEX), ("sha256", REPO_SHA256_HEX)]:
        repo_dir = work / f"node-{fmt}"
        repo_dir.mkdir(parents=True, exist_ok=True)
        init_res = run_fg(fg_bin, ["init", str(repo_dir), TENANT_HEX, repo_hex, fmt])
        if init_res.returncode != 0:
            raise AssertionError(f"fg init ({fmt}) failed: {init_res.stderr}")

        doc_plain = run_fg(
            fg_bin, ["doctor", str(repo_dir), TENANT_HEX, repo_hex, "--json"]
        )
        if doc_plain.returncode != 0:
            raise AssertionError(f"fg doctor --json ({fmt}) failed: {doc_plain.stderr}")
        plain_json = json.loads(doc_plain.stdout)
        if "galaxy_brain_card" in doc_plain.stdout or "gb-obst-" in doc_plain.stderr:
            raise AssertionError(
                f"default `fg doctor --json` ({fmt}) must stay backward-compatible without explain card"
            )
        assert plain_json.get("schema_version") is not None

        doc_explain = run_fg(
            fg_bin,
            ["doctor", str(repo_dir), TENANT_HEX, repo_hex, "--json", "--explain"],
            env_extra={"FGIT_API_TOKEN": SECRET_CANARY},
        )
        if doc_explain.returncode != 0:
            raise AssertionError(
                f"fg doctor --json --explain ({fmt}) failed: {doc_explain.stderr}"
            )
        if SECRET_CANARY in doc_explain.stdout or SECRET_CANARY in doc_explain.stderr:
            raise AssertionError(f"secret canary leaked in fg doctor --explain ({fmt})")
        # Stdout stays 100% identical primary doctor JSON; stderr carries canonical GalaxyBrainCard JSON!
        explain_primary = json.loads(doc_explain.stdout)
        assert explain_primary["schema_version"] == plain_json["schema_version"]
        doc_card = json.loads(doc_explain.stderr.strip().splitlines()[-1])
        assert_no_floats(doc_card)
        assert doc_card["card_kind"] == "obstruction_witness"
        assert doc_card["evidence_links"]["claim_id"] == "CLM-DOCTOR-REPAIR"
        doctor_cards[fmt] = doc_card["card_sha256"]

    # `fg compat-ledger` default vs `--explain` / `--galaxy-brain` check.
    cl_plain = run_fg(fg_bin, ["compat-ledger", "--help"])
    cl_explain = run_fg(
        fg_bin,
        ["compat-ledger", "--help", "--explain"],
        env_extra={"FGIT_API_TOKEN": SECRET_CANARY},
    )
    if cl_plain.returncode != 0 or cl_explain.returncode != 0:
        raise AssertionError(
            f"fg compat-ledger --help/--explain failed: plain={cl_plain.returncode}, explain={cl_explain.returncode}, stderr={cl_explain.stderr}"
        )
    if SECRET_CANARY in cl_explain.stdout or SECRET_CANARY in cl_explain.stderr:
        raise AssertionError("secret canary leaked in fg compat-ledger --explain")
    if "╭" not in cl_explain.stdout and "gb-efdr-" not in (cl_explain.stdout + cl_explain.stderr):
        raise AssertionError(
            f"fg compat-ledger --explain did not emit e_fdr Galaxy-Brain card; stdout={cl_explain.stdout!r}, stderr={cl_explain.stderr!r}"
        )

    # 6. Adversarial & Fail-Closed Conservative Fallback Controls across ALL 5 domains!
    adversarial_cases = [
        ("unnormalized_low", "500000,100000,100000", "32", "1", None),
        ("unnormalized_high", "900000,900000,900000", "32", "1", None),
        ("empty_posterior", "", "32", "1", None),
        ("wrong_arity", "1000000", "32", "1", None),
        ("u64_max_overflow", "18446744073709551615,0,0", "32", "1", None),
        ("under_calibrated", "900000,50000,50000", "2", "16", None),
    ]
    for trig in FALLBACK_TRIGGERS:
        adversarial_cases.append(
            (f"trigger_{trig}", "900000,50000,50000", "32", "1", trig)
        )

    adversarial_verified = 0
    for domain, m in matrix_by_domain.items():
        conservative = m["conservative_action"]
        for label, post_str, cal, min_cal, trig in adversarial_cases:
            cmd = [
                "witness",
                "decide",
                "--domain",
                domain,
                "--posterior",
                post_str,
                "--calibration-samples",
                cal,
                "--min-calibration-samples",
                min_cal,
                "--json",
                "--galaxy-brain",
            ]
            if trig is not None:
                cmd.extend(["--fallback-trigger", trig])
            res = run_fg(fg_bin, cmd)
            if res.returncode != 0:
                raise AssertionError(
                    f"adversarial fallback {domain}/{label} crashed/errored instead of fail-closed fallback: rc={res.returncode} stderr={res.stderr}"
                )
            out = json.loads(res.stdout)
            assert_no_floats(out)
            if not out["fallback_triggered"] or out["action"] != conservative:
                raise AssertionError(
                    f"{domain}/{label}: MUST fail closed to conservative_action={conservative!r} "
                    f"with fallback_triggered=true, got action={out['action']!r} fallback={out['fallback_triggered']}"
                )
            adversarial_verified += 1

    # NaN / float posterior MUST refuse cleanly with exit 2 (never parse floats or panic!).
    for bad_post in ["NaN,0.5,0.5", "0.9,0.05,0.05", "inf,0,0", "-1,500000,500001"]:
        nan_res = run_fg(
            fg_bin,
            [
                "witness",
                "decide",
                "--domain",
                "policy_delivery",
                "--posterior",
                bad_post,
                "--json",
            ],
        )
        if nan_res.returncode == 0:
            raise AssertionError(f"float/NaN/negative posterior `{bad_post}` MUST be refused!")

    # Oversized card payload (> 2048 field / > 16 KiB card) MUST refuse pre-allocation!
    oversized_res = run_fg(
        fg_bin,
        [
            "witness",
            "decide",
            "--domain",
            "policy_delivery",
            "--posterior",
            "900000,50000,50000",
            "--claim-id",
            "C" * 4096,
            "--json",
            "--galaxy-brain",
        ],
    )
    if oversized_res.returncode == 0:
        raise AssertionError("oversized claim_id (> 2048B) MUST be refused fail-closed!")

    # Cross-hash-domain git_sha mismatch MUST refuse fail-closed!
    for bad_fmt, bad_sha in [("sha1", SHA256_GIT_SHA), ("sha256", SHA1_GIT_SHA)]:
        cross_res = run_fg(
            fg_bin,
            [
                "witness",
                "decide",
                "--domain",
                "policy_delivery",
                "--posterior",
                "900000,50000,50000",
                "--object-format",
                bad_fmt,
                "--git-sha",
                bad_sha,
                "--json",
            ],
        )
        if cross_res.returncode == 0:
            raise AssertionError(
                f"cross-hash git_sha mismatch ({bad_fmt} with len={len(bad_sha)}) MUST refuse!"
            )

    # 7. SIGTERM cancellation & orphan check.
    cancel_result = check_sigterm_cancellation(fg_bin, work)

    summary["counterfactual_verdicts"] = counterfactual_verdicts
    summary["planted_counterfactual_mutant_rejected"] = planted_mutant_rejected
    summary["offline_replayed_cards"] = replayed_count
    summary["tampered_card_rejected"] = tamper_rejected
    summary["all_8_card_kinds_verified"] = len(ALL_CARD_KINDS)
    summary["doctor_explain_cards"] = doctor_cards
    summary["compat_ledger_explain_verified"] = True
    summary["adversarial_conservative_fallbacks_verified"] = adversarial_verified
    summary["cancellation"] = cancel_result
    summary["status"] = "pass"

    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
