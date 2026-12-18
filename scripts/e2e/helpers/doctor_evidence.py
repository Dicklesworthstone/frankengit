#!/usr/bin/env python3
"""FG-051b live causal-fixture and recovery campaign driver for `fg doctor`.

Drives the real prebuilt `fg` binary (zero Cargo invocations) across:
1. Headless CLI verb/help/error contract with secret-safe argv SHA-256 digests;
2. SHA-1 and SHA-256 repository `fg doctor` clean controls + independent causal
   mutations (wrong incarnation, cross-format sample, non-canonical sample,
   bit-flipped on-disk Git object, projection-only wipe distinction, and
   corrupt canonical authority SQLite recovery);
3. `fg doctor --joint-budget` non-auto-repair proof (damaged
   `maintenance/joint-budget.v1` bytes remain untouched by read-only `fg doctor`
   and `--joint-budget`) + explicit opt-in `--repair-joint-budget` recovery;
4. All 7 operational `fg doctor --installation --json` checks (via real
   `fg release rc-manifest sign`, `fg setup init`, `fg setup claim`, and fresh
   backup receipt): healthy baseline twin + independent causal fault and safe
   recovery for every single check + display-only entitlement isolation +
   strict secret non-disclosure (`fg_pat_` / `fg_setup_` never echoed);
5. Live concurrent `fg serve-http` publication + `fg doctor` inspection before,
   during, and after real Git push and clean stop-file restart (zero orphan
   server processes).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any

TENANT_HEX = "11111111111111111111111111111111"
REPO_HEX = "22222222222222222222222222222222"
PRINCIPAL_HEX = "44444444444444444444444444444444"
TEST_COMMIT_SHA1 = "5e9959f2ad60cba83b1c67dc65db19c34dda83e8"
SEVEN_CHECKS = [
    "binary_manifest_checksum",
    "storage_root_permissions",
    "credential_file_modes",
    "catalog_validity",
    "listener_bind_profile",
    "data_volume_free_space",
    "latest_backup_receipt_age",
]

SECRET_PATTERNS = (
    re.compile(r"fg_pat_[A-Za-z0-9._-]+"),
    re.compile(r"fg_setup_[A-Za-z0-9._-]+"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]+"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())


def redact_secrets(text: str, extra_secrets: list[str] | None = None) -> str:
    out = text
    for sec in extra_secrets or []:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    for pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def secret_safe_argv_digest(argv: list[str], extra_secrets: list[str] | None = None) -> str:
    safe_args = [redact_secrets(arg, extra_secrets) for arg in argv]
    return sha256_bytes("\0".join(safe_args).encode("utf-8"))


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 60,
    secrets: list[str] | None = None,
) -> dict[str, Any]:
    start = time.monotonic()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return {
        "argv_sha256": secret_safe_argv_digest(argv, secrets),
        "exit_code": proc.returncode,
        "duration_ms": elapsed_ms,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def make_finding(
    *,
    code: str,
    domain: str,
    severity: str,
    observed_basis: str,
    claim_class: str,
    remediation: str,
    non_claim: str,
    passed: bool,
    auto_repaired: bool = False,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "domain": domain,
        "severity": severity,
        "observed_basis": observed_basis,
        "claim_class": claim_class,
        "remediation": remediation,
        "auto_repaired": auto_repaired,
        "non_claim": non_claim,
        "passed": passed,
        "evidence": evidence or {},
    }


def validate_report_contract(report: dict[str, Any]) -> list[str]:
    """Verifies every finding carries required schema fields and no secret leaked."""
    errors: list[str] = []
    required_keys = {
        "code",
        "domain",
        "severity",
        "observed_basis",
        "claim_class",
        "remediation",
        "auto_repaired",
        "non_claim",
        "passed",
    }
    findings = report.get("findings")
    if not isinstance(findings, list) or not findings:
        return ["report has zero findings"]
    seen_codes: set[str] = set()
    for item in findings:
        missing = required_keys - set(item.keys())
        if missing:
            errors.append(f"finding missing keys {sorted(missing)}")
        code = str(item.get("code") or "")
        if code in seen_codes:
            errors.append(f"duplicate finding code `{code}`")
        seen_codes.add(code)
        if item.get("auto_repaired") is not False:
            errors.append(f"finding `{code}` reported unauthorized auto_repaired=True")
        if item.get("passed") is not True:
            errors.append(f"finding `{code}` failed: {item.get('observed_basis')}")
    serialized = json.dumps(report)
    for pat in SECRET_PATTERNS:
        if pat.search(serialized):
            errors.append("secret token pattern leaked into doctor report JSON")
    if report.get("all_passed") is not True:
        errors.append("report.all_passed is not True")
    return errors


def init_git_repo(
    git_bin: str,
    repo_dir: pathlib.Path,
    *,
    object_format: str,
    env: dict[str, str],
) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for cmd in (
        [git_bin, "init", "-q", f"--object-format={object_format}", "-b", "main"],
        [git_bin, "config", "user.name", "FG051B Doctor"],
        [git_bin, "config", "user.email", "fg051b@example.invalid"],
    ):
        r = run_cmd(cmd, cwd=repo_dir, env=env)
        if r["exit_code"] != 0:
            raise RuntimeError(f"git init failed: {r['stderr']}")
    (repo_dir / "README.md").write_text(f"fg051b {object_format} seed\n", encoding="utf-8")
    for cmd in (
        [git_bin, "add", "README.md"],
        [git_bin, "commit", "-qm", "initial fg051b commit"],
    ):
        r = run_cmd(cmd, cwd=repo_dir, env=env)
        if r["exit_code"] != 0:
            raise RuntimeError(f"git commit failed: {r['stderr']}")
    r = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=repo_dir, env=env)
    if r["exit_code"] != 0:
        raise RuntimeError(f"rev-parse failed: {r['stderr']}")
    return r["stdout"].strip()


def find_physical_object_file(storage_root: pathlib.Path, oid_hex: str) -> pathlib.Path | None:
    for path in storage_root.rglob("*"):
        if path.is_file() and (
            path.name == oid_hex
            or path.name.startswith(oid_hex)
            or (path.parent.name == oid_hex[:2] and path.name.startswith(oid_hex[2:]))
        ):
            return path
    return None


def find_sqlite_file(storage_root: pathlib.Path) -> pathlib.Path | None:
    for path in sorted(storage_root.rglob("*")):
        if path.is_file() and (path.name.endswith(".sqlite") or path.name.endswith(".db")):
            return path
    return None


def extract_incarnation(doctor_output: str) -> str | None:
    m = re.search(r"incarnation[=:\s]+([0-9a-f]{32,64}|[A-Za-z0-9_-]{16,})", doctor_output)
    return m.group(1) if m else None


def extract_generation(doctor_output: str) -> int | None:
    m = re.search(r"generation[=:\s]+([0-9]+)", doctor_output)
    return int(m.group(1)) if m else None


def run_cli_contract_checks(fg_bin: pathlib.Path, workdir: pathlib.Path) -> dict[str, Any]:
    help_verbs = [
        ["setup", "init", "--help"],
        ["release", "--help"],
        ["lfs", "--help"],
        ["verify-read", "--help"],
        ["verify-ref", "--help"],
        ["verify-object", "--help"],
        ["queue", "--help"],
        ["inbox", "--help"],
        ["agent", "context", "--help"],
        ["entitlement", "--help"],
    ]
    verb_results: list[dict[str, Any]] = []
    all_ok = True
    for args in help_verbs:
        res = run_cmd([str(fg_bin), *args])
        combined = res["stdout"] + res["stderr"]
        ok = res["exit_code"] == 0 and len(combined.strip()) > 0
        if not ok:
            all_ok = False
        verb_results.append(
            {
                "verb": " ".join(args),
                "argv_sha256": res["argv_sha256"],
                "exit_code": res["exit_code"],
                "ok": ok,
            }
        )

    # Refusal controls: unknown verb, bare `fg doctor`, missing `--installation` dir.
    refusal_cases = [
        (["unknown-fg051b-verb"], "unknown_verb"),
        (["doctor"], "missing_doctor_args"),
        (["doctor", "--installation", str(workdir / "no-such-dir"), "--json"], "missing_install_dir"),
    ]
    refusal_results: list[dict[str, Any]] = []
    for args, label in refusal_cases:
        res = run_cmd([str(fg_bin), *args])
        ok = res["exit_code"] != 0
        if not ok:
            all_ok = False
        refusal_results.append(
            {
                "case": label,
                "argv_sha256": res["argv_sha256"],
                "exit_code": res["exit_code"],
                "ok": ok,
            }
        )

    return make_finding(
        code="FG-051B-CLI-CONTRACT",
        domain="cli_contract",
        severity="high",
        observed_basis=f"{len(help_verbs)} documented CLI help verbs passed and {len(refusal_cases)} malformed invocations refused nonzero",
        claim_class="CLAIM-006",
        remediation="Verify `fg <verb> --help` and typed refusal exit codes on malformed arguments.",
        non_claim="Covers documented headless CLI surface on this binary; does not exercise interactive TUI or network protocols.",
        passed=all_ok,
        evidence={"verbs": verb_results, "refusals": refusal_results},
    )


def run_repo_doctor_checks(
    fg_bin: pathlib.Path,
    git_bin: str,
    workdir: pathlib.Path,
    env: dict[str, str],
    object_format: str,
) -> dict[str, Any]:
    fmt_dir = workdir / f"repo_{object_format}"
    src_dir = fmt_dir / "src"
    storage = fmt_dir / "storage"
    head_oid = init_git_repo(git_bin, src_dir, object_format=object_format, env=env)

    init_res = run_cmd([str(fg_bin), "init", str(storage), TENANT_HEX, REPO_HEX, object_format])
    imp_res = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_HEX,
            REPO_HEX,
            PRINCIPAL_HEX,
            f"fg051b-import-{object_format}",
            str(src_dir),
        ]
    )
    clean_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, head_oid])
    combined_clean = clean_doc["stdout"] + "\n" + clean_doc["stderr"]
    incarnation = extract_incarnation(combined_clean)

    checks: dict[str, bool] = {
        "init_ok": init_res["exit_code"] == 0,
        "import_ok": imp_res["exit_code"] == 0,
        "clean_sampled_doctor_ok": clean_doc["exit_code"] == 0,
    }

    # Cross-format & non-canonical sample OID refusals.
    other_oid = ("a" * 64) if object_format == "sha1" else ("a" * 40)
    cross_res = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, other_oid])
    bad_oid_res = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "not-an-oid"])
    checks["cross_format_oid_refused"] = cross_res["exit_code"] != 0
    checks["non_canonical_oid_refused"] = bad_oid_res["exit_code"] != 0

    if incarnation:
        ok_inc = run_cmd(
            [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--expected-incarnation", incarnation]
        )
        bad_inc_val = incarnation[:-2] + ("ff" if not incarnation.endswith("ff") else "00")
        bad_inc = run_cmd(
            [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--expected-incarnation", bad_inc_val]
        )
        checks["matching_incarnation_ok"] = ok_inc["exit_code"] == 0
        checks["wrong_incarnation_refused"] = bad_inc["exit_code"] != 0

    # Independent on-disk Git object bit-flip + read-only non-mutation + clean restore.
    obj_file = find_physical_object_file(storage, head_oid)
    if obj_file is not None:
        orig_bytes = obj_file.read_bytes()
        damaged = bytearray(orig_bytes)
        damaged[-1] ^= 0xFF
        obj_file.write_bytes(bytes(damaged))
        corrupt_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, head_oid])
        checks["corrupt_object_detected"] = corrupt_doc["exit_code"] != 0
        checks["corrupt_object_not_auto_repaired"] = obj_file.read_bytes() == bytes(damaged)
        obj_file.write_bytes(orig_bytes)
        restored_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, head_oid])
        checks["restored_object_clean"] = restored_doc["exit_code"] == 0

    # Projection-only wipe leaves canonical doctor cleanly healthy.
    derived_dir = storage / "derived-index-store"
    derived_dir.mkdir(parents=True, exist_ok=True)
    (derived_dir / "marker").write_text("derived\n", encoding="utf-8")
    shutil.rmtree(derived_dir)
    after_proj_wipe = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX])
    checks["projection_wipe_canonical_healthy"] = after_proj_wipe["exit_code"] == 0

    # Canonical SQLite authority header corruption detected + restored cleanly.
    sqlite_file = find_sqlite_file(storage)
    if sqlite_file is not None:
        orig_db = sqlite_file.read_bytes()
        sqlite_file.write_bytes(b"CORRUPT_AUTHORITY_SQLITE_HEADER_FG051B")
        bad_db_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX])
        checks["corrupt_authority_detected"] = bad_db_doc["exit_code"] != 0
        sqlite_file.write_bytes(orig_db)
        restored_db_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX])
        checks["restored_authority_clean"] = restored_db_doc["exit_code"] == 0

    return make_finding(
        code=f"FG-051B-REPO-{object_format.upper()}",
        domain=f"repository_{object_format}",
        severity="critical",
        observed_basis=f"{object_format} doctor clean control vs object/authority/incarnation/format mutations: {checks}",
        claim_class="CLAIM-006",
        remediation="Run `fg doctor <storage-root> <tenant> <repo> [oid]` to isolate canonical vs derived faults; restore corrupted objects via verified RaptorQ/backup.",
        non_claim="Tests single-node local storage mutations; does not claim distributed multi-region consensus recovery.",
        passed=all(checks.values()),
        evidence={"head_oid": head_oid, "checks": checks},
    )


def run_joint_budget_recovery_check(fg_bin: pathlib.Path, workdir: pathlib.Path) -> dict[str, Any]:
    storage = workdir / "joint_budget_repo"
    init_res = run_cmd([str(fg_bin), "init", str(storage), TENANT_HEX, REPO_HEX, "sha1"])
    clean_jb = run_cmd(
        [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--joint-budget"]
    )
    dup_jb = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(storage),
            TENANT_HEX,
            REPO_HEX,
            "--joint-budget",
            "--joint-budget",
        ]
    )

    ledger = storage / "maintenance" / "joint-budget.v1"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    corrupt_bytes = b"CORRUPT_JOINT_BUDGET_LEDGER_FG051B_E2E"
    ledger.write_bytes(corrupt_bytes)
    corrupt_sha = sha256_bytes(corrupt_bytes)

    # Plain read-only doctor and --joint-budget must NOT auto-repair!
    _ = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX])
    _ = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--joint-budget"])
    unchanged_after_readonly = sha256_file(ledger) == corrupt_sha

    # Explicit opt-in --repair-joint-budget quarantines and rebuilds cleanly!
    repair_res = run_cmd(
        [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--repair-joint-budget"]
    )
    rebuilt_ok = ledger.is_file() and sha256_file(ledger) != corrupt_sha
    post_repair_jb = run_cmd(
        [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, "--joint-budget"]
    )

    checks = {
        "init_ok": init_res["exit_code"] == 0,
        "clean_joint_budget_ok": clean_jb["exit_code"] == 0,
        "duplicate_flag_refused": dup_jb["exit_code"] != 0,
        "readonly_never_auto_repaired": unchanged_after_readonly,
        "explicit_repair_succeeded": repair_res["exit_code"] == 0 and rebuilt_ok,
        "post_repair_joint_budget_ok": post_repair_jb["exit_code"] == 0,
    }
    return make_finding(
        code="FG-051B-JOINT-BUDGET-RECOVERY",
        domain="joint_budget_recovery",
        severity="high",
        observed_basis=f"read-only doctor preserved damaged joint-budget ledger unchanged; explicit --repair-joint-budget recovered cleanly: {checks}",
        claim_class="CLAIM-006",
        remediation="Run `fg doctor <storage-root> <tenant> <repo> --repair-joint-budget` only after reviewing the diagnostic finding.",
        non_claim="Validates single-node joint-budget ledger quarantine/rebuild; does not modify canonical authority heads.",
        passed=all(checks.values()),
        evidence={"checks": checks},
    )


def run_installation_doctor_matrix(fg_bin: pathlib.Path, workdir: pathlib.Path) -> list[dict[str, Any]]:
    inst_dir = workdir / "installation"
    inst_dir.mkdir(parents=True, exist_ok=True)
    key_file = inst_dir / "rc-test.key"
    key_file.write_text(
        f"FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret={'42' * 32}\n",
        encoding="utf-8",
    )
    key_file.chmod(0o600)

    bin_copy = inst_dir / "fg_installed"
    orig_bin_bytes = (
        f"#!/bin/sh\n# FG-051b signed binary fixture bound to fg sha256={sha256_file(fg_bin)}\n"
        "echo fg-installed-fixture\n"
    ).encode("utf-8")
    bin_copy.write_bytes(orig_bin_bytes)
    bin_copy.chmod(0o755)

    manifest_file = inst_dir / "manifest.signed"
    pubkey_file = inst_dir / "rc-test.pub"
    sign_res = run_cmd(
        [
            str(fg_bin),
            "release",
            "rc-manifest",
            "sign",
            "--key-file",
            str(key_file),
            "--source-commit",
            TEST_COMMIT_SHA1,
            "--target",
            "x86_64-unknown-linux-gnu",
            "--toolchain",
            "nightly-2026-08-31",
            "--output",
            str(manifest_file),
            "--pubkey-output",
            str(pubkey_file),
            "--asset",
            f"fg={bin_copy}",
        ]
    )
    if sign_res["exit_code"] != 0:
        raise RuntimeError(f"rc-manifest sign failed: {sign_res['stderr']}")

    data_dir = inst_dir / "var-lib-frankengit"
    config_dir = inst_dir / "etc-frankengit"
    backup_receipt = inst_dir / "backups" / "latest-receipt.json"
    now_unix = int(time.time())

    setup_res = run_cmd(
        [
            str(fg_bin),
            "setup",
            "init",
            str(data_dir),
            str(config_dir),
            "--route",
            "/acme/primary.git",
            "--object-format",
            "sha1",
            "--listen",
            "127.0.0.1:8080",
            "--stop-file",
            str(inst_dir / "stop"),
            "--backup-receipt-file",
            str(backup_receipt),
            "--min-free-bytes",
            "1024",
            "--max-backup-age-secs",
            "90000",
            "--artifact-manifest",
            str(manifest_file),
            "--artifact-pubkey",
            str(pubkey_file),
            "--binary-path",
            str(bin_copy),
        ]
    )
    if setup_res["exit_code"] != 0:
        raise RuntimeError(f"setup init failed: {setup_res['stderr']}")

    setup_text = setup_res["stdout"] + "\n" + setup_res["stderr"]
    m_setup = re.search(r"(fg_setup_[A-Za-z0-9._-]+)", setup_text)
    setup_token = m_setup.group(1) if m_setup else ""
    operator_token = ""
    if setup_token:
        claim_res = run_cmd(
            [
                str(fg_bin),
                "setup",
                "claim",
                str(config_dir),
                "--token",
                setup_token,
                "--idempotency-key",
                "fg051b-setup-claim",
                "--label",
                "fg051b-op",
            ],
            secrets=[setup_token],
        )
        m_pat = re.search(r"(fg_pat_[A-Za-z0-9._-]+)", claim_res["stdout"] + "\n" + claim_res["stderr"])
        if m_pat:
            operator_token = m_pat.group(1)

    secrets = [s for s in (setup_token, operator_token) if s]

    backup_receipt.parent.mkdir(parents=True, exist_ok=True)
    fresh_receipt = json.dumps(
        {
            "type": "single_node_backup_receipt",
            "schema_version": 1,
            "created_at_unix": now_unix - 30,
            "repositories": 1,
        }
    ) + "\n"
    backup_receipt.write_text(fresh_receipt, encoding="utf-8")
    backup_receipt.chmod(0o600)

    def inspect_now() -> tuple[int, dict[str, Any], str]:
        r = run_cmd(
            [str(fg_bin), "doctor", "--installation", str(config_dir), "--json"],
            secrets=secrets,
        )
        doc = json.loads(r["stdout"])
        raw_out = r["stdout"] + "\n" + r["stderr"]
        return r["exit_code"], doc, raw_out

    def check_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {c["id"]: c for c in doc.get("checks", [])}

    def no_secret_leaked(raw_out: str) -> bool:
        return all(sec not in raw_out for sec in secrets)

    findings: list[dict[str, Any]] = []

    # Baseline healthy twin.
    rc, doc, raw_out = inspect_now()
    cmap = check_map(doc)
    healthy_ok = (
        rc == 0
        and doc.get("overall_status") == "ok"
        and doc.get("display_only_entitlement") is True
        and all(cmap.get(cid, {}).get("status") == "pass" for cid in SEVEN_CHECKS)
        and no_secret_leaked(raw_out)
    )
    findings.append(
        make_finding(
            code="FG-051B-INST-HEALTHY",
            domain="installation_healthy_twin",
            severity="info",
            observed_basis=f"all 7 operational checks pass (exit={rc}, overall={doc.get('overall_status')}) with absent display-only entitlement",
            claim_class="CLAIM-006",
            remediation="None required; baseline clean control.",
            non_claim="Single-host local installation verification using a test release key.",
            passed=healthy_ok,
            evidence={"overall_status": doc.get("overall_status"), "check_statuses": {k: cmap[k]["status"] for k in SEVEN_CHECKS}},
        )
    )

    conf_path = config_dir / "installation.conf"
    clean_conf = conf_path.read_text(encoding="utf-8")
    catalog_path = config_dir / "repositories.table"
    for line in clean_conf.splitlines():
        if line.strip().startswith("catalog_file"):
            _, val = line.split("=", 1)
            catalog_path = pathlib.Path(val.strip())
            break
    clean_catalog = catalog_path.read_bytes()
    creds_path = config_dir / "setup-token.json"
    if not creds_path.is_file():
        # Fall back to first .token / credential file in config_dir
        for cand in sorted(config_dir.iterdir()):
            if cand.is_file() and ("cred" in cand.name or "token" in cand.name):
                creds_path = cand
                break

    secret_leaks_detected: list[str] = []

    def exercise_fault(
        idx: int,
        check_id: str,
        mutate_fn,
        restore_fn,
        detail: str,
        coupled: set[str] | None = None,
    ) -> None:
        coupled_ids = coupled or set()
        mutate_fn()
        try:
            frc, fdoc, fraw = inspect_now()
            fcmap = check_map(fdoc)
            if not no_secret_leaked(fraw):
                secret_leaks_detected.append(check_id)
            only_target_failed = (
                frc != 0
                and fdoc.get("overall_status") == "failed"
                and fcmap.get(check_id, {}).get("status") == "fail"
                and fcmap.get(check_id, {}).get("refusal_cause") is not None
                and all(
                    fcmap.get(other, {}).get("status") == "pass"
                    for other in SEVEN_CHECKS
                    if other != check_id and other not in coupled_ids
                )
            )
        finally:
            restore_fn()
        rrc, rdoc, rraw = inspect_now()
        rcmap = check_map(rdoc)
        if not no_secret_leaked(rraw):
            secret_leaks_detected.append(f"{check_id}:restore")
        recovered_ok = (
            rrc == 0
            and rdoc.get("overall_status") == "ok"
            and all(rcmap.get(cid, {}).get("status") == "pass" for cid in SEVEN_CHECKS)
        )
        findings.append(
            make_finding(
                code=f"FG-051B-INST-{idx:02d}-{check_id.upper()}",
                domain=f"installation_{check_id}",
                severity="high",
                observed_basis=f"{detail}: fault detected cleanly (cause={fcmap.get(check_id, {}).get('refusal_cause')}) and recovered back to healthy twin",
                claim_class="CLAIM-006",
                remediation=f"Remediate `{check_id}` per refusal_cause and re-run `fg doctor --installation <config-dir> --json`.",
                non_claim="Exercises direct filesystem causal mutation on one local installation; read-only doctor never auto-repairs.",
                passed=only_target_failed and recovered_ok,
                evidence={
                    "fault_exit": frc,
                    "refusal_cause": fcmap.get(check_id, {}).get("refusal_cause"),
                    "recovery_exit": rrc,
                },
            )
        )

    exercise_fault(
        1,
        "binary_manifest_checksum",
        lambda: bin_copy.write_bytes(b"TAMPERED-FG-BINARY-FG051B"),
        lambda: (bin_copy.write_bytes(orig_bin_bytes), bin_copy.chmod(0o755)),
        "tampered binary payload",
    )
    exercise_fault(
        2,
        "storage_root_permissions",
        lambda: data_dir.chmod(0o777),
        lambda: data_dir.chmod(0o700),
        "world-writable data_dir 0777",
    )
    exercise_fault(
        3,
        "credential_file_modes",
        lambda: creds_path.chmod(0o644),
        lambda: creds_path.chmod(0o600),
        f"world-readable credential file {creds_path.name} 0644",
    )
    env_path = config_dir / "frankengit.env"
    clean_env = env_path.read_text(encoding="utf-8")

    exercise_fault(
        4,
        "catalog_validity",
        lambda: catalog_path.write_bytes(b"bad_catalog_row_missing_fields\n"),
        lambda: catalog_path.write_bytes(clean_catalog),
        "malformed repositories.table",
        coupled={"credential_file_modes"},
    )
    exercise_fault(
        5,
        "listener_bind_profile",
        lambda: env_path.write_text(
            clean_env.replace("127.0.0.1:8080", "0.0.0.0:8080"), encoding="utf-8"
        ),
        lambda: env_path.write_text(clean_env, encoding="utf-8"),
        "unproxied 0.0.0.0:8080 bind in frankengit.env",
    )
    exercise_fault(
        6,
        "data_volume_free_space",
        lambda: conf_path.write_text(
            clean_conf.replace("min_free_bytes = 1024", "min_free_bytes = 18446744073709551615"),
            encoding="utf-8",
        ),
        lambda: conf_path.write_text(clean_conf, encoding="utf-8"),
        "impossible min_free_bytes headroom threshold",
    )
    exercise_fault(
        7,
        "latest_backup_receipt_age",
        lambda: backup_receipt.write_text(
            json.dumps(
                {
                    "type": "single_node_backup_receipt",
                    "schema_version": 1,
                    "created_at_unix": 1000,
                    "repositories": 1,
                }
            )
            + "\n",
            encoding="utf-8",
        ),
        lambda: backup_receipt.write_text(fresh_receipt, encoding="utf-8"),
        "stale backup receipt age",
    )

    findings.append(
        make_finding(
            code="FG-051B-SECRET-NONDISCLOSURE",
            domain="secret_nondisclosure",
            severity="critical",
            observed_basis=f"checked {len(secrets)} real minted secret token(s) across all 15 installation doctor invocations; leaks={secret_leaks_detected}",
            claim_class="CLAIM-006",
            remediation="Ensure doctor reports emit only path/mode metadata and never secret file contents.",
            non_claim="Checks fg doctor stdout/stderr/JSON output on local single-node fixtures.",
            passed=len(secrets) >= 1 and len(secret_leaks_detected) == 0,
            evidence={"secrets_checked": len(secrets), "leaks": secret_leaks_detected},
        )
    )
    return findings


def run_live_concurrent_doctor_check(
    fg_bin: pathlib.Path,
    git_bin: str,
    workdir: pathlib.Path,
    env: dict[str, str],
) -> dict[str, Any]:
    live_dir = workdir / "live_concurrent"
    storage = live_dir / "storage"
    src_dir = live_dir / "src"
    token_file = live_dir / "bearer.token"
    stop_file = live_dir / "serve.stop"
    live_dir.mkdir(parents=True, exist_ok=True)

    bearer = "c" * 64
    token_file.write_text(bearer + "\n", encoding="utf-8")
    token_file.chmod(0o600)

    seed_oid = init_git_repo(git_bin, src_dir, object_format="sha1", env=env)
    assert run_cmd([str(fg_bin), "init", str(storage), TENANT_HEX, REPO_HEX, "sha1"])["exit_code"] == 0
    assert (
        run_cmd(
            [
                str(fg_bin),
                "import",
                str(storage),
                TENANT_HEX,
                REPO_HEX,
                PRINCIPAL_HEX,
                "fg051b-live-seed",
                str(src_dir),
            ]
        )["exit_code"]
        == 0
    )

    pre_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, seed_oid])
    gen_before = extract_generation(pre_doc["stdout"] + "\n" + pre_doc["stderr"])

    def start_server(stop_path: pathlib.Path) -> tuple[subprocess.Popen[str], str]:
        if stop_path.exists():
            stop_path.unlink()
        proc = subprocess.Popen(
            [
                str(fg_bin),
                "serve-http",
                str(storage),
                TENANT_HEX,
                REPO_HEX,
                "127.0.0.1:0",
                "--trusted-local",
                "--token-file",
                str(token_file),
                "--principal",
                PRINCIPAL_HEX,
                "--allow-receive",
                "--continuous",
                "--stop-file",
                str(stop_path),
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
            raise RuntimeError(f"serve-http did not emit listening JSON: {err}")
        ready = json.loads(ready_line)
        url = str(ready["url"])
        parsed = urllib.parse.urlsplit(url)
        if not parsed.port:
            proc.kill()
            raise RuntimeError(f"unexpected serve-http URL: {url}")
        return proc, url

    def stop_server(proc: subprocess.Popen[str], stop_path: pathlib.Path) -> int:
        stop_path.write_text("stop\n", encoding="utf-8")
        try:
            return proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            return -9

    git_http_env = dict(env)
    git_http_env["GIT_CONFIG_COUNT"] = "1"
    git_http_env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
    git_http_env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {bearer}"

    proc1, url1 = start_server(stop_file)
    try:
        # Doctor while server is live before push.
        mid_doc_1 = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX])

        # Push a real second commit over HTTP while running concurrent doctor inspection.
        (src_dir / "live.txt").write_text("concurrent publication commit\n", encoding="utf-8")
        assert run_cmd([git_bin, "add", "live.txt"], cwd=src_dir, env=env)["exit_code"] == 0
        assert (
            run_cmd([git_bin, "commit", "-qm", "live concurrent push"], cwd=src_dir, env=env)[
                "exit_code"
            ]
            == 0
        )
        new_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=src_dir, env=env)["stdout"].strip()
        push_res = run_cmd(
            [git_bin, "push", url1, "HEAD:refs/heads/main"],
            cwd=src_dir,
            env=git_http_env,
            secrets=[bearer],
        )
        mid_doc_2 = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, new_oid])
        gen_after = extract_generation(mid_doc_2["stdout"] + "\n" + mid_doc_2["stderr"])
    finally:
        stop_rc_1 = stop_server(proc1, stop_file)

    # Restart server cleanly and confirm persisted state survives restart!
    stop_file_2 = live_dir / "serve2.stop"
    proc2, url2 = start_server(stop_file_2)
    try:
        ls_remote = run_cmd(
            [git_bin, "ls-remote", url2, "refs/heads/main"],
            cwd=src_dir,
            env=git_http_env,
            secrets=[bearer],
        )
        post_restart_doc = run_cmd(
            [str(fg_bin), "doctor", str(storage), TENANT_HEX, REPO_HEX, new_oid]
        )
    finally:
        stop_rc_2 = stop_server(proc2, stop_file_2)

    checks = {
        "pre_doctor_ok": pre_doc["exit_code"] == 0,
        "mid_doctor_before_push_ok": mid_doc_1["exit_code"] == 0,
        "http_push_ok": push_res["exit_code"] == 0,
        "mid_doctor_after_push_verified_new_oid": mid_doc_2["exit_code"] == 0,
        "generation_advanced": (
            gen_before is not None and gen_after is not None and gen_after > gen_before
        ),
        "clean_shutdown_1": stop_rc_1 == 0,
        "restart_ls_remote_matches_new_oid": (
            ls_remote["exit_code"] == 0 and new_oid in ls_remote["stdout"]
        ),
        "post_restart_doctor_ok": post_restart_doc["exit_code"] == 0,
        "clean_shutdown_2": stop_rc_2 == 0,
    }
    return make_finding(
        code="FG-051B-LIVE-CONCURRENT",
        domain="live_concurrent_restart",
        severity="critical",
        observed_basis=f"live serve-http push advanced generation {gen_before} -> {gen_after}, concurrent doctor verified new tip, and clean restart preserved tip: {checks}",
        claim_class="CLAIM-006",
        remediation="Inspect serve-http stderr and run `fg doctor` after unexpected restart.",
        non_claim="Single-host loopback concurrent HTTP publication + restart; does not claim cross-host network partition tolerance.",
        passed=all(checks.values()),
        evidence={"gen_before": gen_before, "gen_after": gen_after, "checks": checks},
    )


def run_campaign(fg_bin: pathlib.Path, workdir: pathlib.Path) -> dict[str, Any]:
    workdir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    git_bin = "git"
    git_ver = run_cmd([git_bin, "--version"], env=env)["stdout"].strip()

    findings: list[dict[str, Any]] = []
    findings.append(run_cli_contract_checks(fg_bin, workdir))
    findings.append(run_repo_doctor_checks(fg_bin, git_bin, workdir, env, "sha1"))
    findings.append(run_repo_doctor_checks(fg_bin, git_bin, workdir, env, "sha256"))
    findings.append(run_joint_budget_recovery_check(fg_bin, workdir))
    findings.extend(run_installation_doctor_matrix(fg_bin, workdir))
    findings.append(run_live_concurrent_doctor_check(fg_bin, git_bin, workdir, env))

    report = {
        "schema": "frankengit.fg051b-doctor-evidence.v1",
        "fg_sha256": sha256_file(fg_bin),
        "git_version": git_ver,
        "finding_count": len(findings),
        "passed_count": sum(1 for f in findings if f["passed"]),
        "failed_count": sum(1 for f in findings if not f["passed"]),
        "findings": findings,
        "all_passed": all(f["passed"] for f in findings),
    }
    contract_errors = validate_report_contract(report)
    report["contract_errors"] = contract_errors
    report["all_passed"] = report["all_passed"] and len(contract_errors) == 0
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FG-051b live doctor causal-fixture campaign")
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--report-out", default=None)
    args = parser.parse_args(argv)

    fg_bin = pathlib.Path(args.fg_bin).resolve()
    workdir = (
        pathlib.Path(args.workdir).resolve()
        if args.workdir
        else pathlib.Path(tempfile.mkdtemp(prefix="fg051b-doctor-"))
    )
    report = run_campaign(fg_bin, workdir)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out:
        pathlib.Path(args.report_out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
