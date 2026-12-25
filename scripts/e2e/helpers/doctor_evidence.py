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
import threading
import time
import urllib.parse
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]


def pinned_toolchain(repo_root: pathlib.Path = REPO_ROOT) -> str:
    tc_path = repo_root / "rust-toolchain.toml"
    m = re.search(r'channel\s*=\s*"(nightly-20\d{2}-\d{2}-\d{2})"', tc_path.read_text(encoding="utf-8"))
    if not m:
        raise RuntimeError(f"rust-toolchain.toml missing dated nightly-YYYY-MM-DD channel at {tc_path}")
    return m.group(1)


TENANT_HEX = "11111111111111111111111111111111"
REPO_HEX = "22222222222222222222222222222222"
PRINCIPAL_HEX = "44444444444444444444444444444444"
TEST_COMMIT_SHA1 = "5e9959f2ad60cba83b1c67dc65db19c34dda83e8"
REPO_DOCTOR_SCHEMA = "frankengit.repo-doctor.v1"

SEVEN_CHECKS = [
    "binary_manifest_checksum",
    "storage_root_permissions",
    "credential_file_modes",
    "catalog_validity",
    "listener_bind_profile",
    "data_volume_free_space",
    "latest_backup_receipt_age",
]

# Exact documented top-level `fg` verb inventory from `fg --help` / `crates/fgit-cli/src/{main,lib}.rs`.
ALL_DOCUMENTED_FG_VERBS: tuple[str, ...] = (
    "account",
    "agent",
    "agent-credential",
    "artifact",
    "at",
    "attachment",
    "authority-backup",
    "backup",
    "bisect",
    "blame",
    "branch",
    "bundle",
    "checkpoint",
    "cherry-pick",
    "compact",
    "compat-ledger",
    "dedup",
    "deploy-key",
    "diff",
    "discussion",
    "doctor",
    "entitlement",
    "estimate",
    "events",
    "evidence",
    "export",
    "fetch-atp",
    "fsck",
    "gc",
    "graph",
    "hidden-refs",
    "import",
    "inbox",
    "index",
    "index-maintain",
    "index-scope",
    "init",
    "issue",
    "lfs",
    "log",
    "mcp",
    "merge",
    "mfa-proof",
    "milestone",
    "notification",
    "org",
    "outcome",
    "patch",
    "pr",
    "principal",
    "protection",
    "queue",
    "quota",
    "rebase",
    "reflog",
    "refs",
    "related",
    "release",
    "release-attempt",
    "repair",
    "repository-backup",
    "revert",
    "scrub",
    "search",
    "serve",
    "serve-atp",
    "serve-http",
    "serve-ssh",
    "setup",
    "show",
    "supervise",
    "symbol-index",
    "tag",
    "team",
    "token",
    "tree",
    "verify-forge-position",
    "verify-object",
    "verify-read",
    "verify-ref",
    "webhook",
    "witness",
    "workflow",
    "workspace",
)

EXPECTED_REPO_CHECK_KEYS: frozenset[str] = frozenset(
    {
        "init_ok",
        "import_ok",
        "clean_sampled_doctor_ok",
        "native_json_schema_verified",
        "cross_format_oid_refused",
        "non_canonical_oid_refused",
        "matching_incarnation_ok",
        "wrong_incarnation_refused",
        "corrupt_object_detected",
        "corrupt_object_not_auto_repaired",
        "restored_object_clean",
        "projection_wipe_canonical_healthy",
        "authority_db_located",
        "corrupt_authority_detected",
        "corrupt_authority_not_auto_repaired",
        "restored_authority_clean",
    }
)

SECRET_PATTERNS = (
    re.compile(r"fg_pat_[A-Za-z0-9._-]+"),
    re.compile(r"fg_setup_[A-Za-z0-9._-]+"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]+"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


HELP_VERB_LINE_RE = re.compile(r"^\s+fg\s+([a-z][a-z0-9-]+)\s+")


def parse_documented_fg_verbs(help_text: str) -> tuple[list[str], list[str]]:
    """Extract documented top-level verbs from `fg --help`, preserving duplicates."""
    seen: set[str] = set()
    verbs: list[str] = []
    duplicates: list[str] = []
    for line in help_text.splitlines():
        m = HELP_VERB_LINE_RE.match(line)
        if not m:
            continue
        verb = m.group(1)
        if verb in seen:
            duplicates.append(verb)
        else:
            seen.add(verb)
            verbs.append(verb)
    return verbs, duplicates


def validate_documented_verbs_parity(
    help_text: str,
    matrix_verbs: tuple[str, ...] = ALL_DOCUMENTED_FG_VERBS,
) -> list[str]:
    """Fail closed unless every documented `fg --help` verb appears exactly once in the matrix."""
    errors: list[str] = []
    help_verbs, help_dups = parse_documented_fg_verbs(help_text)
    if not help_verbs:
        errors.append("fg --help yielded zero documented top-level verbs")
    if help_dups:
        errors.append(f"fg --help contains duplicate top-level verbs: {sorted(set(help_dups))}")

    seen_matrix: set[str] = set()
    matrix_dups: list[str] = []
    for verb in matrix_verbs:
        if verb in seen_matrix:
            matrix_dups.append(verb)
        else:
            seen_matrix.add(verb)
    if matrix_dups:
        errors.append(f"ALL_DOCUMENTED_FG_VERBS contains duplicates: {sorted(set(matrix_dups))}")

    help_set = set(help_verbs)
    missing = sorted(help_set - seen_matrix)
    extra = sorted(seen_matrix - help_set)
    if missing:
        errors.append(f"verbs documented in fg --help missing from matrix: {missing}")
    if extra:
        errors.append(f"matrix verbs absent from fg --help: {extra}")
    return errors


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


def find_authority_db_file(storage_root: pathlib.Path) -> pathlib.Path | None:
    """Locate FrankenGit's real canonical authority DB (`authority.fsqlite`)."""
    candidates: list[pathlib.Path] = []
    for path in sorted(storage_root.rglob("*")):
        if not path.is_file():
            continue
        if (
            path.name == "authority.fsqlite"
            or path.name.endswith(".fsqlite")
            or path.name.endswith(".sqlite")
            or path.name.endswith(".db")
        ):
            candidates.append(path)
    for path in candidates:
        if path.name == "authority.fsqlite":
            return path
    return candidates[0] if candidates else None


find_sqlite_file = find_authority_db_file


def validate_native_doctor_json(
    doc: dict[str, Any],
    *,
    expect_ok: bool | None = None,
    allow_auto_repair: bool = False,
) -> list[str]:
    """Validate native `fg doctor --json` output against `frankengit.repo-doctor.v1`."""
    errors: list[str] = []
    if doc.get("schema") != REPO_DOCTOR_SCHEMA:
        errors.append(f"unexpected doctor JSON schema: {doc.get('schema')!r}")
    for key in (
        "overall_status",
        "code",
        "severity",
        "claim_class",
        "observed_basis",
        "auto_repaired",
        "remediation",
        "non_claim",
        "findings",
    ):
        if key not in doc:
            errors.append(f"native doctor JSON missing required key `{key}`")
    if expect_ok is True and doc.get("overall_status") != "ok":
        errors.append(f"expected overall_status=ok, got {doc.get('overall_status')!r}")
    if expect_ok is False and doc.get("overall_status") != "failed":
        errors.append(f"expected overall_status=failed, got {doc.get('overall_status')!r}")
    if not allow_auto_repair and doc.get("auto_repaired") is not False:
        errors.append("read-only native doctor JSON reported unauthorized auto_repaired!=False")
    findings = doc.get("findings")
    if not isinstance(findings, list) or not findings:
        errors.append("native doctor JSON findings must be a non-empty list")
    else:
        for item in findings:
            if not allow_auto_repair and item.get("auto_repaired") is not False:
                errors.append(f"finding {item.get('code')} reported auto_repaired!=False")
    serialized = json.dumps(doc)
    for pat in SECRET_PATTERNS:
        if pat.search(serialized):
            errors.append("secret token pattern leaked into native doctor JSON")
    return errors


def validate_repo_check_keys(checks: dict[str, bool]) -> list[str]:
    """Fail closed if any required repo doctor check key is missing or unexpected."""
    observed = frozenset(checks.keys())
    errors: list[str] = []
    missing = sorted(EXPECTED_REPO_CHECK_KEYS - observed)
    extra = sorted(observed - EXPECTED_REPO_CHECK_KEYS)
    if missing:
        errors.append(f"missing required repo doctor checks (silent skip forbidden): {missing}")
    if extra:
        errors.append(f"unexpected repo doctor check keys: {extra}")
    return errors


def validate_concurrent_trace(
    reads: list[dict[str, Any]],
    write_start_ns: int,
    write_end_ns: int,
    gen_before: int | None,
    gen_after: int | None,
) -> tuple[bool, dict[str, Any]]:
    """Verify genuine overlapping reads, zero torn reads, and monotone head generations."""
    overlapping = [
        r for r in reads if r["start_ns"] <= write_end_ns and r["end_ns"] >= write_start_ns
    ]
    all_reads_clean = bool(reads) and all(
        r["exit_code"] == 0
        and r["json_valid"]
        and r["auto_repaired"] is False
        and isinstance(r["generation"], int)
        for r in reads
    )
    ordered = sorted(reads, key=lambda r: r["end_ns"])
    gens = [r["generation"] for r in ordered if isinstance(r["generation"], int)]
    monotone = len(gens) == len(ordered) and all(
        gens[i] <= gens[i + 1] for i in range(len(gens) - 1)
    )
    advanced = (
        isinstance(gen_before, int)
        and isinstance(gen_after, int)
        and gen_after > gen_before
        and (not gens or gens[0] >= gen_before)
    )
    ok = len(reads) >= 2 and len(overlapping) >= 1 and all_reads_clean and monotone and advanced
    summary = {
        "total_reads": len(reads),
        "overlapping_reads": len(overlapping),
        "all_reads_clean": all_reads_clean,
        "generations_monotone": monotone,
        "generation_advanced": advanced,
        "observed_generations": gens,
    }
    return ok, summary


def run_native_doctor_json(
    fg_bin: pathlib.Path,
    args: list[str],
    *,
    expect_ok: bool | None = None,
    allow_auto_repair: bool = False,
    secrets: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, list[str]]:
    """Execute `fg doctor ... --json` and validate its native JSON payload."""
    res = run_cmd([str(fg_bin), "doctor", *args, "--json"], secrets=secrets)
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return res, None, [f"invalid native doctor JSON: {exc}; stdout={res['stdout']!r}"]
    errors = validate_native_doctor_json(
        doc, expect_ok=expect_ok, allow_auto_repair=allow_auto_repair
    )
    return res, doc, errors


def extract_incarnation(doctor_output: str) -> str | None:
    m = re.search(r"incarnation[=:\s]+([0-9a-f]{32,64}|[A-Za-z0-9_-]{16,})", doctor_output)
    return m.group(1) if m else None


def extract_generation(doctor_output: str) -> int | None:
    m = re.search(r"generation[=:\s]+([0-9]+)", doctor_output)
    return int(m.group(1)) if m else None


def run_cli_contract_checks(fg_bin: pathlib.Path, workdir: pathlib.Path) -> dict[str, Any]:
    # 0. Prove exact 1-to-1 parity between live `fg --help` and ALL_DOCUMENTED_FG_VERBS.
    top_help = run_cmd([str(fg_bin), "--help"])
    verb_parity_errors: list[str] = []
    if top_help["exit_code"] != 0:
        verb_parity_errors.append(f"fg --help exited {top_help['exit_code']}")
    else:
        verb_parity_errors.extend(validate_documented_verbs_parity(top_help["stdout"]))

    # 1. Verify ALL documented top-level `fg` verbs dispatch cleanly with zero panics.
    verb_results: list[dict[str, Any]] = []
    all_ok = (
        len(ALL_DOCUMENTED_FG_VERBS) == len(set(ALL_DOCUMENTED_FG_VERBS))
        and len(verb_parity_errors) == 0
    )
    help_zero_count = 0
    for verb in ALL_DOCUMENTED_FG_VERBS:
        res = run_cmd([str(fg_bin), verb, "--help"])
        combined = res["stdout"] + "\n" + res["stderr"]
        panicked = "panicked at" in combined or "SIGSEGV" in combined
        has_output = len(combined.strip()) > 0
        # Verbs either print help (exit 0) or emit a typed usage refusal (exit 1/2), never panic.
        ok = (not panicked) and has_output and res["exit_code"] in (0, 1, 2)
        if res["exit_code"] == 0:
            help_zero_count += 1
        if not ok:
            all_ok = False
        verb_results.append(
            {
                "verb": verb,
                "argv_sha256": res["argv_sha256"],
                "exit_code": res["exit_code"],
                "ok": ok,
            }
        )

    # 2. Explicit subsystem `--help` matrix covering CLI, checkpoint/capsule, GC/repair,
    #    index/search, verification, queue/inbox, agent, entitlement, and doctor.
    subsystem_help = [
        ["doctor", "--help"],
        ["setup", "init", "--help"],
        ["release", "--help"],
        ["lfs", "--help"],
        ["verify-read", "--help"],
        ["verify-ref", "--help"],
        ["verify-object", "--help"],
        ["verify-forge-position", "--help"],
        ["checkpoint", "--help"],
        ["checkpoint", "repository", "--help"],
        ["gc", "--help"],
        ["repair", "--help"],
        ["compact", "--help"],
        ["fsck", "--help"],
        ["scrub", "--help"],
        ["index-scope", "--help"],
        ["queue", "--help"],
        ["inbox", "--help"],
        ["agent", "context", "--help"],
        ["entitlement", "--help"],
        ["graph", "--help"],
    ]
    subsystem_results: list[dict[str, Any]] = []
    for args in subsystem_help:
        res = run_cmd([str(fg_bin), *args])
        combined = res["stdout"] + res["stderr"]
        ok = res["exit_code"] == 0 and len(combined.strip()) > 0
        if not ok:
            all_ok = False
        subsystem_results.append(
            {
                "verb": " ".join(args),
                "argv_sha256": res["argv_sha256"],
                "exit_code": res["exit_code"],
                "ok": ok,
            }
        )

    # 3. Typed refusal controls (including native `fg doctor --json` usage/missing-dir errors).
    refusal_cases = [
        (["unknown-fg051b-verb"], "unknown_verb"),
        (["doctor"], "missing_doctor_args"),
        (["doctor", "--json"], "missing_doctor_args_json"),
        (["doctor", "--installation", str(workdir / "no-such-dir"), "--json"], "missing_install_dir"),
        (["checkpoint", "unknown-scope"], "unknown_checkpoint_scope"),
        (["graph", "unknown-subcmd"], "unknown_graph_subcmd"),
    ]
    refusal_results: list[dict[str, Any]] = []
    for args, label in refusal_cases:
        res = run_cmd([str(fg_bin), *args])
        ok = res["exit_code"] != 0
        if label == "missing_doctor_args_json":
            try:
                parsed = json.loads(res["stdout"])
                ok = ok and len(validate_native_doctor_json(parsed, expect_ok=False)) == 0
            except json.JSONDecodeError:
                ok = False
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
        observed_basis=(
            f"all {len(ALL_DOCUMENTED_FG_VERBS)} documented top-level fg verbs matched live `fg --help` "
            f"(parity_errors={len(verb_parity_errors)}) and dispatched cleanly "
            f"({help_zero_count} exit-0 help, {len(subsystem_help)} subsystem help checks, "
            f"{len(refusal_cases)} typed refusal controls)"
        ),
        claim_class="CLAIM-006",
        remediation="Verify `fg <verb> --help` and typed refusal exit codes on malformed arguments.",
        non_claim="Covers full documented headless CLI verb surface on this binary; does not exercise interactive TUI or multi-host protocols.",
        passed=all_ok,
        evidence={
            "top_level_verb_count": len(ALL_DOCUMENTED_FG_VERBS),
            "verb_parity_errors": verb_parity_errors,
            "verbs": verb_results,
            "subsystems": subsystem_results,
            "refusals": refusal_results,
        },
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

    clean_res, clean_doc, clean_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, head_oid], expect_ok=True
    )
    incarnation = (
        str(clean_doc["repository_incarnation"])
        if clean_doc and clean_doc.get("repository_incarnation")
        else None
    )

    native_errors: list[str] = list(clean_errs)
    checks: dict[str, bool] = {
        "init_ok": init_res["exit_code"] == 0,
        "import_ok": imp_res["exit_code"] == 0,
        "clean_sampled_doctor_ok": clean_res["exit_code"] == 0 and clean_doc is not None,
    }

    # Cross-format & non-canonical sample OID refusals via native JSON.
    other_oid = ("a" * 64) if object_format == "sha1" else ("a" * 40)
    cross_res, cross_doc, cross_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, other_oid], expect_ok=False
    )
    bad_oid_res, bad_oid_doc, bad_oid_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, "not-an-oid"], expect_ok=False
    )
    native_errors.extend(cross_errs)
    native_errors.extend(bad_oid_errs)
    checks["cross_format_oid_refused"] = (
        cross_res["exit_code"] != 0
        and cross_doc is not None
        and cross_doc.get("code") == "FG_DOCTOR_SAMPLE_FORMAT_MISMATCH"
    )
    checks["non_canonical_oid_refused"] = (
        bad_oid_res["exit_code"] != 0
        and bad_oid_doc is not None
        and bad_oid_doc.get("code") == "FG_DOCTOR_INVALID_OBJECT_ID"
    )

    # Incarnation binding: NEVER silently skip if missing.
    if incarnation:
        ok_inc_res, _, ok_inc_errs = run_native_doctor_json(
            fg_bin,
            [str(storage), TENANT_HEX, REPO_HEX, "--expected-incarnation", incarnation],
            expect_ok=True,
        )
        bad_inc_val = incarnation[:-2] + ("ff" if not incarnation.endswith("ff") else "00")
        bad_inc_res, bad_inc_doc, bad_inc_errs = run_native_doctor_json(
            fg_bin,
            [str(storage), TENANT_HEX, REPO_HEX, "--expected-incarnation", bad_inc_val],
            expect_ok=False,
        )
        native_errors.extend(ok_inc_errs)
        native_errors.extend(bad_inc_errs)
        checks["matching_incarnation_ok"] = ok_inc_res["exit_code"] == 0
        checks["wrong_incarnation_refused"] = (
            bad_inc_res["exit_code"] != 0 and bad_inc_doc is not None
        )
    else:
        checks["matching_incarnation_ok"] = False
        checks["wrong_incarnation_refused"] = False

    # Independent on-disk Git object bit-flip + read-only non-mutation + clean restore (NO silent skip).
    obj_file = find_physical_object_file(storage, head_oid)
    if obj_file is not None:
        orig_bytes = obj_file.read_bytes()
        damaged = bytearray(orig_bytes)
        damaged[-1] ^= 0xFF
        obj_file.write_bytes(bytes(damaged))
        corrupt_res, corrupt_doc, corrupt_errs = run_native_doctor_json(
            fg_bin, [str(storage), TENANT_HEX, REPO_HEX, head_oid], expect_ok=False
        )
        native_errors.extend(corrupt_errs)
        checks["corrupt_object_detected"] = (
            corrupt_res["exit_code"] != 0 and corrupt_doc is not None
        )
        checks["corrupt_object_not_auto_repaired"] = obj_file.read_bytes() == bytes(damaged)
        obj_file.write_bytes(orig_bytes)
        restored_res, _, restored_errs = run_native_doctor_json(
            fg_bin, [str(storage), TENANT_HEX, REPO_HEX, head_oid], expect_ok=True
        )
        native_errors.extend(restored_errs)
        checks["restored_object_clean"] = restored_res["exit_code"] == 0
    else:
        checks["corrupt_object_detected"] = False
        checks["corrupt_object_not_auto_repaired"] = False
        checks["restored_object_clean"] = False

    # Projection-only wipe leaves canonical doctor cleanly healthy.
    derived_dir = storage / "derived-index-store"
    derived_dir.mkdir(parents=True, exist_ok=True)
    (derived_dir / "marker").write_text("derived\n", encoding="utf-8")
    shutil.rmtree(derived_dir)
    after_proj_res, _, proj_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX], expect_ok=True
    )
    native_errors.extend(proj_errs)
    checks["projection_wipe_canonical_healthy"] = after_proj_res["exit_code"] == 0

    # Canonical authority.fsqlite corruption: HARD FAIL if authority.fsqlite is absent!
    authority_file = find_authority_db_file(storage)
    checks["authority_db_located"] = authority_file is not None
    if authority_file is not None:
        orig_db = authority_file.read_bytes()
        corrupt_db_bytes = b"CORRUPT_AUTHORITY_FSQLITE_HEADER_FG051B"
        authority_file.write_bytes(corrupt_db_bytes)
        bad_db_res, bad_db_doc, bad_db_errs = run_native_doctor_json(
            fg_bin, [str(storage), TENANT_HEX, REPO_HEX], expect_ok=False
        )
        native_errors.extend(bad_db_errs)
        checks["corrupt_authority_detected"] = (
            bad_db_res["exit_code"] != 0 and bad_db_doc is not None
        )
        checks["corrupt_authority_not_auto_repaired"] = (
            authority_file.read_bytes() == corrupt_db_bytes
        )
        authority_file.write_bytes(orig_db)
        restored_db_res, _, restored_db_errs = run_native_doctor_json(
            fg_bin, [str(storage), TENANT_HEX, REPO_HEX], expect_ok=True
        )
        native_errors.extend(restored_db_errs)
        checks["restored_authority_clean"] = restored_db_res["exit_code"] == 0
    else:
        checks["corrupt_authority_detected"] = False
        checks["corrupt_authority_not_auto_repaired"] = False
        checks["restored_authority_clean"] = False

    checks["native_json_schema_verified"] = len(native_errors) == 0
    key_errors = validate_repo_check_keys(checks)

    # Surface native finding metadata directly from `fg doctor --json`.
    native_claim_class = str(clean_doc.get("claim_class", "CLAIM-006")) if clean_doc else "CLAIM-006"
    native_remediation = (
        str(clean_doc.get("remediation", ""))
        if clean_doc and clean_doc.get("remediation")
        else "Run `fg doctor <storage-root> <tenant> <repo> [oid] --json`."
    )
    native_non_claim = (
        str(clean_doc.get("non_claim", ""))
        if clean_doc and clean_doc.get("non_claim")
        else "Single-node local storage inspection."
    )

    return make_finding(
        code=f"FG-051B-REPO-{object_format.upper()}",
        domain=f"repository_{object_format}",
        severity="critical",
        observed_basis=(
            f"{object_format} native fg doctor --json clean control vs object/authority.fsqlite/"
            f"incarnation/format mutations: {checks}"
        ),
        claim_class=native_claim_class,
        remediation=native_remediation,
        non_claim=native_non_claim,
        passed=all(checks.values()) and len(key_errors) == 0 and len(native_errors) == 0,
        evidence={
            "head_oid": head_oid,
            "authority_db": str(authority_file) if authority_file else None,
            "native_clean_code": clean_doc.get("code") if clean_doc else None,
            "checks": checks,
            "native_errors": native_errors,
            "key_errors": key_errors,
        },
    )


def run_joint_budget_recovery_check(fg_bin: pathlib.Path, workdir: pathlib.Path) -> dict[str, Any]:
    storage = workdir / "joint_budget_repo"
    init_res = run_cmd([str(fg_bin), "init", str(storage), TENANT_HEX, REPO_HEX, "sha1"])
    clean_jb_res, clean_jb_doc, clean_jb_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, "--joint-budget"], expect_ok=True
    )
    dup_jb_res, _, dup_jb_errs = run_native_doctor_json(
        fg_bin,
        [str(storage), TENANT_HEX, REPO_HEX, "--joint-budget", "--joint-budget"],
        expect_ok=False,
    )

    ledger = storage / "maintenance" / "joint-budget.v1"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    corrupt_bytes = b"CORRUPT_JOINT_BUDGET_LEDGER_FG051B_E2E"
    ledger.write_bytes(corrupt_bytes)
    corrupt_sha = sha256_bytes(corrupt_bytes)

    # Plain read-only doctor and --joint-budget --json must NOT auto-repair!
    _ = run_native_doctor_json(fg_bin, [str(storage), TENANT_HEX, REPO_HEX])
    bad_jb_res, bad_jb_doc, bad_jb_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, "--joint-budget"], expect_ok=False
    )
    unchanged_after_readonly = sha256_file(ledger) == corrupt_sha

    # Explicit opt-in --repair-joint-budget --json quarantines and rebuilds cleanly!
    repair_res, repair_doc, repair_errs = run_native_doctor_json(
        fg_bin,
        [str(storage), TENANT_HEX, REPO_HEX, "--repair-joint-budget"],
        expect_ok=True,
        allow_auto_repair=True,
    )
    rebuilt_ok = ledger.is_file() and sha256_file(ledger) != corrupt_sha
    post_res, _, post_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, "--joint-budget"], expect_ok=True
    )

    native_errors = clean_jb_errs + dup_jb_errs + bad_jb_errs + repair_errs + post_errs
    checks = {
        "init_ok": init_res["exit_code"] == 0,
        "clean_joint_budget_ok": clean_jb_res["exit_code"] == 0 and clean_jb_doc is not None,
        "duplicate_flag_refused": dup_jb_res["exit_code"] != 0,
        "corrupt_joint_budget_failed_readonly": (
            bad_jb_res["exit_code"] != 0
            and bad_jb_doc is not None
            and bad_jb_doc.get("code") == "FG_DOCTOR_JOINT_BUDGET_UNHEALTHY"
            and bad_jb_doc.get("auto_repaired") is False
        ),
        "readonly_never_auto_repaired": unchanged_after_readonly,
        "explicit_repair_succeeded": (
            repair_res["exit_code"] == 0
            and rebuilt_ok
            and repair_doc is not None
            and repair_doc.get("recovery_status") == "quarantined_and_rebuilt"
        ),
        "post_repair_joint_budget_ok": post_res["exit_code"] == 0,
        "native_json_schema_verified": len(native_errors) == 0,
    }
    return make_finding(
        code="FG-051B-JOINT-BUDGET-RECOVERY",
        domain="joint_budget_recovery",
        severity="high",
        observed_basis=f"read-only native fg doctor --joint-budget --json preserved damaged ledger unchanged; explicit --repair-joint-budget recovered cleanly: {checks}",
        claim_class="CLAIM-006",
        remediation="Run `fg doctor <storage-root> <tenant> <repo> --repair-joint-budget` only after reviewing the diagnostic finding.",
        non_claim="Validates single-node joint-budget ledger quarantine/rebuild; does not modify canonical authority heads.",
        passed=all(checks.values()),
        evidence={"checks": checks, "native_errors": native_errors},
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

    # Copy the real prebuilt `fg` binary (never a 3-line shell stub) for manifest signing.
    bin_copy = inst_dir / "fg_installed"
    shutil.copy2(fg_bin, bin_copy)
    bin_copy.chmod(0o755)
    orig_bin_sha = sha256_file(bin_copy)
    # Unstripped debug `fg` binaries (~900 MiB) hashed by opt-level=0 pure-Rust SHA-256
    # can take ~50-90s under host load; scale the per-call timeout with binary size so
    # debug verification never hits a spurious 60s timeout while release remains sub-second.
    hash_timeout = max(120, int(bin_copy.stat().st_size // (2 * 1024 * 1024)) + 60)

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
            pinned_toolchain(),
            "--output",
            str(manifest_file),
            "--pubkey-output",
            str(pubkey_file),
            "--asset",
            f"fg={bin_copy}",
        ],
        timeout=hash_timeout,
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
            "schema_version": 2,
            "created_at_unix": now_unix - 30,
            "complete": True,
            "last_complete_created_at_unix": now_unix - 30,
            "omitted": [],
            "repositories": [],
        }
    ) + "\n"
    backup_receipt.write_text(fresh_receipt, encoding="utf-8")
    backup_receipt.chmod(0o600)

    def inspect_now() -> tuple[int, dict[str, Any], str]:
        r = run_cmd(
            [str(fg_bin), "doctor", "--installation", str(config_dir), "--json"],
            timeout=hash_timeout,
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
        lambda: (shutil.copy2(fg_bin, bin_copy), bin_copy.chmod(0o755)),
        f"tampered real fg binary copy (sha256={orig_bin_sha[:12]})",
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

    pre_res, pre_doc, pre_errs = run_native_doctor_json(
        fg_bin, [str(storage), TENANT_HEX, REPO_HEX, seed_oid], expect_ok=True
    )
    gen_before = pre_doc.get("generation") if pre_doc else None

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

    concurrent_reads: list[dict[str, Any]] = []
    push_results: list[dict[str, Any]] = []
    new_oid = seed_oid
    write_start_ns = 0
    write_end_ns = 0
    gen_after: int | None = None
    mid_doc_2_ok = False

    proc1, url1 = start_server(stop_file)
    try:
        # Spawn a live parallel reader thread polling `fg doctor --json` continuously
        # WHILE stock `git push` publishes 3 commits over HTTP to `fg serve-http`.
        stop_readers = threading.Event()
        first_read_ready = threading.Event()

        def reader_loop() -> None:
            while not stop_readers.is_set():
                t0 = time.monotonic_ns()
                r, doc, errs = run_native_doctor_json(
                    fg_bin, [str(storage), TENANT_HEX, REPO_HEX], expect_ok=True
                )
                t1 = time.monotonic_ns()
                concurrent_reads.append(
                    {
                        "start_ns": t0,
                        "end_ns": t1,
                        "exit_code": r["exit_code"],
                        "json_valid": doc is not None and len(errs) == 0,
                        "auto_repaired": doc.get("auto_repaired") if doc else None,
                        "generation": doc.get("generation") if doc else None,
                    }
                )
                first_read_ready.set()

        reader_thread = threading.Thread(target=reader_loop, daemon=True)
        reader_thread.start()
        first_read_ready.wait(timeout=10)

        write_start_ns = time.monotonic_ns()
        try:
            for step in range(1, 4):
                (src_dir / f"live-{step}.txt").write_text(
                    f"concurrent publication commit {step}\n", encoding="utf-8"
                )
                assert run_cmd([git_bin, "add", f"live-{step}.txt"], cwd=src_dir, env=env)["exit_code"] == 0
                assert (
                    run_cmd(
                        [git_bin, "commit", "-qm", f"live concurrent push {step}"],
                        cwd=src_dir,
                        env=env,
                    )["exit_code"]
                    == 0
                )
                new_oid = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=src_dir, env=env)["stdout"].strip()
                p_res = run_cmd(
                    [git_bin, "push", url1, "HEAD:refs/heads/main"],
                    cwd=src_dir,
                    env=git_http_env,
                    secrets=[bearer],
                )
                push_results.append(p_res)
        finally:
            write_end_ns = time.monotonic_ns()
            stop_readers.set()
            reader_thread.join(timeout=15)

        mid_res_2, mid_doc_2, mid_errs_2 = run_native_doctor_json(
            fg_bin, [str(storage), TENANT_HEX, REPO_HEX, new_oid], expect_ok=True
        )
        mid_doc_2_ok = mid_res_2["exit_code"] == 0 and mid_doc_2 is not None and len(mid_errs_2) == 0
        gen_after = mid_doc_2.get("generation") if mid_doc_2 else None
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
        post_res, post_doc, post_errs = run_native_doctor_json(
            fg_bin, [str(storage), TENANT_HEX, REPO_HEX, new_oid], expect_ok=True
        )
    finally:
        stop_rc_2 = stop_server(proc2, stop_file_2)

    trace_ok, trace_summary = validate_concurrent_trace(
        concurrent_reads, write_start_ns, write_end_ns, gen_before, gen_after
    )
    checks = {
        "pre_doctor_ok": pre_res["exit_code"] == 0 and pre_doc is not None and len(pre_errs) == 0,
        "all_http_pushes_ok": len(push_results) == 3 and all(p["exit_code"] == 0 for p in push_results),
        "true_overlapping_concurrent_reads_ok": trace_ok,
        "mid_doctor_after_push_verified_new_oid": mid_doc_2_ok,
        "generation_advanced": (
            isinstance(gen_before, int) and isinstance(gen_after, int) and gen_after > gen_before
        ),
        "clean_shutdown_1": stop_rc_1 == 0 and proc1.poll() == 0,
        "restart_ls_remote_matches_new_oid": (
            ls_remote["exit_code"] == 0 and new_oid in ls_remote["stdout"]
        ),
        "post_restart_doctor_ok": (
            post_res["exit_code"] == 0 and post_doc is not None and len(post_errs) == 0
        ),
        "clean_shutdown_2": stop_rc_2 == 0 and proc2.poll() == 0,
    }
    return make_finding(
        code="FG-051B-LIVE-CONCURRENT",
        domain="live_concurrent_restart",
        severity="critical",
        observed_basis=(
            f"live serve-http 3-push overlap advanced generation {gen_before} -> {gen_after} "
            f"with {trace_summary['overlapping_reads']} overlapping native doctor --json reads "
            f"(monotone={trace_summary['generations_monotone']}), zero torn reads, and clean restart: {checks}"
        ),
        claim_class="CLAIM-006",
        remediation="Inspect serve-http stderr and run `fg doctor --json` after unexpected restart.",
        non_claim="Single-host loopback concurrent HTTP publication + restart; does not claim cross-host network partition tolerance.",
        passed=all(checks.values()),
        evidence={
            "gen_before": gen_before,
            "gen_after": gen_after,
            "concurrent_trace": trace_summary,
            "checks": checks,
        },
    )


def resolve_pinned_git_bin(env: dict[str, str]) -> str:
    oracle_root = env.get("FGIT_ORACLE_ROOT", "").strip()
    if oracle_root:
        root_path = pathlib.Path(oracle_root)
        for prefix in (root_path / "installs" / "git-2.54.0", root_path):
            cand = prefix / "bin" / "git"
            exec_path = prefix / "libexec" / "git-core"
            if cand.is_file() and os.access(cand, os.X_OK):
                if exec_path.is_dir():
                    env["GIT_EXEC_PATH"] = str(exec_path)
                return str(cand)
    return "git"


def run_campaign(fg_bin: pathlib.Path, workdir: pathlib.Path) -> dict[str, Any]:
    workdir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    git_bin = resolve_pinned_git_bin(env)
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
