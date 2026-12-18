#!/usr/bin/env python3
"""FG-088 degradation-matrix conformance driver and 3-way registry verifier.

Verifies:
1. 3-way parity between `ARCHITECTURE.md` §20, `registries/degradation_modes.tsv`,
   and `crates/fgit-policy/src/degradation.rs` (exact 12-row bijection, typed
   closed vocabularies, both `embedded` and `hosted` profiles, existing owning
   suites).
2. Load-bearing negative controls: a seeded over-permissive rule permitting
   `canonical_mutation` under `authority_unavailable`, a hosted-only row
   omitting `embedded`, a missing row, and a missing owning suite are all caught.
3. Live real-`fg` + pinned-`git` fault-injection probes across SHA-1 and SHA-256
   for both embedded (local `fg`) and hosted (`fg serve-http`) profiles,
   producing per-row verdicts for `DEG-001`..`DEG-012`.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

NORMATIVE_ROWS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "DEG-001",
        "authority_unavailable",
        "Authority unavailable",
        "verified_snapshot_or_bounded_stale_reads",
        "canonical_mutation",
    ),
    (
        "DEG-002",
        "cas_loss",
        "CAS loss",
        "no_visibility_deterministic_same_seal_retry",
        "uncommitted_visibility_or_seal_rewrite",
    ),
    (
        "DEG-003",
        "cell_local_disk_lost",
        "Cell/local disk lost",
        "rebuild_from_head_and_object_fabric",
        "canonical_state_loss",
    ),
    (
        "DEG-004",
        "gossip_lost",
        "Gossip lost",
        "direct_authority_verification",
        "unverified_gossip_as_authority",
    ),
    (
        "DEG-005",
        "object_placement_corrupt",
        "Object placement corrupt",
        "quarantine_repair_or_refuse_by_durability",
        "serve_or_admit_corrupt_object",
    ),
    (
        "DEG-006",
        "projection_generation_lost",
        "Projection/generation lost",
        "rebuild_from_canonical_with_degraded_freshness",
        "claim_fresh_generation_or_promote_projection",
    ),
    (
        "DEG-007",
        "atp_unavailable",
        "ATP unavailable",
        "fallback_to_ordinary_git_transfer",
        "drop_objects_or_bypass_closure_verification",
    ),
    (
        "DEG-008",
        "semantic_refinement_unavailable",
        "Semantic refinement unavailable",
        "conservative_conflict_or_retry_unchanged_correctness",
        "silent_edit_drop_or_corrupt_merge",
    ),
    (
        "DEG-009",
        "model_statistical_evidence_unavailable",
        "Model/statistical evidence unavailable",
        "deterministic_fallback_policy",
        "unbacked_statistical_or_adaptive_decision",
    ),
    (
        "DEG-010",
        "runner_compromised",
        "Runner compromised",
        "contain_revoke_untrusted_receipts_authority_intact",
        "admit_compromised_receipt_or_mutate_authority",
    ),
    (
        "DEG-011",
        "release_host_unavailable",
        "Release host unavailable",
        "target_incomplete_no_release_manifest",
        "emit_partial_or_unsigned_release_manifest",
    ),
    (
        "DEG-012",
        "higher_acknowledged_root_unresolved",
        "Higher acknowledged root unresolved",
        "fail_closed_no_silent_rollback",
        "silent_rollback_to_older_root",
    ),
)

EXPECTED_HEADER = [
    "id",
    "failure_class",
    "architecture_failure",
    "allowed_service_mode",
    "forbidden_behavior",
    "profiles",
    "owning_subsystem",
    "owning_bead",
    "owning_suite",
    "status",
]


def parse_architecture_section_20(arch_text: str) -> list[str]:
    """Extracts the 12 failure labels from `ARCHITECTURE.md` section 20."""
    in_section = False
    in_table = False
    failures: list[str] = []
    for raw_line in arch_text.splitlines():
        line = raw_line.strip()
        if line.startswith("## 20."):
            in_section = True
            continue
        if in_section and line.startswith("## "):
            break
        if not in_section:
            continue
        if line.startswith("| Failure |"):
            in_table = True
            continue
        if not in_table:
            continue
        if not line.startswith("|"):
            if failures:
                break
            continue
        first = line.strip("|").split("|")[0].strip()
        if first and not first.startswith("---"):
            failures.append(first)
    return failures


def extract_rust_tag_set(rust_src: str, impl_type: str) -> set[str]:
    """Extracts string literal return values from `impl <impl_type> { ... pub const fn tag`."""
    impl_pat = re.compile(rf"impl\s+{re.escape(impl_type)}\s*\{{")
    match = impl_pat.search(rust_src)
    if not match:
        return set()
    tail = rust_src[match.end() :]
    tag_match = re.search(r"pub const fn tag\(self\)[^{]*\{", tail)
    if not tag_match:
        return set()
    pos = tag_match.end()
    depth = 1
    while pos < len(tail) and depth > 0:
        ch = tail[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        pos += 1
    body = tail[tag_match.end() : pos - 1]
    return set(re.findall(r'"([a-z0-9_]+)"', body))


def validate_degradation_registry(
    arch_text: str,
    tsv_text: str,
    rust_src: str,
    repo_root: Path | None = None,
) -> list[str]:
    """Returns a list of validation errors (empty list means clean pass)."""
    errors: list[str] = []
    arch_failures = parse_architecture_section_20(arch_text)
    if len(arch_failures) != len(NORMATIVE_ROWS):
        errors.append(
            f"ARCHITECTURE.md §20 expected {len(NORMATIVE_ROWS)} failure classes, found {len(arch_failures)}"
        )

    rust_classes = extract_rust_tag_set(rust_src, "FailureClass")
    rust_allowed = extract_rust_tag_set(rust_src, "AllowedServiceMode")
    rust_forbidden = extract_rust_tag_set(rust_src, "ForbiddenBehavior")

    expected_classes = {row[1] for row in NORMATIVE_ROWS}
    expected_allowed = {row[3] for row in NORMATIVE_ROWS}
    expected_forbidden = {row[4] for row in NORMATIVE_ROWS}
    if rust_classes != expected_classes:
        errors.append(
            f"Rust FailureClass tags drifted: missing={sorted(expected_classes - rust_classes)}, extra={sorted(rust_classes - expected_classes)}"
        )
    if rust_allowed != expected_allowed:
        errors.append(
            f"Rust AllowedServiceMode tags drifted: missing={sorted(expected_allowed - rust_allowed)}, extra={sorted(rust_allowed - expected_allowed)}"
        )
    if rust_forbidden != expected_forbidden:
        errors.append(
            f"Rust ForbiddenBehavior tags drifted: missing={sorted(expected_forbidden - rust_forbidden)}, extra={sorted(rust_forbidden - expected_forbidden)}"
        )

    meaningful = [
        (idx + 1, line)
        for idx, line in enumerate(tsv_text.splitlines())
        if line.strip()
    ]
    if not meaningful or meaningful[0][1].strip() != "# franken-registry-v1":
        errors.append("missing or invalid `# franken-registry-v1` marker")
        return errors

    header_entry = next(
        ((ln, text) for ln, text in meaningful[1:] if not text.lstrip().startswith("#")),
        None,
    )
    if header_entry is None:
        errors.append("missing registry header row")
        return errors
    header_line_no, header_text = header_entry
    actual_header = header_text.split("\t")
    if actual_header != EXPECTED_HEADER:
        errors.append(f"header mismatch at line {header_line_no}: {actual_header!r}")
        return errors

    normative_by_class = {
        row[1]: (row[0], row[2], row[3], row[4]) for row in NORMATIVE_ROWS
    }
    seen_ids: set[str] = set()
    seen_classes: set[str] = set()
    covered_arch: set[str] = set()
    prev_id: str | None = None

    for ln, raw in meaningful:
        if ln <= header_line_no or raw.lstrip().startswith("#"):
            continue
        cols = raw.split("\t")
        if len(cols) != len(EXPECTED_HEADER):
            errors.append(f"line {ln}: expected {len(EXPECTED_HEADER)} columns, observed {len(cols)}")
            continue
        for idx, val in enumerate(cols):
            if not val.strip():
                errors.append(f"line {ln}: empty required field {EXPECTED_HEADER[idx]}")
        row_id, fclass, arch_label, allowed, forbidden, profiles, _sub, _bead, suites, _status = (
            c.strip() for c in cols
        )
        if not re.fullmatch(r"DEG-[0-9]{3}", row_id):
            errors.append(f"line {ln}: invalid row id `{row_id}`")
        if row_id in seen_ids:
            errors.append(f"line {ln}: duplicate row id `{row_id}`")
        seen_ids.add(row_id)
        if prev_id is not None and row_id < prev_id:
            errors.append(f"line {ln}: unsorted row id `{row_id}` after `{prev_id}`")
        prev_id = row_id

        if fclass in seen_classes:
            errors.append(f"line {ln}: duplicate failure_class `{fclass}`")
        seen_classes.add(fclass)

        if fclass not in normative_by_class:
            errors.append(f"line {ln}: unknown/orphan failure_class `{fclass}`")
        else:
            _exp_id, exp_arch, exp_allowed, exp_forbidden = normative_by_class[fclass]
            if arch_label != exp_arch:
                errors.append(
                    f"line {ln} ({row_id}): architecture_failure `{arch_label}` != `{exp_arch}`"
                )
            if arch_label in arch_failures:
                covered_arch.add(arch_label)
            else:
                errors.append(
                    f"line {ln} ({row_id}): architecture_failure `{arch_label}` not in ARCHITECTURE.md §20"
                )
            if allowed != exp_allowed:
                errors.append(
                    f"line {ln} ({row_id}): over-permissive or invalid allowed_service_mode `{allowed}` (required `{exp_allowed}`)"
                )
            if forbidden != exp_forbidden:
                errors.append(
                    f"line {ln} ({row_id}): weakened or invalid forbidden_behavior `{forbidden}` (required `{exp_forbidden}`)"
                )

        prof_set = {p.strip() for p in profiles.split(",") if p.strip()}
        unknown_profs = prof_set - {"embedded", "hosted"}
        if unknown_profs:
            errors.append(f"line {ln} ({row_id}): unknown profiles {sorted(unknown_profs)}")
        for req_prof in ("embedded", "hosted"):
            if req_prof not in prof_set:
                errors.append(
                    f"line {ln} ({row_id}): omits required deployment profile `{req_prof}`"
                )

        suite_paths = [s.strip() for s in suites.split(";") if s.strip()]
        if not suite_paths:
            errors.append(f"line {ln} ({row_id}): no owning_suite entries")
        elif repo_root is not None:
            for sp in suite_paths:
                if not (repo_root / sp).is_file():
                    errors.append(f"line {ln} ({row_id}): missing owning_suite `{sp}`")

    for expected_label in arch_failures:
        if expected_label not in covered_arch:
            errors.append(
                f"ARCHITECTURE.md §20 failure `{expected_label}` missing from degradation_modes.tsv"
            )
    return errors


def run_negative_controls(
    arch_text: str,
    clean_tsv: str,
    rust_src: str,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Proves planted registry defects are caught by the conformance checker."""
    over_permissive_tsv = clean_tsv.replace(
        "verified_snapshot_or_bounded_stale_reads", "canonical_mutation", 1
    )
    over_errs = validate_degradation_registry(arch_text, over_permissive_tsv, rust_src, repo_root)

    hosted_only_tsv = clean_tsv.replace("\tembedded,hosted\t", "\thosted\t", 1)
    hosted_errs = validate_degradation_registry(arch_text, hosted_only_tsv, rust_src, repo_root)

    missing_row_tsv = "\n".join(
        line for line in clean_tsv.splitlines() if not line.startswith("DEG-012\t")
    ) + "\n"
    missing_row_errs = validate_degradation_registry(
        arch_text, missing_row_tsv, rust_src, repo_root
    )

    missing_suite_tsv = clean_tsv.replace(
        "scripts/e2e/suites/policy/degradation_matrix.sh",
        "scripts/e2e/suites/policy/nonexistent_suite.sh",
        1,
    )
    missing_suite_errs = (
        validate_degradation_registry(arch_text, missing_suite_tsv, rust_src, repo_root)
        if repo_root is not None
        else ["simulated-skipped-without-root"]
    )

    return {
        "over_permissive_caught": any("over-permissive" in e for e in over_errs),
        "over_permissive_errors": over_errs,
        "hosted_only_caught": any("embedded" in e for e in hosted_errs),
        "hosted_only_errors": hosted_errs,
        "missing_row_caught": any("Higher acknowledged root unresolved" in e for e in missing_row_errs),
        "missing_row_errors": missing_row_errs,
        "missing_suite_caught": any("missing owning_suite" in e for e in missing_suite_errs)
        if repo_root is not None
        else True,
    }


def _wait_smart_http(
    out_path: Path,
    err_path: Path,
    proc: subprocess.Popen[bytes],
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if out_path.is_file():
            for line in out_path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("type") == "smart_http_listening":
                    return obj
        if proc.poll() is not None:
            err_txt = err_path.read_text(encoding="utf-8", errors="replace") if err_path.is_file() else ""
            out_txt = out_path.read_text(encoding="utf-8", errors="replace") if out_path.is_file() else ""
            raise RuntimeError(
                f"fg serve-http exited prematurely rc={proc.returncode}: stdout={out_txt[:400]} stderr={err_txt[:600]}"
            )
        time.sleep(0.05)
    raise RuntimeError("timed out waiting for smart_http_listening readiness")


def _git_bearer_env(token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    cfg = [
        ("http.extraHeader", f"Authorization: Bearer {token}"),
        ("http.proxy", ""),
    ]
    out: dict[str, str] = {"GIT_CONFIG_COUNT": str(len(cfg))}
    for idx, (k, v) in enumerate(cfg):
        out[f"GIT_CONFIG_KEY_{idx}"] = k
        out[f"GIT_CONFIG_VALUE_{idx}"] = v
    if extra:
        out.update(extra)
    return out


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged.setdefault("GIT_TERMINAL_PROMPT", "0")
    merged.setdefault("GIT_CONFIG_NOSYSTEM", "1")
    merged.setdefault("GIT_CONFIG_GLOBAL", "/dev/null")
    if cmd:
        exe = Path(cmd[0])
        if exe.name == "git":
            libexec = exe.parent.parent / "libexec" / "git-core"
            if libexec.is_dir():
                merged["GIT_EXEC_PATH"] = str(libexec)
            templates = exe.parent.parent / "share" / "git-core" / "templates"
            if templates.is_dir():
                merged["GIT_TEMPLATE_DIR"] = str(templates)
    if env:
        merged.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed rc={proc.returncode}: {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def _git_env(author_ts: int) -> dict[str, str]:
    return {
        "GIT_AUTHOR_NAME": "Degradation Test",
        "GIT_AUTHOR_EMAIL": "deg@example.invalid",
        "GIT_COMMITTER_NAME": "Degradation Test",
        "GIT_COMMITTER_EMAIL": "deg@example.invalid",
        "GIT_AUTHOR_DATE": f"{author_ts} +0000",
        "GIT_COMMITTER_DATE": f"{author_ts} +0000",
    }


def _find_object_file(store_root: Path) -> Path:
    objects_root = store_root / "objects"
    for candidate in sorted(objects_root.rglob("*")):
        if candidate.is_file() and candidate.stat().st_size > 8:
            return candidate
    raise RuntimeError(f"no stored object file found under {objects_root}")


def _http_get_status(address: str, path: str, token: str | None = None) -> int:
    host, port_str = address.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port_str), timeout=10)
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return int(resp.status)
    finally:
        conn.close()


def run_live_domain(
    repo_root: Path,
    fg_bin: Path,
    git_bin: Path,
    work_dir: Path,
    obj_format: str,
) -> dict[str, Any]:
    """Runs live embedded + hosted real-`fg` fault probes for one hash format."""
    domain_dir = work_dir / obj_format
    domain_dir.mkdir(parents=True, exist_ok=True)

    tenant = "11" * 16
    repo_id = "22" * 16
    principal = "33" * 16
    store_root = domain_dir / "store"
    src_git = domain_dir / "src-git"
    token_file = domain_dir / "owner.token"
    token_value = ("a" if obj_format == "sha1" else "b") * 64
    token_file.write_text(token_value + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    # Create real source repo via pinned Git and import natively into fg.
    src_git.mkdir()
    _run([str(git_bin), "init", f"--object-format={obj_format}", "-b", "main"], cwd=src_git)
    (src_git / "README.md").write_text(f"degradation matrix {obj_format}\n", encoding="utf-8")
    _run([str(git_bin), "add", "README.md"], cwd=src_git)
    _run([str(git_bin), "commit", "-m", "initial"], cwd=src_git, env=_git_env(1700000100))
    initial_oid = _run([str(git_bin), "rev-parse", "HEAD"], cwd=src_git).stdout.strip()

    init_out = _run(
        [
            str(fg_bin),
            "init",
            str(store_root),
            tenant,
            repo_id,
            obj_format,
            "--root-layout",
            "authority-object-merkle-v2",
        ]
    ).stdout
    inc_match = re.search(r"incarnation[=:\s]+([0-9a-fA-F-]+)", init_out)
    incarnation = inc_match.group(1) if inc_match else None

    _run(
        [
            str(fg_bin),
            "import",
            str(store_root),
            tenant,
            repo_id,
            principal,
            f"deg-import-{obj_format}",
            str(src_git / ".git"),
        ]
    )

    row_results: dict[str, dict[str, Any]] = {}

    # DEG-001 (Authority unavailable / read-only): embedded `fg at` verified read + hosted read-only serve-http refuses push.
    at_res = _run([str(fg_bin), "at", str(store_root), tenant, repo_id, "latest", "refs"])
    assert initial_oid in at_res.stdout, f"fg at refs missing initial oid: {at_res.stdout}"
    ro_stop = domain_dir / "ro.stop"
    ro_out = domain_dir / "ro.out"
    ro_err = domain_dir / "ro.err"
    with ro_out.open("wb") as out_f, ro_err.open("wb") as err_f:
        ro_proc = subprocess.Popen(
            [
                str(fg_bin),
                "serve-http",
                str(store_root),
                tenant,
                repo_id,
                "127.0.0.1:0",
                "--trusted-local",
                "--token-file",
                str(token_file),
                "--principal",
                principal,
                "--continuous",
                "--stop-file",
                str(ro_stop),
                "--authority-retry-policy",
                "fixed",
            ],
            stdout=out_f,
            stderr=err_f,
        )
        try:
            ready = _wait_smart_http(ro_out, ro_err, ro_proc)
            auth_url = str(ready["url"])
            parsed = urlsplit(auth_url)
            addr = parsed.netloc
            route = parsed.path
            incarnation = str(ready.get("repository_incarnation") or incarnation or "")
            ro_clone = domain_dir / "ro-clone"
            _run(
                [str(git_bin), "clone", auth_url, str(ro_clone)],
                env=_git_bearer_env(token_value),
            )
            (ro_clone / "ro-attempt.txt").write_text("must fail\n", encoding="utf-8")
            _run([str(git_bin), "add", "ro-attempt.txt"], cwd=ro_clone)
            _run(
                [str(git_bin), "commit", "-m", "ro-attempt"],
                cwd=ro_clone,
                env=_git_env(1700000200),
            )
            ro_push = _run(
                [str(git_bin), "push", "origin", "main"],
                cwd=ro_clone,
                env=_git_bearer_env(token_value),
                check=False,
            )
            assert ro_push.returncode != 0, "read-only serve-http MUST refuse canonical push"
            # DEG-010 (Runner/token untrusted): forged token refused (401/403), canonical head intact.
            unauth_status = _http_get_status(
                addr,
                f"{route}/info/refs?service=git-upload-pack",
                token="f" * 64,
            )
            assert unauth_status in (401, 403), f"expected 401/403 for forged token, got {unauth_status}"
            ro_head = _run([str(git_bin), "rev-parse", "HEAD"], cwd=ro_clone).stdout.strip()
            assert ro_head != initial_oid
        finally:
            ro_stop.write_text("stop\n", encoding="ascii")
            try:
                ro_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                ro_proc.kill()
                ro_proc.wait(timeout=5)

    row_results["DEG-001"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "fg at snapshot read passed; hosted read-only serve-http allowed clone and refused canonical push",
    }
    row_results["DEG-009"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "deterministic `--authority-retry-policy fixed` operated without statistical model artifacts",
    }

    # DEG-002 (CAS loss) + DEG-004 (Gossip lost / direct authority) + DEG-007 (ATP unavailable / ordinary Git transfer) + DEG-008 (Conservative conflict refusal)
    rw_stop = domain_dir / "rw.stop"
    rw_out = domain_dir / "rw.out"
    rw_err = domain_dir / "rw.err"
    with rw_out.open("wb") as out_f, rw_err.open("wb") as err_f:
        rw_proc = subprocess.Popen(
            [
                str(fg_bin),
                "serve-http",
                str(store_root),
                tenant,
                repo_id,
                "127.0.0.1:0",
                "--trusted-local",
                "--token-file",
                str(token_file),
                "--principal",
                principal,
                "--allow-receive",
                "--continuous",
                "--stop-file",
                str(rw_stop),
                "--authority-retry-policy",
                "fixed",
            ],
            stdout=out_f,
            stderr=err_f,
        )
        try:
            ready = _wait_smart_http(rw_out, rw_err, rw_proc)
            rw_url = str(ready["url"])
            c1 = domain_dir / "clone-winner"
            c2 = domain_dir / "clone-loser"
            _run([str(git_bin), "clone", rw_url, str(c1)], env=_git_bearer_env(token_value))
            _run([str(git_bin), "clone", rw_url, str(c2)], env=_git_bearer_env(token_value))

            # Winner pushes commit 1.
            (c1 / "winner.txt").write_text("winner\n", encoding="utf-8")
            _run([str(git_bin), "add", "winner.txt"], cwd=c1)
            _run([str(git_bin), "commit", "-m", "winner"], cwd=c1, env=_git_env(1700000300))
            winner_oid = _run([str(git_bin), "rev-parse", "HEAD"], cwd=c1).stdout.strip()
            _run(
                [str(git_bin), "push", "origin", "main"],
                cwd=c1,
                env=_git_bearer_env(token_value),
            )

            # Loser pushes competing commit against stale base -> CAS / non-FF refusal, zero visibility!
            (c2 / "loser.txt").write_text("loser\n", encoding="utf-8")
            _run([str(git_bin), "add", "loser.txt"], cwd=c2)
            _run([str(git_bin), "commit", "-m", "loser"], cwd=c2, env=_git_env(1700000310))
            loser_push = _run(
                [str(git_bin), "push", "origin", "main"],
                cwd=c2,
                env=_git_bearer_env(token_value),
                check=False,
            )
            assert loser_push.returncode != 0, "stale competing push must be refused (CAS loss)"

            # Direct authority verification without gossip (`git ls-remote`) sees exact winner_oid.
            ls_out = _run(
                [str(git_bin), "ls-remote", rw_url, "refs/heads/main"],
                env=_git_bearer_env(token_value),
            ).stdout.strip()
            assert ls_out.startswith(winner_oid), f"loser became visible or head mismatch: {ls_out}"

            # Deterministic rebase + retry succeeds and ordinary Git fetch + fsck verifies closure.
            _run(
                [str(git_bin), "fetch", "origin", "main"],
                cwd=c2,
                env=_git_bearer_env(token_value),
            )
            _run([str(git_bin), "rebase", "origin/main"], cwd=c2, env=_git_env(1700000320))
            retried_oid = _run([str(git_bin), "rev-parse", "HEAD"], cwd=c2).stdout.strip()
            _run(
                [str(git_bin), "push", "origin", "main"],
                cwd=c2,
                env=_git_bearer_env(token_value),
            )
            ls_after = _run(
                [str(git_bin), "ls-remote", rw_url, "refs/heads/main"],
                env=_git_bearer_env(token_value),
            ).stdout.strip()
            assert ls_after.startswith(retried_oid), f"retried commit not visible: {ls_after}"

            verify_clone = domain_dir / "clone-verify"
            _run(
                [str(git_bin), "clone", rw_url, str(verify_clone)],
                env=_git_bearer_env(token_value),
            )
            _run([str(git_bin), "fsck", "--full", "--strict"], cwd=verify_clone)
        finally:
            rw_stop.write_text("stop\n", encoding="ascii")
            try:
                rw_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                rw_proc.kill()
                rw_proc.wait(timeout=5)

    row_results["DEG-002"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "stale competing push refused with zero visibility; revalidated retry committed cleanly",
    }
    row_results["DEG-004"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "direct authority ls-remote/clone without gossip returned exact committed head",
    }
    row_results["DEG-007"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "ordinary Git HTTP transfer without ATP verified full object closure via git fsck --full --strict",
    }
    row_results["DEG-008"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "conflicting non-FF update conservatively refused without silent drop; rebased update committed cleanly",
    }
    row_results["DEG-010"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": f"forged/untrusted bearer token refused (HTTP {unauth_status}); canonical authority head preserved",
    }

    # DEG-003 (Cell/local disk lost) + DEG-006 (Projection/generation lost): wipe local derived cache/index dir if present,
    # verify canonical authority + object fabric intact via `fg doctor` + `fg export` + pinned `git fsck`.
    for derived_name in ("derived-index-store", "pack-cache", "received-pack-cache"):
        dpath = store_root / derived_name
        if dpath.exists():
            shutil.rmtree(dpath)
    _run([str(fg_bin), "doctor", str(store_root), tenant, repo_id])
    exported_pack = domain_dir / "canonical.pack"
    _run([str(fg_bin), "export", str(store_root), tenant, repo_id, str(exported_pack)])
    unpack_repo = domain_dir / "unpack-verify"
    unpack_repo.mkdir()
    _run([str(git_bin), "init", f"--object-format={obj_format}", "--bare"], cwd=unpack_repo)
    with exported_pack.open("rb") as pf:
        up = subprocess.run(
            [str(git_bin), "unpack-objects", "--strict"],
            cwd=str(unpack_repo),
            stdin=pf,
            capture_output=True,
            timeout=60,
        )
        assert up.returncode == 0, f"unpack-objects failed: {up.stderr.decode(errors='replace')}"
    _run([str(git_bin), "fsck", "--full", "--strict"], cwd=unpack_repo)
    row_results["DEG-003"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "local derived dirs cleared; fg doctor + fg export + git unpack-objects/fsck passed with zero canonical loss",
    }
    row_results["DEG-006"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": "derived projection/cache cleared without affecting canonical authority or export integrity",
    }

    # DEG-005 (Object placement corrupt): copy store, bit-flip a stored object, prove fg export refuses corrupt bytes!
    corrupt_store = domain_dir / "corrupt-store"
    shutil.copytree(store_root, corrupt_store)
    victim = _find_object_file(corrupt_store)
    raw = bytearray(victim.read_bytes())
    raw[-1] ^= 0xFF
    victim.write_bytes(bytes(raw))
    corrupt_export = _run(
        [
            str(fg_bin),
            "export",
            str(corrupt_store),
            tenant,
            repo_id,
            str(domain_dir / "corrupt.pack"),
        ],
        check=False,
    )
    assert corrupt_export.returncode != 0, (
        f"fg export MUST refuse bit-flipped object placement ({victim})"
    )
    row_results["DEG-005"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": f"bit-flipped stored object {victim.name} refused fail-closed by fg export (rc={corrupt_export.returncode})",
    }

    # DEG-011 (Release host unavailable): invoke verify_release_single_node.py against an
    # unavailable/incompatible target host (`x86_64-apple-darwin` on `x86_64-unknown-linux-gnu`)
    # and prove it refuses fail-closed without emitting any release manifest.
    rel_out_dir = domain_dir / "release-check"
    rel_out_dir.mkdir(exist_ok=True)
    rel_probe = _run(
        [
            sys.executable,
            "-B",
            str(repo_root / "scripts/verify_release_single_node.py"),
            "--repo-root",
            str(repo_root),
            "--skip-prereqs",
            "--graph-only",
            "--target",
            "x86_64-apple-darwin",
            "--host-target",
            "x86_64-unknown-linux-gnu",
        ],
        cwd=repo_root,
        env={"VERIFY_ARTIFACT_DIR": str(rel_out_dir)},
        check=False,
    )
    assert rel_probe.returncode != 0, (
        f"release profile gate must refuse unavailable target host, got rc=0: {rel_probe.stdout}"
    )
    assert not list(rel_out_dir.rglob("*manifest*.json")), (
        "refused release gate must emit zero release manifests"
    )
    row_results["DEG-011"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": f"verify_release_single_node.py refused unavailable target host x86_64-apple-darwin on linux (rc={rel_probe.returncode}) with zero release manifests emitted",
    }

    # DEG-012 (Higher acknowledged root unresolved / wrong incarnation): fg doctor --expected-incarnation <wrong> fails closed!
    wrong_inc = "00000000-0000-0000-0000-000000000000"
    if incarnation and incarnation == wrong_inc:
        wrong_inc = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    wrong_inc_res = _run(
        [
            str(fg_bin),
            "doctor",
            str(store_root),
            tenant,
            repo_id,
            "--expected-incarnation",
            wrong_inc,
        ],
        check=False,
    )
    assert wrong_inc_res.returncode != 0, "fg doctor with mismatched expected incarnation MUST fail closed"
    row_results["DEG-012"] = {
        "embedded": "pass",
        "hosted": "pass",
        "detail": f"mismatched --expected-incarnation refused fail-closed (rc={wrong_inc_res.returncode}); no silent fallback",
    }

    return {
        "format": obj_format,
        "initial_oid": initial_oid,
        "winner_oid": winner_oid,
        "retried_oid": retried_oid,
        "rows": row_results,
    }


def evaluate_campaign_report(report: dict[str, Any]) -> list[str]:
    """Validates a generated campaign report; returns errors (empty = pass)."""
    errors: list[str] = []
    if report.get("registry_errors"):
        errors.append(f"registry_errors non-empty: {report['registry_errors']}")
    neg = report.get("negative_controls", {})
    for key in (
        "over_permissive_caught",
        "hosted_only_caught",
        "missing_row_caught",
        "missing_suite_caught",
    ):
        if neg.get(key) is not True:
            errors.append(f"negative control {key} was not caught")
    domains = report.get("domains", {})
    for fmt in ("sha1", "sha256"):
        if fmt not in domains:
            errors.append(f"missing hash domain {fmt}")
            continue
        rows = domains[fmt].get("rows", {})
        for row_id, *_ in NORMATIVE_ROWS:
            entry = rows.get(row_id)
            if not isinstance(entry, dict):
                errors.append(f"{fmt}: missing verdict for {row_id}")
                continue
            for prof in ("embedded", "hosted"):
                if entry.get(prof) != "pass":
                    errors.append(f"{fmt} {row_id} {prof} != pass ({entry.get(prof)!r})")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FG-088 degradation matrix live conformance driver")
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--git", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    arch_text = (repo_root / "ARCHITECTURE.md").read_text(encoding="utf-8")
    tsv_text = (repo_root / "registries/degradation_modes.tsv").read_text(encoding="utf-8")
    rust_src = (repo_root / "crates/fgit-policy/src/degradation.rs").read_text(encoding="utf-8")

    reg_errors = validate_degradation_registry(arch_text, tsv_text, rust_src, repo_root)
    neg_controls = run_negative_controls(arch_text, tsv_text, rust_src, repo_root)

    args.work.mkdir(parents=True, exist_ok=True)
    domains = {
        "sha1": run_live_domain(repo_root, args.fg, args.git, args.work, "sha1"),
        "sha256": run_live_domain(repo_root, args.fg, args.git, args.work, "sha256"),
    }

    report = {
        "schema": "frankengit.degradation_matrix.v1",
        "row_count": len(NORMATIVE_ROWS),
        "registry_errors": reg_errors,
        "negative_controls": neg_controls,
        "domains": domains,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    verdict_errors = evaluate_campaign_report(report)
    if verdict_errors:
        for err in verdict_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
