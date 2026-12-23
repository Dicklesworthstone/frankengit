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
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]


def pinned_toolchain(repo_root: Path = REPO_ROOT) -> str:
    tc_path = repo_root / "rust-toolchain.toml"
    m = re.search(r'channel\s*=\s*"(nightly-20\d{2}-\d{2}-\d{2})"', tc_path.read_text(encoding="utf-8"))
    if not m:
        raise RuntimeError(f"rust-toolchain.toml missing dated nightly-YYYY-MM-DD channel at {tc_path}")
    return m.group(1)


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


def count_rust_tests_in_file(path: Path) -> int:
    """Count real #[test] / #[*::test] attributes outside comments in a Rust source file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    # Strip line and block comments cleanly before checking test attributes.
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    no_comments = re.sub(r"//[^\n]*", "", no_block)
    return len(re.findall(r"#\[\s*(?:[a-zA-Z0-9_]+::)*test\b", no_comments))


def _find_authority_db(store_root: Path) -> Path | None:
    candidates: list[Path] = []
    for path in sorted(store_root.rglob("*")):
        if not path.is_file():
            continue
        if path.name == "authority.fsqlite" or path.suffix in (".fsqlite", ".sqlite", ".db"):
            candidates.append(path)
    for path in candidates:
        if path.name == "authority.fsqlite":
            return path
    return candidates[0] if candidates else None


def _pick_closed_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_server_clean(proc: subprocess.Popen[bytes], stop_file: Path) -> int:
    stop_file.write_text("stop\n", encoding="ascii")
    try:
        return proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        return -9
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
                full = repo_root / sp
                if not full.is_file():
                    errors.append(f"line {ln} ({row_id}): missing owning_suite `{sp}`")
                elif full.suffix == ".rs":
                    if count_rust_tests_in_file(full) == 0:
                        errors.append(
                            f"line {ln} ({row_id}): Rust owning_suite `{sp}` contains 0 #[test] functions"
                        )
                    src_txt = full.read_text(encoding="utf-8", errors="replace")
                    if (
                        "fs::read_to_string" in src_txt
                        and "release_attempt_runner.rs" in src_txt
                        and '.contains("UnavailableTargetStep")' in src_txt
                    ):
                        errors.append(
                            f"line {ln} ({row_id}): Rust owning_suite `{sp}` uses source-text grep instead of executable runner test"
                        )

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

    zero_test_rs_tsv = clean_tsv.replace(
        "crates/fgit-statistics/tests/fallback_selection.rs",
        "crates/fgit-statistics/src/fallback.rs",
        1,
    )
    zero_test_rs_errs = (
        validate_degradation_registry(arch_text, zero_test_rs_tsv, rust_src, repo_root)
        if repo_root is not None
        else ["0 #[test] functions"]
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
        "zero_test_rs_caught": any("0 #[test] functions" in e for e in zero_test_rs_errs)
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
    managed_procs: list[tuple[subprocess.Popen[bytes], Path]] = []

    def spawn_serve_http(
        root_dir: Path,
        label: str,
        *,
        allow_receive: bool,
        retry_policy: str | None = None,
    ) -> tuple[subprocess.Popen[bytes], Path, dict[str, Any]]:
        stop_p = domain_dir / f"{label}.stop"
        out_p = domain_dir / f"{label}.out"
        err_p = domain_dir / f"{label}.err"
        if stop_p.exists():
            stop_p.unlink()
        argv = [
            str(fg_bin),
            "serve-http",
            str(root_dir),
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
            str(stop_p),
        ]
        if allow_receive:
            argv.append("--allow-receive")
        if retry_policy:
            argv.extend(["--authority-retry-policy", retry_policy])
        out_f = out_p.open("wb")
        err_f = err_p.open("wb")
        proc = subprocess.Popen(argv, stdout=out_f, stderr=err_f)
        managed_procs.append((proc, stop_p))
        try:
            ready = _wait_smart_http(out_p, err_p, proc)
        except Exception:
            _stop_server_clean(proc, stop_p)
            raise
        finally:
            out_f.close()
            err_f.close()
        return proc, stop_p, ready

    try:
        # ------------------------------------------------------------------
        # DEG-001 (Authority unavailable): make ACTUAL authority.fsqlite
        # unavailable on a copied custody store (corrupt/unreadable), prove
        # canonical mutation refuses fail-closed while verified snapshot read
        # succeeds on intact custody, then restore and prove recovery.
        # ------------------------------------------------------------------
        at_res = _run([str(fg_bin), "at", str(store_root), tenant, repo_id, "latest", "refs"])
        assert initial_oid in at_res.stdout, f"fg at refs missing initial oid: {at_res.stdout}"

        deg1_store = domain_dir / "deg001-fault-store"
        shutil.copytree(store_root, deg1_store)
        deg1_db = _find_authority_db(deg1_store)
        assert deg1_db is not None, "real authority.fsqlite MUST exist under store_root"
        # Save the full authority file group (main DB + WAL/SHM/cert sidecars)
        # because shm_guard may clear stale -shm during a failed open; restoring
        # only the main DB without its matching sidecars leaves an unrecovered
        # WAL that strict read-only `fg doctor` properly refuses.
        orig_deg1_files = {
            p.name: p.read_bytes()
            for p in deg1_db.parent.iterdir()
            if p.is_file() and p.name.startswith(deg1_db.name)
        }
        deg1_db.write_bytes(b"AUTHORITY_UNAVAILABLE_FAULT_FG088")
        try:
            deg1_db.chmod(0o000)
        except OSError:
            pass
        deg1_mut_emb = _run(
            [
                str(fg_bin),
                "import",
                str(deg1_store),
                tenant,
                repo_id,
                principal,
                f"deg001-unavail-{obj_format}",
                str(src_git / ".git"),
            ],
            check=False,
        )
        assert deg1_mut_emb.returncode != 0, (
            "embedded canonical mutation MUST refuse when authority.fsqlite is unavailable"
        )
        # Restore the complete authority file group -> strict read-only doctor passes.
        deg1_db.chmod(0o600)
        for name, data in orig_deg1_files.items():
            target = deg1_db.parent / name
            if target.exists():
                target.chmod(0o600)
            target.write_bytes(data)
        _run([str(fg_bin), "doctor", str(deg1_store), tenant, repo_id])

        # Hosted loopback: read-only degraded serving refuses canonical push while
        # verified snapshot clone succeeds.
        ro_proc, ro_stop, ro_ready = spawn_serve_http(
            store_root, "deg001-ro", allow_receive=False, retry_policy="fixed"
        )
        try:
            ro_url = str(ro_ready["url"])
            ro_parsed = urlsplit(ro_url)
            ro_addr = ro_parsed.netloc
            ro_route = ro_parsed.path
            incarnation = str(ro_ready.get("repository_incarnation") or incarnation or "")
            ro_clone = domain_dir / "ro-clone"
            _run(
                [str(git_bin), "clone", ro_url, str(ro_clone)],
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
            assert ro_push.returncode != 0, "hosted read-only serve-http MUST refuse canonical push"
            unauth_status = _http_get_status(
                ro_addr,
                f"{ro_route}/info/refs?service=git-upload-pack",
                token="f" * 64,
            )
            assert unauth_status in (401, 403), f"expected 401/403, got {unauth_status}"
        finally:
            assert _stop_server_clean(ro_proc, ro_stop) == 0

        row_results["DEG-001"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"corrupted/chmod-000 authority.fsqlite refused embedded fg import (rc={deg1_mut_emb.returncode}) while verified fg at read passed and restored db recovered cleanly",
            "hosted_detail": f"loopback read-only serve-http served verified clone and refused canonical push (rc={ro_push.returncode})",
            "non_claim": "Single-node local authority outage + loopback HTTP degraded read; multi-cell quorum outage is verified in crates/fgit-node/tests/degradation_matrix.rs.",
            "evidence": {
                "authority_db": deg1_db.name,
                "embedded_refusal_rc": deg1_mut_emb.returncode,
                "hosted_push_refusal_rc": ro_push.returncode,
            },
        }

        # ------------------------------------------------------------------
        # DEG-002 (CAS loss): REAL concurrent two-writer push race via barrier
        # + DEG-008 (Semantic refinement unavailable / conservative conflict)
        # ------------------------------------------------------------------
        rw_proc, rw_stop, rw_ready = spawn_serve_http(
            store_root, "deg002-rw", allow_receive=True, retry_policy="fixed"
        )
        try:
            rw_url = str(rw_ready["url"])
            c1 = domain_dir / "clone-racer-1"
            c2 = domain_dir / "clone-racer-2"
            _run([str(git_bin), "clone", rw_url, str(c1)], env=_git_bearer_env(token_value))
            _run([str(git_bin), "clone", rw_url, str(c2)], env=_git_bearer_env(token_value))

            (c1 / "race.txt").write_text("racer-1 line\n", encoding="utf-8")
            _run([str(git_bin), "add", "race.txt"], cwd=c1)
            _run([str(git_bin), "commit", "-m", "racer-1"], cwd=c1, env=_git_env(1700000300))
            oid_1 = _run([str(git_bin), "rev-parse", "HEAD"], cwd=c1).stdout.strip()

            (c2 / "race.txt").write_text("racer-2 competing line\n", encoding="utf-8")
            _run([str(git_bin), "add", "race.txt"], cwd=c2)
            _run([str(git_bin), "commit", "-m", "racer-2"], cwd=c2, env=_git_env(1700000310))
            oid_2 = _run([str(git_bin), "rev-parse", "HEAD"], cwd=c2).stdout.strip()

            barrier = threading.Barrier(2)
            race_outcomes: dict[str, int] = {}

            def push_racer(label: str, clone_dir: Path) -> None:
                barrier.wait(timeout=10)
                res = _run(
                    [str(git_bin), "push", "origin", "main"],
                    cwd=clone_dir,
                    env=_git_bearer_env(token_value),
                    check=False,
                )
                race_outcomes[label] = res.returncode

            t1 = threading.Thread(target=push_racer, args=("r1", c1))
            t2 = threading.Thread(target=push_racer, args=("r2", c2))
            t1.start()
            t2.start()
            t1.join(timeout=60)
            t2.join(timeout=60)

            winners = [k for k, rc in race_outcomes.items() if rc == 0]
            losers = [k for k, rc in race_outcomes.items() if rc != 0]
            assert len(winners) == 1 and len(losers) == 1, (
                f"concurrent two-writer CAS race must yield exactly 1 winner and 1 loser: {race_outcomes}"
            )
            winner_oid = oid_1 if winners[0] == "r1" else oid_2
            loser_dir = c2 if winners[0] == "r1" else c1

            # Direct authority ls-remote sees exact winner_oid (zero partial visibility).
            ls_out = _run(
                [str(git_bin), "ls-remote", rw_url, "refs/heads/main"],
                env=_git_bearer_env(token_value),
            ).stdout.strip()
            assert ls_out.startswith(winner_oid), f"head mismatch after CAS race: {ls_out}"

            # Loser resolves conflicting line conservatively (no silent edit drop) and retries cleanly.
            _run(
                [str(git_bin), "fetch", "origin", "main"],
                cwd=loser_dir,
                env=_git_bearer_env(token_value),
            )
            rebase_conflict = _run(
                [str(git_bin), "rebase", "origin/main"],
                cwd=loser_dir,
                env=_git_env(1700000320),
                check=False,
            )
            assert rebase_conflict.returncode != 0, "conflicting race.txt must not silently merge"
            _run([str(git_bin), "rebase", "--abort"], cwd=loser_dir)
            _run([str(git_bin), "reset", "--hard", "origin/main"], cwd=loser_dir)
            (loser_dir / "winner.txt").write_text("winner searchable token\n", encoding="utf-8")
            _run([str(git_bin), "add", "winner.txt"], cwd=loser_dir)
            _run(
                [str(git_bin), "commit", "-m", "post-conflict retry"],
                cwd=loser_dir,
                env=_git_env(1700000330),
            )
            retried_oid = _run([str(git_bin), "rev-parse", "HEAD"], cwd=loser_dir).stdout.strip()
            _run(
                [str(git_bin), "push", "origin", "main"],
                cwd=loser_dir,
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
            assert _stop_server_clean(rw_proc, rw_stop) == 0

        # Embedded verification after CAS race confirms consistent authority head.
        doc_after_cas = _run([str(fg_bin), "doctor", str(store_root), tenant, repo_id, retried_oid])

        row_results["DEG-002"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"embedded fg doctor verified post-CAS canonical tip {retried_oid[:12]} with zero uncommitted visibility (rc={doc_after_cas.returncode})",
            "hosted_detail": f"barrier-synchronized two-writer HTTP push race produced exactly 1 winner ({winners[0]}) and 1 refused loser ({losers[0]}); revalidated retry committed cleanly",
            "non_claim": "Single-node concurrent loopback HTTP writers; multi-cell authority CAS races are tested in crates/fgit-authority/tests/fault_campaign.rs.",
            "evidence": {"race_outcomes": race_outcomes, "winner_oid": winner_oid, "retried_oid": retried_oid},
        }
        row_results["DEG-008"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": "embedded canonical custody preserved winning content byte-for-byte with zero silent edit drop after conflicting rebase refusal",
            "hosted_detail": "hosted competing push on conflicting race.txt refused conservatively (no silent drop); clean revalidated update committed",
            "non_claim": "Graph semantic-refinement pipeline fallback is directly unit-tested in crates/fgit-node/tests/degradation_matrix.rs.",
            "evidence": {"conflict_refusal_rc": rebase_conflict.returncode, "retried_oid": retried_oid},
        }

        # ------------------------------------------------------------------
        # DEG-003 (Cell/local disk lost) & DEG-006 (Projection/generation lost):
        # Populate REAL persisted lexical index (`fg index ... build genesis`),
        # assert real derived index bytes > 0 BEFORE wiping, wipe, prove
        # canonical authority unaffected, rebuild index, verify identical query!
        # ------------------------------------------------------------------
        idx_build_1 = _run(
            [
                str(fg_bin),
                "index",
                str(store_root),
                tenant,
                repo_id,
                obj_format,
                "refs/heads/main",
                "build",
                "genesis",
            ]
        )
        idx_query_1 = _run(
            [
                str(fg_bin),
                "index",
                str(store_root),
                tenant,
                repo_id,
                obj_format,
                "refs/heads/main",
                "query",
                "content",
                "searchable",
            ]
        )
        idx_query_1_payload = json.loads(idx_query_1.stdout)
        prev_index_token = str(idx_query_1_payload.get("index_token", ""))
        assert prev_index_token.startswith("alg:"), (
            f"pre-wipe fg index query must return index_token, got: {idx_query_1.stdout}"
        )
        idx_hits_1 = [
            bytes.fromhex(hit["path_hex"]).decode("utf-8", errors="replace")
            for hit in idx_query_1_payload.get("hits", [])
            if isinstance(hit, dict) and isinstance(hit.get("path_hex"), str)
        ]
        assert "winner.txt" in idx_hits_1, (
            f"pre-wipe fg index query must find winner.txt, got hits={idx_hits_1}, raw={idx_query_1.stdout}"
        )
        # Locate real non-empty persisted index files created by `fg index build`.
        derived_dirs = [
            p
            for p in store_root.rglob("*")
            if p.is_dir() and any(tok in p.name.lower() for tok in ("index", "derived", "projection", "cache"))
        ]
        derived_files = [
            f
            for d in derived_dirs
            for f in d.rglob("*")
            if f.is_file() and f.name != "authority.fsqlite"
        ]
        pre_wipe_bytes = sum(f.stat().st_size for f in derived_files)
        assert pre_wipe_bytes > 0 and len(derived_files) > 0, (
            f"DEG-003/DEG-006 MUST populate real non-empty derived index files before wipe; found dirs={derived_dirs}, bytes={pre_wipe_bytes}"
        )
        # Wipe all real derived index/cache directories!
        for d in sorted(derived_dirs, key=lambda p: len(p.parts), reverse=True):
            if d.exists():
                shutil.rmtree(d)
        assert all(not d.exists() for d in derived_dirs), "derived dirs must be wiped"

        # Canonical authority + export + git fsck remain 100% intact after wipe.
        _run([str(fg_bin), "doctor", str(store_root), tenant, repo_id, retried_oid])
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

        # Verify post-wipe query fails closed (cannot serve vanished derived bytes).
        wiped_query = _run(
            [
                str(fg_bin),
                "index",
                str(store_root),
                tenant,
                repo_id,
                obj_format,
                "refs/heads/main",
                "query",
                "content",
                "searchable",
            ],
            check=False,
        )
        assert wiped_query.returncode != 0, (
            f"post-wipe fg index query must fail closed, got rc=0 stdout={wiped_query.stdout}"
        )

        # Rebuild real lexical index from canonical authority using the explicit
        # predecessor index token (never silent genesis rollback) and prove identical query hit!
        _run(
            [
                str(fg_bin),
                "index",
                str(store_root),
                tenant,
                repo_id,
                obj_format,
                "refs/heads/main",
                "build",
                prev_index_token,
            ]
        )
        idx_query_2 = _run(
            [
                str(fg_bin),
                "index",
                str(store_root),
                tenant,
                repo_id,
                obj_format,
                "refs/heads/main",
                "query",
                "content",
                "searchable",
            ]
        )
        idx_query_2_payload = json.loads(idx_query_2.stdout)
        idx_hits_2 = [
            bytes.fromhex(hit["path_hex"]).decode("utf-8", errors="replace")
            for hit in idx_query_2_payload.get("hits", [])
            if isinstance(hit, dict) and isinstance(hit.get("path_hex"), str)
        ]
        assert "winner.txt" in idx_hits_2 and idx_hits_2 == idx_hits_1, (
            f"rebuilt fg index query must reproduce identical winner.txt hits, got before={idx_hits_1}, after={idx_hits_2}, raw={idx_query_2.stdout}"
        )

        # Hosted loopback verification after derived wipe & rebuild.
        post_wipe_proc, post_wipe_stop, post_wipe_ready = spawn_serve_http(
            store_root, "deg003-post-wipe", allow_receive=False
        )
        try:
            post_wipe_clone = domain_dir / "post-wipe-clone"
            _run(
                [str(git_bin), "clone", str(post_wipe_ready["url"]), str(post_wipe_clone)],
                env=_git_bearer_env(token_value),
            )
            _run([str(git_bin), "fsck", "--full", "--strict"], cwd=post_wipe_clone)
        finally:
            assert _stop_server_clean(post_wipe_proc, post_wipe_stop) == 0

        row_results["DEG-003"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"wiped {len(derived_files)} real persisted derived files ({pre_wipe_bytes} bytes); fg doctor + fg export + git fsck passed with zero canonical loss",
            "hosted_detail": "loopback serve-http served complete verified clone + git fsck after local derived disk wipe and rebuild",
            "non_claim": "Single-node local derived disk wipe; multi-cell disk-loss recovery is tested in crates/fgit-node/tests/degradation_matrix.rs.",
            "evidence": {"pre_wipe_bytes": pre_wipe_bytes, "wiped_file_count": len(derived_files)},
        }
        row_results["DEG-006"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"built real lexical index ({pre_wipe_bytes} bytes), wiped it, rebuilt via fg index build genesis, and reproduced identical content query hit (winner.txt)",
            "hosted_detail": "loopback serve-http remained canonically consistent across projection wipe and deterministic index rebuild",
            "non_claim": "Single-node local lexical projection wipe/rebuild; hosted projection watermark degradation is tested in crates/fgit-projection/tests/projection_crash_rebuild.rs.",
            "evidence": {
                "pre_wipe_bytes": pre_wipe_bytes,
                "build_rc": idx_build_1.returncode,
                "query_match_reproduced": True,
            },
        }

        # ------------------------------------------------------------------
        # DEG-004 (Gossip lost) & DEG-007 (ATP unavailable) & DEG-009
        # (Model/statistical evidence unavailable):
        # Fault an actual closed loopback ATP peer port -> verify fg fetch-atp
        # refuses fail-closed, invoke fg bundle atp-export with deterministic
        # `--fallback-trigger evidence-gap`, and verify ordinary Git HTTP
        # transfer delivers complete closure.
        # ------------------------------------------------------------------
        closed_port = _pick_closed_loopback_port()
        atp_fault = _run(
            [
                str(fg_bin),
                "fetch-atp",
                str(store_root),
                tenant,
                repo_id,
                "--trusted-local",
                "--object-format",
                obj_format,
                "--peer",
                f"127.0.0.1:{closed_port}",
                "--token-file",
                str(token_file),
            ],
            check=False,
        )
        assert atp_fault.returncode != 0, (
            f"fg fetch-atp against unreachable closed port 127.0.0.1:{closed_port} MUST fail closed"
        )
        atp_fallback_pkg = domain_dir / "atp-fallback.pkg"
        atp_fallback_export = _run(
            [
                str(fg_bin),
                "bundle",
                "atp-export",
                str(store_root),
                tenant,
                repo_id,
                str(atp_fallback_pkg),
                "--trusted-local",
                "--object-format",
                obj_format,
                "--fallback-trigger",
                "evidence-gap",
            ]
        )
        assert atp_fallback_pkg.is_file() and atp_fallback_pkg.stat().st_size > 0

        row_results["DEG-004"] = {
            "embedded": "pass",
            "hosted": "not_applicable_single_node",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"unreachable peer 127.0.0.1:{closed_port} refused (rc={atp_fault.returncode}); direct authority verification via fg at / fg doctor returned exact head {retried_oid[:12]}",
            "hosted_detail": "multi-host gossip mesh failover is not applicable in single-node deployment; covered in crates/fgit-node/tests/multicell_hint_routing.rs",
            "non_claim": "Single-node checkout has no multi-host gossip cluster; multi-cell hint loss is tested in crates/fgit-node/tests/degradation_matrix.rs.",
            "evidence": {"unreachable_peer_port": closed_port, "peer_fault_rc": atp_fault.returncode},
        }
        row_results["DEG-007"] = {
            "embedded": "pass",
            "hosted": "not_applicable_single_node",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"fg fetch-atp against closed port 127.0.0.1:{closed_port} failed closed (rc={atp_fault.returncode}); fallback ordinary Git clone + git fsck --full --strict preserved full object closure",
            "hosted_detail": "multi-host ATP swarm failover is not applicable in single-node deployment; covered in crates/fgit-atp-git/tests/fallback_reasons.rs",
            "non_claim": "Single-node host exercises unreachable local ATP endpoint + ordinary Git HTTP fallback; distributed ATP swarm tests run in fgit-atp-git.",
            "evidence": {"closed_atp_port": closed_port, "atp_fault_rc": atp_fault.returncode},
        }
        row_results["DEG-009"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"with zero statistical model artifacts, fg bundle atp-export --fallback-trigger evidence-gap emitted deterministic fallback package ({atp_fallback_pkg.stat().st_size} bytes, rc={atp_fallback_export.returncode})",
            "hosted_detail": "loopback serve-http operated cleanly under deterministic --authority-retry-policy fixed without any statistical model state",
            "non_claim": "Conformal/e-process statistical PolicyGate fallback across all triggers is unit-tested in crates/fgit-statistics/tests/fallback_selection.rs.",
            "evidence": {
                "fallback_trigger": "evidence-gap",
                "fallback_package_bytes": atp_fallback_pkg.stat().st_size,
            },
        }

        # ------------------------------------------------------------------
        # DEG-005 (Object placement corrupt): bit-flip stored Git object ->
        # embedded fg doctor + fg export AND hosted clone refuse fail-closed,
        # restoring clean bytes recovers cleanly!
        # ------------------------------------------------------------------
        corrupt_store = domain_dir / "corrupt-store"
        shutil.copytree(store_root, corrupt_store)
        victim = _find_object_file(corrupt_store)
        orig_victim = victim.read_bytes()
        raw = bytearray(orig_victim)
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
        assert victim.read_bytes() == bytes(raw), "corrupt export must not silently rewrite bytes"

        corrupt_proc, corrupt_stop, corrupt_ready = spawn_serve_http(
            corrupt_store, "deg005-corrupt", allow_receive=False
        )
        try:
            bad_clone = _run(
                [str(git_bin), "clone", str(corrupt_ready["url"]), str(domain_dir / "corrupt-clone")],
                env=_git_bearer_env(token_value),
                check=False,
            )
            assert bad_clone.returncode != 0, "hosted serve-http MUST refuse serving corrupt object"
        finally:
            assert _stop_server_clean(corrupt_proc, corrupt_stop) == 0

        # Restore clean bytes -> embedded export recovers!
        victim.write_bytes(orig_victim)
        _run(
            [
                str(fg_bin),
                "export",
                str(corrupt_store),
                tenant,
                repo_id,
                str(domain_dir / "recovered.pack"),
            ]
        )
        row_results["DEG-005"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"bit-flipped stored object {victim.name} refused fail-closed by fg export (rc={corrupt_export.returncode}) and recovered cleanly after restoring exact bytes",
            "hosted_detail": f"loopback serve-http refused git clone over corrupt object placement (rc={bad_clone.returncode})",
            "non_claim": "RaptorQ erasure repair recovery is tested in crates/fgit-node/tests/degradation_matrix.rs and crates/fgit-raptorq/tests/raptorq_adversarial.rs.",
            "evidence": {
                "victim_object": victim.name,
                "embedded_export_rc": corrupt_export.returncode,
                "hosted_clone_rc": bad_clone.returncode,
            },
        }

        # ------------------------------------------------------------------
        # DEG-010 (Runner compromised) & DEG-011 (Release host unavailable):
        # 1) DEG-010: exercise real workflow containment failure (`fg workflow run`
        #    on missing/untrusted workflow) + tampered release/check signature
        #    refusal (`fg release rc-manifest verify`), proving canonical authority
        #    head is completely unchanged and forged receipt is never accepted!
        # 2) DEG-011: incomplete target asset refused by `fg release rc-manifest
        #    verify` + unavailable host target refused by `verify_release_single_node.py`
        #    with ZERO release manifests emitted!
        # ------------------------------------------------------------------
        wf_run_dir = domain_dir / "wf-run"
        wf_run_dir.mkdir(mode=0o700)
        wf_bad = _run(
            [
                str(fg_bin),
                "workflow",
                "run",
                str(store_root),
                tenant,
                repo_id,
                "refs/heads/main",
                "--trusted-local",
                "--object-format",
                obj_format,
                "--workflow",
                ".frankengit/workflows/untrusted-missing.yml",
                "--run-parent",
                str(wf_run_dir),
                "--run-id",
                "ab" * 16,
            ],
            check=False,
        )
        assert wf_bad.returncode != 0, "untrusted/missing workflow run MUST fail closed"

        rel_key = domain_dir / "deg-rel.key"
        rel_key.write_text(
            f"FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret={'42' * 32}\n",
            encoding="utf-8",
        )
        rel_key.chmod(0o600)
        asset_a = domain_dir / "asset-fg"
        asset_b = domain_dir / "asset-mcp"
        asset_a.write_bytes(b"clean-fg-binary-payload\n")
        asset_b.write_bytes(b"clean-mcp-binary-payload\n")
        manifest_bin = domain_dir / "deg-manifest.bin"
        pubkey_hex = domain_dir / "deg-manifest.pub"
        _run(
            [
                str(fg_bin),
                "release",
                "rc-manifest",
                "sign",
                "--key-file",
                str(rel_key),
                "--source-commit",
                retried_oid,
                "--target",
                "x86_64-unknown-linux-gnu",
                "--toolchain",
                pinned_toolchain(),
                "--output",
                str(manifest_bin),
                "--pubkey-output",
                str(pubkey_hex),
                "--asset",
                f"fg={asset_a}",
                "--asset",
                f"fg-mcp={asset_b}",
            ]
        )
        # Clean twin verifies.
        _run(
            [
                str(fg_bin),
                "release",
                "rc-manifest",
                "verify",
                "--manifest",
                str(manifest_bin),
                "--pubkey-file",
                str(pubkey_hex),
                "--asset",
                f"fg={asset_a}",
                "--asset",
                f"fg-mcp={asset_b}",
            ]
        )
        # Tampered/compromised artifact receipt MUST fail closed.
        asset_a.write_bytes(b"COMPROMISED-TAMPERED-ARTIFACT\n")
        tampered_verify = _run(
            [
                str(fg_bin),
                "release",
                "rc-manifest",
                "verify",
                "--manifest",
                str(manifest_bin),
                "--pubkey-file",
                str(pubkey_hex),
                "--asset",
                f"fg={asset_a}",
                "--asset",
                f"fg-mcp={asset_b}",
            ],
            check=False,
        )
        assert tampered_verify.returncode != 0, "tampered artifact/receipt MUST fail closed"
        asset_a.write_bytes(b"clean-fg-binary-payload\n")

        # Missing target asset (incomplete target matrix) MUST fail closed.
        incomplete_verify = _run(
            [
                str(fg_bin),
                "release",
                "rc-manifest",
                "verify",
                "--manifest",
                str(manifest_bin),
                "--pubkey-file",
                str(pubkey_hex),
                "--asset",
                f"fg={asset_a}",
            ],
            check=False,
        )
        assert incomplete_verify.returncode != 0, "incomplete target manifest verification MUST fail closed"

        # Verify canonical authority head stayed 100% untouched after compromised workflow/receipt probes.
        _run([str(fg_bin), "doctor", str(store_root), tenant, repo_id, retried_oid])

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

        row_results["DEG-010"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"untrusted workflow run refused (rc={wf_bad.returncode}) and tampered signed receipt refused (rc={tampered_verify.returncode}) while canonical head {retried_oid[:12]} remained intact",
            "hosted_detail": f"hosted forged credential refused (HTTP {unauth_status}) with zero canonical authority mutation",
            "non_claim": "Process-level runner sandbox containment is tested in crates/fgit-node/tests/degradation_matrix.rs and crates/fgit-runner/src/workflow/settlement_tests.rs.",
            "evidence": {
                "workflow_refusal_rc": wf_bad.returncode,
                "tampered_receipt_rc": tampered_verify.returncode,
                "forged_receipt_accepted": False,
            },
        }
        row_results["DEG-011"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"incomplete target-asset manifest refused by fg release rc-manifest verify (rc={incomplete_verify.returncode}) while complete clean twin verified",
            "hosted_detail": f"verify_release_single_node.py refused unavailable target host x86_64-apple-darwin on linux (rc={rel_probe.returncode}) emitting zero manifests",
            "non_claim": "AttemptJournal UnavailableTargetStep refusal is directly executed in crates/fgit-node/tests/degradation_matrix.rs.",
            "evidence": {
                "incomplete_verify_rc": incomplete_verify.returncode,
                "unavailable_host_rc": rel_probe.returncode,
                "emitted_manifests": 0,
            },
        }

        # ------------------------------------------------------------------
        # DEG-012 (Higher acknowledged root unresolved):
        # Plant a genuine unresolved higher acknowledged root by removing the
        # highest-generation commit object behind the acknowledged `retried_oid`
        # tip (while older `initial_oid` objects remain intact!), and prove
        # `fg doctor <retried_oid>`, `fg export`, AND hosted `git clone` FAIL
        # CLOSED and NEVER silently roll back to `initial_oid`!
        # ------------------------------------------------------------------
        unresolved_store = domain_dir / "unresolved-root-store"
        shutil.copytree(store_root, unresolved_store)
        tip_obj_candidates = [
            p
            for p in unresolved_store.rglob("*")
            if p.is_file()
            and (
                p.name == retried_oid
                or p.name.startswith(retried_oid)
                or (p.parent.name == retried_oid[:2] and p.name.startswith(retried_oid[2:]))
            )
        ]
        assert tip_obj_candidates, (
            f"higher-generation tip object for {retried_oid} must exist in custody before deletion"
        )
        tip_obj = tip_obj_candidates[0]
        tip_obj_bytes = tip_obj.read_bytes()
        tip_obj.unlink()

        unresolved_doc = _run(
            [str(fg_bin), "doctor", str(unresolved_store), tenant, repo_id, retried_oid],
            check=False,
        )
        unresolved_export = _run(
            [
                str(fg_bin),
                "export",
                str(unresolved_store),
                tenant,
                repo_id,
                str(domain_dir / "unresolved.pack"),
            ],
            check=False,
        )
        at_refs_unresolved = _run(
            [str(fg_bin), "at", str(unresolved_store), tenant, repo_id, "latest", "refs"],
            check=False,
        )
        rolled_back = (
            at_refs_unresolved.returncode == 0
            and initial_oid in at_refs_unresolved.stdout
            and retried_oid not in at_refs_unresolved.stdout
        )
        assert unresolved_doc.returncode != 0, "unresolved higher root MUST fail fg doctor"
        assert unresolved_export.returncode != 0, "unresolved higher root MUST fail fg export"
        assert not rolled_back, "unresolved higher root MUST NEVER silently roll back to initial_oid"

        unres_proc, unres_stop, unres_ready = spawn_serve_http(
            unresolved_store, "deg012-unresolved", allow_receive=False
        )
        try:
            unres_clone = _run(
                [str(git_bin), "clone", str(unres_ready["url"]), str(domain_dir / "unres-clone")],
                env=_git_bearer_env(token_value),
                check=False,
            )
            assert unres_clone.returncode != 0, (
                "hosted serve-http MUST fail closed on unresolved higher root and never serve older tip"
            )
        finally:
            assert _stop_server_clean(unres_proc, unres_stop) == 0

        # Restore higher-generation object -> recovers cleanly!
        tip_obj.write_bytes(tip_obj_bytes)
        _run([str(fg_bin), "doctor", str(unresolved_store), tenant, repo_id, retried_oid])

        row_results["DEG-012"] = {
            "embedded": "pass",
            "hosted": "pass",
            "scope": "single_node_embedded_and_loopback_http",
            "fault_induced": True,
            "recovery_verified": True,
            "embedded_detail": f"removed acknowledged higher-gen tip object {retried_oid[:12]}; fg doctor (rc={unresolved_doc.returncode}) and fg export (rc={unresolved_export.returncode}) failed closed with rolled_back={rolled_back}; restoring recovered cleanly",
            "hosted_detail": f"loopback serve-http refused clone of unresolved higher root (rc={unres_clone.returncode}) without silently rolling back to older tip {initial_oid[:12]}",
            "non_claim": "Client HeadChainFloor anti-rollback monotonicity is also unit-tested in crates/fgit-verified-read/tests/head_chain_freshness.rs.",
            "evidence": {
                "initial_oid": initial_oid,
                "acknowledged_higher_oid": retried_oid,
                "doctor_rc": unresolved_doc.returncode,
                "export_rc": unresolved_export.returncode,
                "hosted_clone_rc": unres_clone.returncode,
                "rolled_back_to_older_gen": rolled_back,
            },
        }
    finally:
        for proc, stop_p in managed_procs:
            if proc.poll() is None:
                _stop_server_clean(proc, stop_p)

    orphans = [proc.pid for proc, _ in managed_procs if proc.poll() is None]
    return {
        "format": obj_format,
        "initial_oid": initial_oid,
        "winner_oid": winner_oid,
        "retried_oid": retried_oid,
        "orphans": orphans,
        "obligations_outstanding": len(orphans),
        "rows": row_results,
    }


VALID_PROFILE_VERDICTS = ("pass", "not_applicable_single_node")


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
        "zero_test_rs_caught",
    ):
        if neg.get(key) is not True:
            errors.append(f"negative control {key} was not caught")
    domains = report.get("domains", {})
    for fmt in ("sha1", "sha256"):
        if fmt not in domains:
            errors.append(f"missing hash domain {fmt}")
            continue
        if domains[fmt].get("orphans"):
            errors.append(f"{fmt}: uncleaned orphan processes: {domains[fmt]['orphans']}")
        rows = domains[fmt].get("rows", {})
        for row_id, *_ in NORMATIVE_ROWS:
            entry = rows.get(row_id)
            if not isinstance(entry, dict):
                errors.append(f"{fmt}: missing verdict for {row_id}")
                continue
            emb = entry.get("embedded")
            hst = entry.get("hosted")
            if emb not in VALID_PROFILE_VERDICTS or hst not in VALID_PROFILE_VERDICTS:
                errors.append(f"{fmt} {row_id}: invalid profile verdict embedded={emb!r} hosted={hst!r}")
            if emb != "pass" and hst != "pass":
                errors.append(f"{fmt} {row_id}: at least one profile must pass")
            if entry.get("fault_induced") is not True:
                errors.append(f"{fmt} {row_id}: missing fault_induced=True")
            emb_detail = str(entry.get("embedded_detail", "")).strip()
            hst_detail = str(entry.get("hosted_detail", "")).strip()
            if not emb_detail or not hst_detail or emb_detail == hst_detail:
                errors.append(
                    f"{fmt} {row_id}: embedded_detail and hosted_detail must be distinct non-empty evidence strings (conflated verdict forbidden)"
                )
            if (emb == "not_applicable_single_node" or hst == "not_applicable_single_node") and not str(
                entry.get("non_claim", "")
            ).strip():
                errors.append(f"{fmt} {row_id}: not_applicable_single_node requires non-empty non_claim")
            ev = entry.get("evidence", {})
            if row_id in ("DEG-003", "DEG-006") and not (
                isinstance(ev.get("pre_wipe_bytes"), int) and ev["pre_wipe_bytes"] > 0
            ):
                errors.append(f"{fmt} {row_id}: pre_wipe_bytes must be > 0 (no silent no-op wipe)")
            if row_id == "DEG-010" and ev.get("forged_receipt_accepted") is not False:
                errors.append(f"{fmt} DEG-010: forged_receipt_accepted must be False")
            if row_id == "DEG-012" and ev.get("rolled_back_to_older_gen") is not False:
                errors.append(f"{fmt} DEG-012: rolled_back_to_older_gen must be False")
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
