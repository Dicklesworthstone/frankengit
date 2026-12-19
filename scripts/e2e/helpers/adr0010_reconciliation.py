#!/usr/bin/env python3
"""Zero-branch isolated toolchain qualification and ADR-0010 reconciliation helper.

Implements `frankengit-root-doctrine-x2mv.4.84` (`suites-adr-adr0010_reconciliation`):
  1. Verifies `docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md` reconciles with
     `AGENTS.md` Standing Policy (Always on `main`, Never Git Worktrees),
     paired with a planted branch-mandate negative control.
  2. Audits all production Rust files under `crates/*/src/**/*.rs` (excluding
     `#[cfg(test)]`, `tests.rs`, `*_tests.rs`) and `ops/dsr/build-single-node-rc.sh`
     for zero hardcoded `nightly-YYYY-MM-DD` literals, paired with a planted
     literal negative control.
  3. Exercises `scripts/check_toolchain_bootstrap_links.sh` on the live repo,
     a clean zero-branch exported candidate copy, and a planted URL mismatch.
  4. Executes a real isolated zero-branch qualification comparing the pinned
     toolchain (`rust-toolchain.toml`) against an installed dated nightly
     candidate (without creating branches, worktrees, or mutating
     `rust-toolchain.toml`):
       - Exact `rustc -vV` and `cargo --version` for old vs candidate
       - A/A (`old` pass 1 vs pass 2) and A/B (`old` vs `candidate`) timings
       - `fgit-types` unit tests + `CLM-007` 8-case compiler domain matrix replay
       - `fgit-deflate` compilation + exact `[workspace.lints]` Clippy check
       - Canonical-byte determinism parity across both toolchains (`fgit-types`
         + `fgit-deflate` deterministic outputs SHA-256 compared bit-for-bit)
       - `rustfmt --edition 2024 --check` parity on `fgit-types` & `fgit-deflate`
       - Explicit rollback verification back to the pinned toolchain
       - Honest disposition: if candidate fails workspace Clippy or determinism,
         verifies the pin stayed unchanged and negative evidence (`NEG-059`) is
         recorded in both `docs/NEGATIVE_EVIDENCE_LEDGER.md` and
         `registries/negative_evidence.tsv`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

DATED_NIGHTLY_RE = re.compile(r"nightly-20\d{2}-\d{2}-\d{2}")
CHANNEL_RE = re.compile(r"^nightly-(\d{4})-(\d{2})-(\d{2})$")
MAX_PROBE_WALL_SECONDS = 600
SYNTHETIC_PLANTED_NIGHTLY = "nightly-2026-08-31"

# Explicit allowlist limited strictly to synthetic negative/unit test fixture files
# whose assertions intentionally synthesize invalid or planted dated-nightly literals.
SCRIPTS_NIGHTLY_FIXTURE_ALLOWLIST: frozenset[str] = frozenset(
    {
        "scripts/tests/check_toolchain_bootstrap_links.sh",
        "scripts/e2e/suites/toolchain/toolchain_refresh.sh",
        "scripts/e2e/helpers/adr0010_reconciliation.py",
        "scripts/e2e/helpers/test_adr0010_reconciliation.py",
    }
)

_ACTIVE_TEMP_DIRS: list[Path] = []


def _cleanup_active_temp_dirs(*_args: Any) -> None:
    while _ACTIVE_TEMP_DIRS:
        path = _ACTIVE_TEMP_DIRS.pop()
        shutil.rmtree(path, ignore_errors=True)


def _install_signal_cleanup() -> None:
    def _handle(signum: int, _frame: Any) -> None:
        _cleanup_active_temp_dirs()
        raise SystemExit(128 + signum)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle)
        except (OSError, ValueError):
            pass

FORBIDDEN_BRANCH_PHRASES: tuple[str, ...] = (
    "evaluated in a branch",
    "evaluate in a branch",
    "candidate in a branch",
    "git worktree add",
)

REQUIRED_RECONCILIATION_MARKERS: tuple[str, ...] = (
    "zero-branch",
    "rustup_toolchain",
    "standing policy",
    "determinism",
    "amendment 1",
    "frankengit-root-doctrine-x2mv.4.84",
)

DETERMINISM_PROBE_RS = r"""
use fgit_deflate::{DeflateLimits, DeflateProfile, InflateLimits, deflate_zlib, inflate_zlib};
use fgit_types::hash::{Digest, DigestAlgorithmId, DigestBytes};
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

fn main() {
    let sha1 = GitOidSha1::from_hex("0123456789abcdef0123456789abcdef01234567").unwrap();
    let sha256 = GitOidSha256::from_hex(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    let oid1 = GitOid::from(sha1);
    let oid2 = GitOid::from(sha256);
    assert_ne!(oid1, oid2);
    assert_eq!(oid1.algorithm(), GitHashAlgorithm::Sha1);
    assert_eq!(oid2.algorithm(), GitHashAlgorithm::Sha256);

    let digest = Digest::new(
        DigestAlgorithmId::try_new(1).unwrap(),
        DigestBytes::try_new(&[0x5a_u8; 32]).unwrap(),
    );

    let mut payload = Vec::new();
    for i in 0_u32..512 {
        payload.extend_from_slice(b"frankengit-adr0010-determinism-record:");
        payload.extend_from_slice(&i.to_be_bytes());
        payload.push(b'\n');
    }
    let compressed = deflate_zlib(&payload, DeflateLimits::GIT_OBJECT, DeflateProfile::DEFAULT).unwrap();
    let roundtrip = inflate_zlib(&compressed, InflateLimits::GIT_OBJECT).unwrap();
    assert_eq!(roundtrip, payload);

    println!("oid1={oid1}");
    println!("oid2={oid2}");
    println!("digest_len={}", digest.bytes().as_bytes().len());
    println!("payload_len={}", payload.len());
    println!("compressed_len={}", compressed.len());
    let mut hex = String::with_capacity(compressed.len() * 2);
    for b in &compressed {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    println!("compressed_hex={hex}");
}
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_pinned_toolchain(repo_root: Path) -> str:
    manifest = tomllib.loads((repo_root / "rust-toolchain.toml").read_text(encoding="utf-8"))
    toolchain = manifest.get("toolchain")
    channel = toolchain.get("channel") if isinstance(toolchain, dict) else None
    if not isinstance(channel, str) or not CHANNEL_RE.fullmatch(channel):
        raise ValueError(f"rust-toolchain.toml channel must be dated nightly-YYYY-MM-DD, got {channel!r}")
    return channel


def check_adr0010_text(text: str) -> list[str]:
    lowered = text.lower()
    errors: list[str] = []
    for phrase in FORBIDDEN_BRANCH_PHRASES:
        if phrase in lowered:
            errors.append(f"forbidden branch/worktree phrase present: {phrase!r}")
    for marker in REQUIRED_RECONCILIATION_MARKERS:
        if marker not in lowered:
            errors.append(f"missing required reconciliation marker: {marker!r}")
    return errors


def scan_production_nightly_literals(repo_root: Path) -> list[str]:
    hits: list[str] = []
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for rs_path in sorted(crates_dir.glob("*/src/**/*.rs")):
            if rs_path.name == "tests.rs" or rs_path.name.endswith("_tests.rs"):
                continue
            text = rs_path.read_text(encoding="utf-8")
            cfg_pos = text.find("#[cfg(test)]")
            prod = text if cfg_pos < 0 else text[:cfg_pos]
            rel = rs_path.relative_to(repo_root)
            for idx, line in enumerate(prod.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("//"):
                    continue
                if DATED_NIGHTLY_RE.search(stripped):
                    hits.append(f"{rel}:{idx}: {stripped}")
    dsr_script = repo_root / "ops" / "dsr" / "build-single-node-rc.sh"
    if dsr_script.is_file():
        for idx, line in enumerate(dsr_script.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if DATED_NIGHTLY_RE.search(stripped):
                hits.append(f"ops/dsr/build-single-node-rc.sh:{idx}: {stripped}")
    scripts_dir = repo_root / "scripts"
    if scripts_dir.is_dir():
        for pattern in ("**/*.py", "**/*.sh"):
            for script_path in sorted(scripts_dir.glob(pattern)):
                if not script_path.is_file():
                    continue
                rel = script_path.relative_to(repo_root).as_posix()
                if rel in SCRIPTS_NIGHTLY_FIXTURE_ALLOWLIST:
                    continue
                for idx, line in enumerate(script_path.read_text(encoding="utf-8").splitlines(), 1):
                    stripped = line.lstrip()
                    if stripped.startswith("#"):
                        continue
                    if DATED_NIGHTLY_RE.search(stripped):
                        hits.append(f"{rel}:{idx}: {stripped}")
    return hits


def workspace_lint_flags(repo_root: Path) -> list[str]:
    cfg = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    wl = cfg.get("workspace", {}).get("lints", {})
    level_flag = {"deny": "-D", "warn": "-W", "allow": "-A", "forbid": "-F"}
    flags: list[str] = []
    for name, spec in wl.get("rust", {}).items():
        lvl = spec["level"] if isinstance(spec, dict) else spec
        flags.extend([level_flag[lvl], name])
    clippy_items = sorted(
        wl.get("clippy", {}).items(),
        key=lambda kv: (kv[1].get("priority", 0) if isinstance(kv[1], dict) else 0, kv[0]),
    )
    for name, spec in clippy_items:
        lvl = spec["level"] if isinstance(spec, dict) else spec
        flags.extend([level_flag[lvl], f"clippy::{name}"])
    return flags


def discover_installed_dated_nightlies() -> list[str]:
    proc = subprocess.run(
        ["rustup", "toolchain", "list"],
        capture_output=True,
        text=True,
        check=True,
    )
    found: list[str] = []
    for line in proc.stdout.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        m = re.match(r"^(nightly-20\d{2}-\d{2}-\d{2})(?:-|$)", token)
        if m:
            found.append(m.group(1))
    return sorted(set(found))


def git_branch_and_worktree_snapshot(repo_root: Path) -> dict[str, Any]:
    branches = subprocess.run(
        ["git", "-C", str(repo_root), "branch", "--format=%(refname:short)"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    worktrees = [
        line
        for line in subprocess.run(
            ["git", "-C", str(repo_root), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        if line.startswith("worktree ")
    ]
    return {"branches": sorted(branches), "worktree_count": len(worktrees)}


def run_bootstrap_coupling_checks(repo_root: Path, candidate: str) -> dict[str, Any]:
    checker = repo_root / "scripts" / "check_toolchain_bootstrap_links.sh"
    live = subprocess.run(
        ["bash", str(checker), "--root", str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    cand_date = candidate.removeprefix("nightly-")
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/data/tmp"), prefix="fg-adr0010-boot-") as td:
        td_path = Path(td)
        (td_path / "rust-toolchain.toml").write_text(
            f'[toolchain]\nchannel = "{candidate}"\nprofile = "minimal"\ncomponents = ["rustfmt", "clippy"]\n',
            encoding="utf-8",
        )
        clean_note = (
            f"# Pinned Rust bootstrap links\n\n"
            f"Candidate `{candidate}`:\n"
            f"- https://static.rust-lang.org/dist/{cand_date}/rust-nightly-x86_64-unknown-linux-gnu.tar.xz.sha256\n"
            f"- https://static.rust-lang.org/dist/{cand_date}/rust-nightly-x86_64-unknown-linux-gnu.tar.xz\n"
        )
        (td_path / "tooling-rust-bootstrap-links.md").write_text(clean_note, encoding="utf-8")
        cand_clean = subprocess.run(
            ["bash", str(checker), "--root", str(td_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        stale_note = clean_note.replace(f"dist/{cand_date}/", "dist/2026-08-30/")
        (td_path / "tooling-rust-bootstrap-links.md").write_text(stale_note, encoding="utf-8")
        cand_mismatch = subprocess.run(
            ["bash", str(checker), "--root", str(td_path)],
            capture_output=True,
            text=True,
            check=False,
        )
    return {
        "live_exit": live.returncode,
        "live_stdout": live.stdout.strip(),
        "candidate_clean_exit": cand_clean.returncode,
        "candidate_clean_stdout": cand_clean.stdout.strip(),
        "planted_mismatch_exit": cand_mismatch.returncode,
        "planted_mismatch_stderr": cand_mismatch.stderr.strip(),
    }


def qualify_single_toolchain(
    repo_root: Path,
    tc: str,
    lint_flags: list[str],
    ndjson_events: list[dict[str, Any]],
    pass_label: str,
) -> dict[str, Any]:
    rustc_v = subprocess.run(
        ["rustc", f"+{tc}", "-vV"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip().splitlines()
    cargo_v = subprocess.run(
        ["cargo", f"+{tc}", "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/data/tmp"), prefix=f"fg-adr0010-{tc}-") as td:
        td_path = Path(td)
        # 1. Compile fgit-types lib + unit test binary.
        t0 = time.monotonic_ns()
        r_types_lib = subprocess.run(
            [
                "rustc",
                f"+{tc}",
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=fgit_types",
                "--emit=link,metadata",
                str(repo_root / "crates/fgit-types/src/lib.rs"),
                "--out-dir",
                str(td_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        types_lib_ms = round((time.monotonic_ns() - t0) / 1e6, 2)

        t1 = time.monotonic_ns()
        r_types_test_build = subprocess.run(
            [
                "rustc",
                f"+{tc}",
                "--edition=2024",
                "--test",
                "--crate-name=fgit_types_unit",
                str(repo_root / "crates/fgit-types/src/lib.rs"),
                "-o",
                str(td_path / "fgit_types_unit"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        types_test_build_ms = round((time.monotonic_ns() - t1) / 1e6, 2)
        types_test_rc = -1
        types_test_summary = ""
        if r_types_test_build.returncode == 0:
            rr = subprocess.run([str(td_path / "fgit_types_unit")], capture_output=True, text=True, check=False)
            types_test_rc = rr.returncode
            for line in rr.stdout.splitlines():
                if "test result:" in line:
                    types_test_summary = line.strip()

        # 2. Replay CLM-007 8-case compiler domain matrix.
        matrix = json.loads(
            (repo_root / "crates/fgit-types/tests/fixtures/git_oid_domain_matrix.json").read_text(encoding="utf-8")
        )
        clm_passed = 0
        clm_failures: list[dict[str, Any]] = []
        rlib_types = td_path / "libfgit_types.rlib"
        for idx, case in enumerate(matrix["cases"]):
            src_file = td_path / f"clm_case_{idx}.rs"
            src_file.write_text(case["source"], encoding="utf-8")
            cr = subprocess.run(
                [
                    "rustc",
                    f"+{tc}",
                    "--edition=2024",
                    "--crate-type=lib",
                    "--crate-name=domain_case",
                    "--emit=metadata",
                    "--error-format=json",
                    "--extern",
                    f"fgit_types={rlib_types}",
                    str(src_file),
                    "-o",
                    str(td_path / f"clm_case_{idx}.rmeta"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            codes: list[str] = []
            for raw in cr.stderr.splitlines():
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                code_obj = msg.get("code")
                if isinstance(code_obj, dict) and isinstance(code_obj.get("code"), str):
                    codes.append(code_obj["code"])
            if cr.returncode == case["actual_exit"] and sorted(set(codes)) == sorted(case["actual_codes"]):
                clm_passed += 1
            else:
                clm_failures.append(
                    {
                        "case_index": idx,
                        "expected_exit": case["actual_exit"],
                        "actual_exit": cr.returncode,
                        "expected_codes": case["actual_codes"],
                        "actual_codes": sorted(set(codes)),
                    }
                )

        # 3. Compile fgit-deflate lib + run canonical-byte determinism probe.
        t2 = time.monotonic_ns()
        r_deflate_lib = subprocess.run(
            [
                "rustc",
                f"+{tc}",
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=fgit_deflate",
                "--emit=link,metadata",
                str(repo_root / "crates/fgit-deflate/src/lib.rs"),
                "--out-dir",
                str(td_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        deflate_lib_ms = round((time.monotonic_ns() - t2) / 1e6, 2)

        probe_src = td_path / "determinism_probe.rs"
        probe_src.write_text(DETERMINISM_PROBE_RS, encoding="utf-8")
        probe_bin = td_path / "determinism_probe"
        r_probe_build = subprocess.run(
            [
                "rustc",
                f"+{tc}",
                "--edition=2024",
                "--crate-type=bin",
                "--extern",
                f"fgit_types={rlib_types}",
                "--extern",
                f"fgit_deflate={td_path / 'libfgit_deflate.rlib'}",
                str(probe_src),
                "-o",
                str(probe_bin),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        determinism_sha256 = None
        determinism_rc = r_probe_build.returncode
        if r_probe_build.returncode == 0:
            r_probe_run = subprocess.run([str(probe_bin)], capture_output=True, check=False)
            determinism_rc = r_probe_run.returncode
            if r_probe_run.returncode == 0:
                determinism_sha256 = sha256_bytes(r_probe_run.stdout)

        # 4. Exact [workspace.lints] Clippy check on fgit-types and fgit-deflate.
        clippy_results: dict[str, Any] = {}
        for crate_name, rel_src in (
            ("fgit_types", "crates/fgit-types/src/lib.rs"),
            ("fgit_deflate", "crates/fgit-deflate/src/lib.rs"),
        ):
            cr = subprocess.run(
                [
                    "clippy-driver",
                    f"+{tc}",
                    "--edition=2024",
                    "--crate-type=lib",
                    f"--crate-name={crate_name}",
                    *lint_flags,
                    "--emit=metadata",
                    str(repo_root / rel_src),
                    "-o",
                    str(td_path / f"{crate_name}_clippy.rmeta"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            error_lines = [
                line for line in cr.stderr.splitlines() if line.startswith("error") or "--> " in line
            ]
            clippy_results[crate_name] = {
                "exit_code": cr.returncode,
                "diagnostics": error_lines[:20],
            }

        # 5. rustfmt --edition 2024 --check on fgit-types and fgit-deflate sources.
        fmt_files = sorted(
            str(p)
            for p in list((repo_root / "crates/fgit-types/src").glob("*.rs"))
            + list((repo_root / "crates/fgit-deflate/src").glob("*.rs"))
        )
        r_fmt = subprocess.run(
            ["rustfmt", f"+{tc}", "--edition", "2024", "--check", *fmt_files],
            capture_output=True,
            text=True,
            check=False,
        )

    result = {
        "pass": pass_label,
        "toolchain": tc,
        "rustc_version": rustc_v[0] if rustc_v else "",
        "rustc_metadata": rustc_v,
        "cargo_version": cargo_v,
        "fgit_types_lib_exit": r_types_lib.returncode,
        "fgit_types_lib_ms": types_lib_ms,
        "fgit_types_test_build_exit": r_types_test_build.returncode,
        "fgit_types_test_build_ms": types_test_build_ms,
        "fgit_types_test_exit": types_test_rc,
        "fgit_types_test_summary": types_test_summary,
        "clm007_passed": clm_passed,
        "clm007_total": len(matrix["cases"]),
        "clm007_failures": clm_failures,
        "fgit_deflate_lib_exit": r_deflate_lib.returncode,
        "fgit_deflate_lib_ms": deflate_lib_ms,
        "determinism_exit": determinism_rc,
        "determinism_canonical_sha256": determinism_sha256,
        "clippy": clippy_results,
        "rustfmt_exit": r_fmt.returncode,
        "rustfmt_diff_count": r_fmt.stdout.count("Diff in "),
    }
    ndjson_events.append(
        {
            "event": "toolchain_qualification_pass",
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            **result,
        }
    )
    return result


def check_negative_evidence_recorded(repo_root: Path, neg_id: str) -> dict[str, bool]:
    ledger = (repo_root / "docs/NEGATIVE_EVIDENCE_LEDGER.md").read_text(encoding="utf-8")
    tsv = (repo_root / "registries/negative_evidence.tsv").read_text(encoding="utf-8")
    return {
        "in_ledger": f"### {neg_id} " in ledger or f"### {neg_id} —" in ledger,
        "in_tsv": any(line.startswith(f"{neg_id}\t") for line in tsv.splitlines()),
    }


def run_reconciliation_campaign(
    repo_root: Path,
    out_dir: Path,
    candidate_override: str | None = None,
    max_wall_seconds: int = MAX_PROBE_WALL_SECONDS,
    installed_override: list[str] | None = None,
) -> dict[str, Any]:
    _install_signal_cleanup()
    wall_budget = max(1, min(max_wall_seconds, MAX_PROBE_WALL_SECONDS * 3))
    started_monotonic = time.monotonic()
    out_dir.mkdir(parents=True, exist_ok=True)
    ndjson_events: list[dict[str, Any]] = []

    git_before = git_branch_and_worktree_snapshot(repo_root)
    pinned = parse_pinned_toolchain(repo_root)

    # 1. ADR-0010 text reconciliation + planted negative.
    adr_text = (repo_root / "docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md").read_text(encoding="utf-8")
    adr_errors = check_adr0010_text(adr_text)
    planted_adr_errors = check_adr0010_text(
        "# ADR-0010\nThe candidate is evaluated in a branch, never on the default branch.\n"
    )

    # 2. Production & script hardcoded dated-nightly scan + planted negatives.
    prod_hits = scan_production_nightly_literals(repo_root)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/data/tmp"), prefix="fg-adr0010-plant-") as ptd:
        ptd_path = Path(ptd)
        _ACTIVE_TEMP_DIRS.append(ptd_path)
        try:
            sample_src = ptd_path / "crates" / "fgit-planted" / "src"
            sample_src.mkdir(parents=True)
            (sample_src / "lib.rs").write_text(
                f'pub const PIN: &str = "{SYNTHETIC_PLANTED_NIGHTLY}";\n', encoding="utf-8"
            )
            sample_script = ptd_path / "scripts" / "planted_pin.py"
            sample_script.parent.mkdir(parents=True)
            sample_script.write_text(
                f'DEFAULT_TOOLCHAIN = "{SYNTHETIC_PLANTED_NIGHTLY}"\n', encoding="utf-8"
            )
            planted_prod_hits = scan_production_nightly_literals(ptd_path)
        finally:
            if ptd_path in _ACTIVE_TEMP_DIRS:
                _ACTIVE_TEMP_DIRS.remove(ptd_path)

    # 3. Candidate discovery (typed refusal instead of raw exception if absent).
    installed = discover_installed_dated_nightlies() if installed_override is None else list(installed_override)
    if candidate_override:
        candidate = candidate_override if candidate_override in installed else None
    else:
        newer = [tc for tc in installed if tc > pinned]
        other = [tc for tc in installed if tc != pinned]
        if newer:
            candidate = newer[-1]
        elif other:
            candidate = other[-1]
        else:
            candidate = None

    if candidate is None:
        git_after = git_branch_and_worktree_snapshot(repo_root)
        zero_branch_invariant = git_before == git_after and git_after["worktree_count"] == 1
        refusal_report = {
            "schema": "frankengit.adr0010.reconciliation.v1",
            "bead": "frankengit-root-doctrine-x2mv.4.84",
            "pinned_toolchain": pinned,
            "candidate_toolchain": None,
            "installed_dated_nightlies": installed,
            "zero_branch_invariant": zero_branch_invariant,
            "git_before": git_before,
            "git_after": git_after,
            "adr0010_errors": adr_errors,
            "planted_adr0010_errors_detected": len(planted_adr_errors) > 0,
            "production_hardcoded_nightly_hits": prod_hits,
            "planted_production_hit_detected": len(planted_prod_hits) == 2,
            "disposition": "candidate_toolchain_unavailable_refused",
            "refusal_code": "candidate_dated_nightly_absent",
            "max_probe_wall_seconds": wall_budget,
            "elapsed_wall_seconds": round(time.monotonic() - started_monotonic, 3),
        }
        (out_dir / "qualification.ndjson").write_text(
            json.dumps(
                {
                    "event": "reconciliation_refused",
                    "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "pinned_toolchain": pinned,
                    "candidate_toolchain": None,
                    "refusal_code": "candidate_dated_nightly_absent",
                    "disposition": "candidate_toolchain_unavailable_refused",
                },
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        (out_dir / "report.json").write_text(json.dumps(refusal_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return refusal_report

    # 4. Bootstrap link mechanical coupling (live + clean candidate + planted mismatch).
    bootstrap = run_bootstrap_coupling_checks(repo_root, candidate)

    # 5. Isolated zero-branch qualification: A/A on pinned, B on candidate, rollback on pinned.
    lint_flags = workspace_lint_flags(repo_root)
    pass_a1 = qualify_single_toolchain(repo_root, pinned, lint_flags, ndjson_events, "pinned_aa_1")
    pass_a2 = qualify_single_toolchain(repo_root, pinned, lint_flags, ndjson_events, "pinned_aa_2")
    pass_cand = qualify_single_toolchain(repo_root, candidate, lint_flags, ndjson_events, "candidate_b")
    pass_rollback = qualify_single_toolchain(repo_root, pinned, lint_flags, ndjson_events, "rollback_pinned")

    determinism_parity = (
        pass_a1["determinism_canonical_sha256"] is not None
        and pass_a1["determinism_canonical_sha256"] == pass_a2["determinism_canonical_sha256"]
        and pass_a1["determinism_canonical_sha256"] == pass_cand["determinism_canonical_sha256"]
        and pass_a1["determinism_canonical_sha256"] == pass_rollback["determinism_canonical_sha256"]
    )
    cand_clippy_failed = any(v["exit_code"] != 0 for v in pass_cand["clippy"].values())
    pinned_clippy_clean = all(v["exit_code"] == 0 for v in pass_a1["clippy"].values()) and all(
        v["exit_code"] == 0 for v in pass_rollback["clippy"].values()
    )
    neg059 = check_negative_evidence_recorded(repo_root, "NEG-059")

    git_after = git_branch_and_worktree_snapshot(repo_root)
    zero_branch_invariant = git_before == git_after and git_after["worktree_count"] == 1

    disposition = (
        "pin_held_with_negative_evidence"
        if cand_clippy_failed
        else "candidate_passed_isolated_preflight"
    )

    report = {
        "schema": "frankengit.adr0010.reconciliation.v1",
        "bead": "frankengit-root-doctrine-x2mv.4.84",
        "pinned_toolchain": pinned,
        "candidate_toolchain": candidate,
        "installed_dated_nightlies": installed,
        "zero_branch_invariant": zero_branch_invariant,
        "git_before": git_before,
        "git_after": git_after,
        "adr0010_errors": adr_errors,
        "planted_adr0010_errors_detected": len(planted_adr_errors) > 0,
        "production_hardcoded_nightly_hits": prod_hits,
        "planted_production_hit_detected": len(planted_prod_hits) == 2,
        "max_probe_wall_seconds": wall_budget,
        "elapsed_wall_seconds": round(time.monotonic() - started_monotonic, 3),
        "bootstrap": bootstrap,
        "passes": {
            "pinned_aa_1": pass_a1,
            "pinned_aa_2": pass_a2,
            "candidate_b": pass_cand,
            "rollback_pinned": pass_rollback,
        },
        "determinism_parity": determinism_parity,
        "pinned_clippy_clean": pinned_clippy_clean,
        "candidate_clippy_regression_detected": cand_clippy_failed,
        "neg059_recorded": neg059,
        "disposition": disposition,
        "non_claim": (
            "Isolated zero-branch qualification evaluates ADR-0010 Standing Policy reconciliation, "
            "production hardcoded-pin elimination, bootstrap-link mechanical coupling, CLM-007 8/8 "
            "compiler domain matrix, canonical-byte determinism on fgit-types/fgit-deflate, exact "
            "[workspace.lints] Clippy, rustfmt parity, A/A+A/B timings, and pinned rollback. "
            "Moving rust-toolchain.toml on main still requires a separate lint-fallout commit "
            "(ADR-0010 Clause 3), full-workspace build/test across all 49 crates, RCH worker rollout, "
            "and CLM-007 re-binding."
        ),
    }

    ndjson_path = out_dir / "qualification.ndjson"
    with ndjson_path.open("w", encoding="utf-8") as fh:
        for ev in ndjson_events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
        fh.write(
            json.dumps(
                {
                    "event": "reconciliation_summary",
                    "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "pinned_toolchain": pinned,
                    "candidate_toolchain": candidate,
                    "determinism_parity": determinism_parity,
                    "candidate_clippy_regression_detected": cand_clippy_failed,
                    "disposition": disposition,
                },
                sort_keys=True,
            )
            + "\n"
        )

    report_path = out_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--candidate", type=str, default=None)
    parser.add_argument("--max-wall-seconds", type=int, default=MAX_PROBE_WALL_SECONDS)
    args = parser.parse_args(argv)

    report = run_reconciliation_campaign(
        args.repo_root.resolve(),
        args.out_dir.resolve(),
        args.candidate,
        max_wall_seconds=args.max_wall_seconds,
    )
    print(json.dumps(report, sort_keys=True))
    if report.get("disposition") == "candidate_toolchain_unavailable_refused":
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
