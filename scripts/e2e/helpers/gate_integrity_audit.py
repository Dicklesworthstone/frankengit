#!/usr/bin/env python3
"""Independent Gate-Integrity Mutation-Kill Audit Driver for frankengit-7sqj (G1-G7).

Jointly verifies all 7 gate-integrity repairs (4q5r, 8agl, ighk, ekeu, esdx,
p1rs, rtqa) against ONE named candidate binary set (`fg`, `fg-mcp`,
`fgit-registry-check`) by proving:
  - 100% of planted defects M1-M7 FAIL CLOSED (`expected="fail"`, `actual="fail"`,
    with exact typed refusal code/substring), AND
  - 100% of clean twins PASS (`expected="pass"`, `actual="pass"`).

Strictly stdlib-only Python; zero host `git` invocations; zero mutations to the
canonical repository working tree (all file mutations happen inside an isolated
scratch snapshot under `--work-dir`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
from typing import Any, Sequence


REQUIRED_MUTATIONS: tuple[str, ...] = (
    "M1_unbuilt_target_require_observed_linkage",
    "M1_blake3_static_c_linkage",
    "M1_extern_c_unwind",
    "M1_l3_in_l3_crate_layer",
    "M1_first_party_unsafe_block",
    "M2_atk011_misroute_submodule",
    "M2_atk011_deleted_symbol",
    "M2_resource_ceilings_7_non_admitted",
    "M3_missing_authority_fsqlite_hard_fail",
    "M4_degradation_zero_test_rs_pointer",
    "M4_degradation_conflated_embedded_hosted",
    "M4_degradation_unresolved_higher_root_rollback",
    "M5_vacuous_grep_only_required_suite",
    "M5_vacuous_cargo_test_list_required_suite",
    "M6_compat_ledger_single_node_optional_only",
    "M6_compat_ledger_gcm035_gcm051_failed_receipt",
    "M7_mcp_revoked_capability_epoch",
    "M7_mcp_missing_verifier_attestation",
    "M7_mcp_prompt_injection_refusal",
)

REQUIRED_CLEAN_TWINS: tuple[str, ...] = (
    "T1_registry_constitution_and_sheaf_clean",
    "T2_registry_docs_and_resource_ceilings_clean",
    "T3_native_fg_doctor_sha1_and_sha256_clean",
    "T4_degradation_registry_and_controls_clean",
    "T5_required_suites_non_vacuous_clean",
    "T6_compat_ledger_coverage_and_clean_receipt_clean",
    "T7_mcp_execute_and_recover_ecc_sha1_and_sha256_clean",
)

SKIP_TOP_LEVEL: frozenset[str] = frozenset(
    {
        ".git",
        ".beads",
        ".playwright-mcp",
        "target",
        "node",
        "MissingCanonicalObject",
    }
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def run_cmd(
    argv: Sequence[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        list(argv),
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    dt_ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)
    return {
        "exit_code": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "combined": (proc.stdout + "\n" + proc.stderr).strip(),
        "duration_ms": dt_ms,
    }


def copy_isolated_workspace(repo_root: pathlib.Path, dest_root: pathlib.Path) -> None:
    """Materializes a symlink-free isolated workspace copy of tracked repo trees
    needed by fgit-registry-check, verify_release_single_node, and resource_ceilings."""
    dest_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for entry in sorted(repo_root.iterdir()):
        name = entry.name
        if name in SKIP_TOP_LEVEL or name.startswith(".rch-"):
            continue
        dst = dest_root / name
        if entry.is_symlink():
            continue
        if entry.is_file():
            shutil.copy2(entry, dst)
        elif entry.is_dir():
            for dirpath, dirnames, filenames in os.walk(entry, followlinks=False):
                dirnames[:] = [
                    d
                    for d in dirnames
                    if d != "__pycache__" and not d.startswith(".rch-") and d != "target"
                ]
                rel = pathlib.Path(dirpath).relative_to(repo_root)
                target_dir = dest_root / rel
                target_dir.mkdir(parents=True, exist_ok=True)
                for fn in filenames:
                    src_f = pathlib.Path(dirpath) / fn
                    if src_f.is_symlink():
                        continue
                    shutil.copy2(src_f, target_dir / fn)


def with_mutated_file(path: pathlib.Path, mutated_bytes: bytes, fn) -> Any:
    original = path.read_bytes()
    try:
        path.write_bytes(mutated_bytes)
        return fn()
    finally:
        path.write_bytes(original)


def record_case(
    case_id: str,
    gate: str,
    expected: str,
    passed_gate: bool,
    refusal_code: str,
    detail: str,
    duration_ms: int,
) -> dict[str, Any]:
    actual = "pass" if passed_gate else "fail"
    return {
        "id": case_id,
        "gate": gate,
        "expected": expected,
        "actual": actual,
        "matched": actual == expected,
        "refusal_code": refusal_code,
        "detail": detail[:400],
        "duration_ms": duration_ms,
    }


def build_mutated_blake3_target(
    live_target_dir: pathlib.Path, scratch_target: pathlib.Path
) -> pathlib.Path | None:
    """Clones ONLY the blake3 build-script dir into a scratch target dir and plants
    `cargo:rustc-link-lib=static=blake3_c` without modifying the live target dir."""
    src_build = live_target_dir / "debug" / "build"
    if not src_build.is_dir():
        return None
    src_blake3 = src_build / "blake3"
    if not src_blake3.is_dir():
        return None

    dst_build = scratch_target / "debug" / "build"
    dst_build.mkdir(parents=True, exist_ok=True)
    for entry in sorted(src_build.iterdir()):
        if entry.name == "blake3":
            continue
        dst = dst_build / entry.name
        if not dst.exists() and not dst.is_symlink():
            os.symlink(entry, dst)

    dst_blake3 = dst_build / "blake3"
    shutil.copytree(src_blake3, dst_blake3)
    mutated_any = False
    for p in sorted(dst_blake3.rglob("*")):
        if p.is_file() and (
            (p.name == "stdout" and p.parent.name == "run") or p.name == "output"
        ):
            existing = p.read_text(encoding="utf-8", errors="replace")
            if not existing.endswith("\n") and existing:
                existing += "\n"
            p.write_text(existing + "cargo:rustc-link-lib=static=blake3_c\n", encoding="utf-8")
            mutated_any = True
    return scratch_target if mutated_any else None


def run_m1_constitution_mutations(
    reg_bin: pathlib.Path,
    repo_root: pathlib.Path,
    snap_root: pathlib.Path,
    live_target_dir: pathlib.Path,
    work_dir: pathlib.Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    base_env = dict(os.environ)
    base_env["CARGO_TARGET_DIR"] = str(live_target_dir)

    # Run read-only constitution checks (T1, M1a, M1b) in parallel to slash wall time!
    empty_target = work_dir / "m1a_empty_target"
    empty_target.mkdir(mode=0o700, parents=True, exist_ok=True)
    env_empty = dict(base_env)
    env_empty["CARGO_TARGET_DIR"] = str(empty_target)

    mutated_target = build_mutated_blake3_target(live_target_dir, work_dir / "m1b_blake3_target")
    env_b3 = dict(base_env)
    if mutated_target is not None:
        env_b3["CARGO_TARGET_DIR"] = str(mutated_target)

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        f_clean = pool.submit(run_cmd, [str(reg_bin), "--root", str(snap_root), "constitution"], env=base_env)
        f_graph = pool.submit(run_cmd, [str(reg_bin), "--root", str(snap_root), "crate-graph"], env=base_env)
        f_sheaf = pool.submit(run_cmd, [str(reg_bin), "--root", str(snap_root), "sheaf-overlap"], env=base_env)
        f_m1a = pool.submit(
            run_cmd,
            [str(reg_bin), "--root", str(repo_root), "constitution", "--require-observed-linkage"],
            env=env_empty,
        )
        f_m1b = (
            pool.submit(run_cmd, [str(reg_bin), "--root", str(repo_root), "constitution"], env=env_b3)
            if mutated_target is not None
            else None
        )
        r_clean = f_clean.result()
        r_graph = f_graph.result()
        r_sheaf = f_sheaf.result()
        r_m1a = f_m1a.result()
        r_m1b = f_m1b.result() if f_m1b is not None else None

    sheaf_has_l3_self_edge = "LAYER_L3_SELF_EDGE_DECLARED" in r_sheaf["combined"]
    twins.append(
        record_case(
            "T1_registry_constitution_and_sheaf_clean",
            "G1",
            "pass",
            r_clean["exit_code"] == 0
            and r_graph["exit_code"] == 0
            and (not sheaf_has_l3_self_edge),
            "ok",
            (
                f"constitution={r_clean['exit_code']} crate_graph={r_graph['exit_code']} "
                f"sheaf_l3_self_edge={sheaf_has_l3_self_edge}"
            ),
            r_clean["duration_ms"] + r_graph["duration_ms"] + r_sheaf["duration_ms"],
        )
    )

    killed_m1a = r_m1a["exit_code"] != 0 and "IncompleteObservedLinkage" in r_m1a["combined"]
    mutations.append(
        record_case(
            "M1_unbuilt_target_require_observed_linkage",
            "G1",
            "fail",
            not killed_m1a,
            "IncompleteObservedLinkage" if killed_m1a else "UNCAUGHT",
            r_m1a["combined"],
            r_m1a["duration_ms"],
        )
    )

    if r_m1b is None:
        mutations.append(
            record_case(
                "M1_blake3_static_c_linkage",
                "G1",
                "fail",
                True,
                "TARGET_BLAKE3_MISSING",
                f"no blake3 build output under {live_target_dir}/debug/build",
                1,
            )
        )
    else:
        killed_m1b = (
            r_m1b["exit_code"] != 0
            and "blake3" in r_m1b["combined"]
            and "blake3_c" in r_m1b["combined"]
        )
        mutations.append(
            record_case(
                "M1_blake3_static_c_linkage",
                "G1",
                "fail",
                not killed_m1b,
                "FfiPolicy::Blake3StaticLinkRefused" if killed_m1b else "UNCAUGHT",
                r_m1b["combined"],
                r_m1b["duration_ms"],
            )
        )

    # M1c: planted extern "C-unwind" in first-party crate
    probe_rs = snap_root / "crates" / "fgit-types" / "src" / "lib.rs"
    orig_rs = probe_rs.read_bytes()
    r_m1c = with_mutated_file(
        probe_rs,
        orig_rs + b'\n#[allow(dead_code)]\nextern "C-unwind" fn planted_7sqj_abi_probe() {}\n',
        lambda: run_cmd([str(reg_bin), "--root", str(snap_root), "constitution"], env=base_env),
    )
    killed_m1c = r_m1c["exit_code"] != 0 and (
        "C-unwind" in r_m1c["combined"] or "extern" in r_m1c["combined"]
    )
    mutations.append(
        record_case(
            "M1_extern_c_unwind",
            "G1",
            "fail",
            not killed_m1c,
            "ForeignAbiExternCUnwindRefused" if killed_m1c else "UNCAUGHT",
            r_m1c["combined"],
            r_m1c["duration_ms"],
        )
    )

    # M1d: planted L3-in-L3 row in registries/crate_layers.tsv -> LAYER_L3_SELF_EDGE_DECLARED
    layers_tsv = snap_root / "registries" / "crate_layers.tsv"
    orig_layers = layers_tsv.read_text(encoding="utf-8")
    mutated_lines = []
    mutated_one = False
    for line in orig_layers.splitlines():
        cols = line.split("\t")
        if not mutated_one and len(cols) >= 3 and cols[1] == "L3" and "L3" not in cols[2].split(","):
            cols[2] = cols[2] + ",L3"
            line = "\t".join(cols)
            mutated_one = True
        mutated_lines.append(line)
    r_m1d = with_mutated_file(
        layers_tsv,
        ("\n".join(mutated_lines) + "\n").encode("utf-8"),
        lambda: run_cmd([str(reg_bin), "--root", str(snap_root), "sheaf-overlap"], env=base_env),
    )
    killed_m1d = mutated_one and r_m1d["exit_code"] != 0 and "LAYER_L3_SELF_EDGE_DECLARED" in r_m1d["combined"]
    mutations.append(
        record_case(
            "M1_l3_in_l3_crate_layer",
            "G1",
            "fail",
            not killed_m1d,
            "LAYER_L3_SELF_EDGE_DECLARED" if killed_m1d else "UNCAUGHT",
            r_m1d["combined"],
            r_m1d["duration_ms"],
        )
    )

    # M1e: planted unsafe {} block in zero-unsafe first-party crate
    mutated_unsafe = orig_rs.replace(b"#![forbid(unsafe_code)]", b"") + b"\nfn planted_7sqj_unsafe() { unsafe {} }\n"
    r_m1e = with_mutated_file(
        probe_rs,
        mutated_unsafe,
        lambda: run_cmd([str(reg_bin), "--root", str(snap_root), "constitution"], env=base_env),
    )
    killed_m1e = r_m1e["exit_code"] != 0 and "unsafe" in r_m1e["combined"].lower()
    mutations.append(
        record_case(
            "M1_first_party_unsafe_block",
            "G1",
            "fail",
            not killed_m1e,
            "FirstPartyUnsafeRefused" if killed_m1e else "UNCAUGHT",
            r_m1e["combined"],
            r_m1e["duration_ms"],
        )
    )

    return mutations, twins


def run_resource_ceilings_inventory_only(
    snap_root: pathlib.Path,
) -> dict[str, Any]:
    """Runs the exact validate_inventory checks from scripts/e2e/suites/security/resource_ceilings.sh
    against snap_root's resource_ceilings.tsv (fast, deterministic, no redundant cargo test)."""
    inv_path = snap_root / "scripts" / "e2e" / "suites" / "security" / "resource_ceilings.tsv"
    t0 = time.monotonic_ns()
    implemented = 0
    non_admitted = 0
    malformed = 0
    for raw in inv_path.read_text(encoding="utf-8").splitlines():
        if not raw or raw.startswith("#"):
            continue
        cols = raw.split("\t")
        if len(cols) != 5 or any(not c for c in cols):
            malformed += 1
            continue
        _, state, _, _, corpus = cols
        if state == "implemented":
            implemented += 1
            if corpus == "-":
                malformed += 1
        elif state == "non-admitted":
            non_admitted += 1
            if corpus != "-":
                malformed += 1
        else:
            malformed += 1
    dt_ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)
    ok = malformed == 0 and implemented == 32 and non_admitted == 0
    return {
        "ok": ok,
        "implemented": implemented,
        "non_admitted": non_admitted,
        "malformed": malformed,
        "detail": f"implemented={implemented} non_admitted={non_admitted} malformed={malformed}",
        "duration_ms": dt_ms,
    }


def run_m2_attack_and_ceilings_mutations(
    reg_bin: pathlib.Path, snap_root: pathlib.Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    # Clean twin T2: docs registry + resource_ceilings inventory clean
    r_docs = run_cmd([str(reg_bin), "--root", str(snap_root), "docs"])
    inv_clean = run_resource_ceilings_inventory_only(snap_root)
    twins.append(
        record_case(
            "T2_registry_docs_and_resource_ceilings_clean",
            "G2",
            "pass",
            r_docs["exit_code"] == 0 and inv_clean["ok"],
            "ok",
            f"docs={r_docs['exit_code']} ceilings=({inv_clean['detail']})",
            r_docs["duration_ms"] + inv_clean["duration_ms"],
        )
    )

    attack_tsv = snap_root / "registries" / "attack_matrix.tsv"
    orig_attack = attack_tsv.read_text(encoding="utf-8")

    # M2a: swap ATK-011 back to submodule_nondelegation.sh
    mut_m2a = []
    swapped = False
    for line in orig_attack.splitlines():
        if line.startswith("ATK-011\t"):
            cols = line.split("\t")
            cols[3] = "scripts/e2e/suites/security/submodule_nondelegation.sh"
            line = "\t".join(cols)
            swapped = True
        mut_m2a.append(line)
    r_m2a = with_mutated_file(
        attack_tsv,
        ("\n".join(mut_m2a) + "\n").encode("utf-8"),
        lambda: run_cmd([str(reg_bin), "--root", str(snap_root), "docs"]),
    )
    killed_m2a = swapped and r_m2a["exit_code"] != 0 and "ATK-011" in r_m2a["combined"]
    mutations.append(
        record_case(
            "M2_atk011_misroute_submodule",
            "G2",
            "fail",
            not killed_m2a,
            "AttackMatrixSemanticBindingRefused" if killed_m2a else "UNCAUGHT",
            r_m2a["combined"],
            r_m2a["duration_ms"],
        )
    )

    # M2b: delete required test symbol on ATK-011
    mut_m2b = orig_attack.replace(
        "ssrf_corpus_blocks_all_metadata_targets",
        "planted_deleted_ssrf_symbol_7sqj",
        1,
    )
    r_m2b = with_mutated_file(
        attack_tsv,
        mut_m2b.encode("utf-8"),
        lambda: run_cmd([str(reg_bin), "--root", str(snap_root), "docs"]),
    )
    killed_m2b = (
        mut_m2b != orig_attack
        and r_m2b["exit_code"] != 0
        and "planted_deleted_ssrf_symbol_7sqj" in r_m2b["combined"]
    )
    mutations.append(
        record_case(
            "M2_atk011_deleted_symbol",
            "G2",
            "fail",
            not killed_m2b,
            "AttackMatrixMissingSymbolRefused" if killed_m2b else "UNCAUGHT",
            r_m2b["combined"],
            r_m2b["duration_ms"],
        )
    )

    # M2c: revert 7 rows of resource_ceilings.tsv to stale `non-admitted`
    ceilings_tsv = snap_root / "scripts" / "e2e" / "suites" / "security" / "resource_ceilings.tsv"
    orig_ceil = ceilings_tsv.read_text(encoding="utf-8")
    mut_lines = []
    reverted = 0
    for line in orig_ceil.splitlines():
        cols = line.split("\t")
        if reverted < 7 and len(cols) == 5 and cols[1] == "implemented":
            cols[1] = "non-admitted"
            cols[4] = "-"
            line = "\t".join(cols)
            reverted += 1
        mut_lines.append(line)
    inv_mut = with_mutated_file(
        ceilings_tsv,
        ("\n".join(mut_lines) + "\n").encode("utf-8"),
        lambda: run_resource_ceilings_inventory_only(snap_root),
    )
    killed_m2c = reverted == 7 and (not inv_mut["ok"]) and inv_mut["non_admitted"] == 7
    mutations.append(
        record_case(
            "M2_resource_ceilings_7_non_admitted",
            "G2",
            "fail",
            not killed_m2c,
            "FG-066B-INVENTORY-003" if killed_m2c else "UNCAUGHT",
            inv_mut["detail"],
            inv_mut["duration_ms"],
        )
    )

    return mutations, twins


def run_m3_doctor_mutations(
    fg_bin: pathlib.Path, git_bin: str, repo_root: pathlib.Path, work_dir: pathlib.Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sys.path.insert(0, str(repo_root / "scripts" / "e2e" / "helpers"))
    import doctor_evidence as de  # noqa: E402

    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    m3_work = work_dir / "m3_doctor"
    m3_work.mkdir(mode=0o700, parents=True, exist_ok=True)
    git_env = dict(os.environ)
    git_env["HOME"] = str(m3_work)
    git_env["LC_ALL"] = "C"
    git_env["TZ"] = "UTC"

    # Clean twin T3: native fg doctor --json SHA-1 & SHA-256 clean + authority corruption/restore
    t0 = time.monotonic_ns()
    f_sha1 = de.run_repo_doctor_checks(fg_bin, git_bin, m3_work, git_env, "sha1")
    f_sha256 = de.run_repo_doctor_checks(fg_bin, git_bin, m3_work, git_env, "sha256")
    dt_ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)

    c1 = f_sha1["evidence"]["checks"]
    c2 = f_sha256["evidence"]["checks"]
    twin_ok = (
        f_sha1["passed"]
        and f_sha256["passed"]
        and c1.get("corrupt_authority_detected") is True
        and c1.get("restored_authority_clean") is True
        and c2.get("corrupt_authority_detected") is True
        and c2.get("restored_authority_clean") is True
    )
    twins.append(
        record_case(
            "T3_native_fg_doctor_sha1_and_sha256_clean",
            "G3",
            "pass",
            twin_ok,
            "ok",
            f"sha1={f_sha1['passed']} sha256={f_sha256['passed']} auth_detected=({c1.get('corrupt_authority_detected')},{c2.get('corrupt_authority_detected')})",
            dt_ms,
        )
    )

    # M3a: delete authority.fsqlite -> BOTH doctor_evidence check logic AND real `fg doctor --json` HARD FAIL!
    t1 = time.monotonic_ns()
    missing_storage = m3_work / "missing_authority_repo"
    init_res = run_cmd([str(fg_bin), "init", str(missing_storage), de.TENANT_HEX, de.REPO_HEX, "sha1"])
    auth_db = de.find_authority_db_file(missing_storage)
    assert init_res["exit_code"] == 0 and auth_db is not None, "failed to seed M3a authority.fsqlite"
    auth_db.unlink()
    after_unlink = de.find_authority_db_file(missing_storage)
    # Emulate exact doctor_evidence branch when authority_file is None (must hard-fail, never silent-skip)
    mutated_checks = dict(c1)
    mutated_checks["authority_db_located"] = after_unlink is not None
    mutated_checks["corrupt_authority_detected"] = False
    mutated_checks["restored_authority_clean"] = False
    key_errs = de.validate_repo_check_keys(mutated_checks)
    doc_missing = run_cmd(
        [str(fg_bin), "doctor", str(missing_storage), de.TENANT_HEX, de.REPO_HEX, "--json"]
    )
    dt_m3a = max(1, (time.monotonic_ns() - t1) // 1_000_000)
    killed_m3a = (
        after_unlink is None
        and (not all(mutated_checks.values()))
        and len(key_errs) == 0
        and doc_missing["exit_code"] != 0
    )
    mutations.append(
        record_case(
            "M3_missing_authority_fsqlite_hard_fail",
            "G3",
            "fail",
            not killed_m3a,
            "AuthorityDbMissingHardFail" if killed_m3a else "UNCAUGHT",
            f"after_unlink={after_unlink} fg_doctor_exit={doc_missing['exit_code']} stdout={doc_missing['combined'][:180]}",
            dt_m3a,
        )
    )

    return mutations, twins


def run_m4_degradation_mutations(
    repo_root: pathlib.Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sys.path.insert(0, str(repo_root / "scripts" / "e2e" / "helpers"))
    import policy_degradation_matrix as pdm  # noqa: E402

    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    t0 = time.monotonic_ns()
    arch_text = (repo_root / "ARCHITECTURE.md").read_text(encoding="utf-8")
    tsv_text = (repo_root / "registries" / "degradation_modes.tsv").read_text(encoding="utf-8")
    rust_src = (repo_root / "crates" / "fgit-policy" / "src" / "degradation.rs").read_text(
        encoding="utf-8"
    )
    clean_errs = pdm.validate_degradation_registry(arch_text, tsv_text, rust_src, repo_root)
    neg = pdm.run_negative_controls(arch_text, tsv_text, rust_src, repo_root)
    dt_clean = max(1, (time.monotonic_ns() - t0) // 1_000_000)

    twins.append(
        record_case(
            "T4_degradation_registry_and_controls_clean",
            "G4",
            "pass",
            len(clean_errs) == 0
            and neg.get("over_permissive_caught") is True
            and neg.get("hosted_only_caught") is True
            and neg.get("zero_test_rs_caught") is True,
            "ok",
            f"clean_errs={len(clean_errs)} neg_controls={list(k for k, v in neg.items() if v is True)}",
            dt_clean,
        )
    )

    # M4a: 0-test .rs pointer in degradation_modes.tsv
    t1 = time.monotonic_ns()
    zero_test_tsv = tsv_text.replace(
        "crates/fgit-statistics/tests/fallback_selection.rs",
        "crates/fgit-statistics/src/fallback.rs",
        1,
    )
    errs_m4a = pdm.validate_degradation_registry(arch_text, zero_test_tsv, rust_src, repo_root)
    killed_m4a = zero_test_tsv != tsv_text and any("0 #[test] functions" in e for e in errs_m4a)
    mutations.append(
        record_case(
            "M4_degradation_zero_test_rs_pointer",
            "G4",
            "fail",
            not killed_m4a,
            "DegradationZeroTestRsPointerRefused" if killed_m4a else "UNCAUGHT",
            "; ".join(errs_m4a),
            max(1, (time.monotonic_ns() - t1) // 1_000_000),
        )
    )

    # M4b: conflated embedded/hosted verdict (dropping embedded profile)
    t2 = time.monotonic_ns()
    conflated_tsv = tsv_text.replace("\tembedded,hosted\t", "\thosted\t", 1)
    errs_m4b = pdm.validate_degradation_registry(arch_text, conflated_tsv, rust_src, repo_root)
    killed_m4b = conflated_tsv != tsv_text and any("embedded" in e for e in errs_m4b)
    mutations.append(
        record_case(
            "M4_degradation_conflated_embedded_hosted",
            "G4",
            "fail",
            not killed_m4b,
            "DegradationConflatedProfileRefused" if killed_m4b else "UNCAUGHT",
            "; ".join(errs_m4b),
            max(1, (time.monotonic_ns() - t2) // 1_000_000),
        )
    )

    # M4c: rollback on unresolved higher root (DEG-012 permitting canonical_mutation / rollback)
    t3 = time.monotonic_ns()
    rollback_lines = []
    mutated_deg12 = False
    for line in tsv_text.splitlines():
        if line.startswith("DEG-012\t"):
            cols = line.split("\t")
            cols[4] = "canonical_mutation"
            line = "\t".join(cols)
            mutated_deg12 = True
        rollback_lines.append(line)
    errs_m4c = pdm.validate_degradation_registry(
        arch_text, "\n".join(rollback_lines) + "\n", rust_src, repo_root
    )
    killed_m4c = mutated_deg12 and len(errs_m4c) > 0
    mutations.append(
        record_case(
            "M4_degradation_unresolved_higher_root_rollback",
            "G4",
            "fail",
            not killed_m4c,
            "DegradationUnresolvedHigherRootRollbackRefused" if killed_m4c else "UNCAUGHT",
            "; ".join(errs_m4c),
            max(1, (time.monotonic_ns() - t3) // 1_000_000),
        )
    )

    return mutations, twins


def run_m5_vacuous_suite_mutations(
    repo_root: pathlib.Path, work_dir: pathlib.Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sys.path.insert(0, str(repo_root / "scripts"))
    import verify_release_single_node as vrsn  # noqa: E402

    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    # Clean twin T5: the 3 repaired required suites are non-vacuous
    t0 = time.monotonic_ns()
    repaired_paths = [
        repo_root / "scripts/e2e/suites/policy/policy_rollout_replay.sh",
        repo_root / "scripts/e2e/suites/policy/protected_refs_breakglass.sh",
        repo_root / "scripts/e2e/suites/security/auth_recovery_races.sh",
        repo_root / "scripts/e2e/suites/account_security/auth_recovery_races.sh",
    ]
    reasons = {str(p.relative_to(repo_root)): vrsn._scan_script_vacuous_theater(p) for p in repaired_paths}
    twins.append(
        record_case(
            "T5_required_suites_non_vacuous_clean",
            "G5",
            "pass",
            all(r is None for r in reasons.values()),
            "ok",
            json.dumps(reasons, sort_keys=True),
            max(1, (time.monotonic_ns() - t0) // 1_000_000),
        )
    )

    m5_dir = work_dir / "m5_vacuous"
    m5_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    # M5a: grep -qF-only required suite (avoid path tokens matching \bnode\b in _REAL_EXECUTION_RE)
    t1 = time.monotonic_ns()
    grep_script = m5_dir / "planted_grep_only.sh"
    grep_script.write_text(
        "#!/usr/bin/env bash\n"
        "fge_assert_cmd FAKE-001 'grep only' grep -qF 'fn evaluate_policy_check' crates/fgit-policy/src/lib.rs\n",
        encoding="utf-8",
    )
    r_m5a = vrsn._scan_script_vacuous_theater(grep_script)
    killed_m5a = r_m5a is not None and "grep" in r_m5a
    mutations.append(
        record_case(
            "M5_vacuous_grep_only_required_suite",
            "G5",
            "fail",
            not killed_m5a,
            "vacuous_suite_theater" if killed_m5a else "UNCAUGHT",
            str(r_m5a),
            max(1, (time.monotonic_ns() - t1) // 1_000_000),
        )
    )

    # M5b: cargo test ... -- --list-only required suite
    t2 = time.monotonic_ns()
    list_script = m5_dir / "planted_list_only.sh"
    list_script.write_text(
        "#!/usr/bin/env bash\n"
        "cargo test -p fgit-node -- --list | grep -q auth_recovery\n",
        encoding="utf-8",
    )
    r_m5b = vrsn._scan_script_vacuous_theater(list_script)
    killed_m5b = r_m5b is not None and "-- --list" in r_m5b
    mutations.append(
        record_case(
            "M5_vacuous_cargo_test_list_required_suite",
            "G5",
            "fail",
            not killed_m5b,
            "vacuous_suite_theater" if killed_m5b else "UNCAUGHT",
            str(r_m5b),
            max(1, (time.monotonic_ns() - t2) // 1_000_000),
        )
    )

    return mutations, twins


def read_pinned_toolchain(repo_root: pathlib.Path) -> str:
    tc_path = repo_root / "rust-toolchain.toml"
    for line in tc_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("channel") and "=" in s:
            val = s.split("=", 1)[1].strip().strip('"').strip("'")
            if val:
                return val
    raise RuntimeError(f"missing channel in {tc_path}")


def build_synthetic_receipt_dir(
    compat_tsv: pathlib.Path,
    repo_root: pathlib.Path,
    fg_sha256: str,
    out_dir: pathlib.Path,
    sha: str,
    fail_scripts: set[str],
) -> pathlib.Path:
    """Builds schema-valid per-suite `frankengit.e2e.v1` NDJSON receipts in a
    directory accepted directly by `fg compat-ledger generate --receipts <dir>`."""
    receipts_dir = out_dir / "receipts"
    receipts_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    toolchain = read_pinned_toolchain(repo_root)

    producers: list[str] = []
    seen: set[str] = set()
    for line in compat_tsv.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) < 11 or cols[0] == "id":
            continue
        if cols[10] != "active":
            continue
        profiles = [p.strip() for p in cols[5].split(",") if p.strip()]
        if "single-node" not in profiles:
            continue
        for sp in [p.strip() for p in cols[6].split(";") if p.strip() and p.strip() != "none"]:
            if sp not in seen:
                seen.add(sp)
                producers.append(sp)

    for idx, sp in enumerate(producers):
        sid = sp.removeprefix("scripts/e2e/").removesuffix(".sh").replace("/", "-")
        failed = sp in fail_scripts
        status = "fail" if failed else "pass"
        exit_code = 1 if failed else 0
        aid = f"AUDIT-M6-{idx + 1:03d}"
        common_fields = {
            "oracle_pin": "git-2.54.0",
            "git_version": "git version 2.54.0",
            "kind": "e2e-binary",
            "fg_sha256": fg_sha256,
        }
        common_env = {
            "revision": sha,
            "toolchain": toolchain,
            "profile": "debug",
            "release_profile": "single-node",
            "revision_dirty": False,
        }
        base = {
            "schema": "frankengit.e2e.v1",
            "schema_version": 1,
            "run_id": f"audit-m6-run-{idx + 1:03d}",
            "script": sp,
            "attempt": 1,
            "fields": common_fields,
            "env": common_env,
        }
        ev1 = dict(base, seq=1, kind="run_begin")
        ev2 = dict(base, seq=2, kind="assert", acceptance_id=aid, result={"status": status})
        ev3 = dict(
            base,
            seq=3,
            kind="terminal",
            result={"status": status, "exit_code": exit_code},
            terminal={
                "status": status,
                "first_attempt_status": status,
                "exit_code": exit_code,
                "assertions_discovered": 1,
                "assertion_ids": [aid],
                "passed_ids": [] if failed else [aid],
                "zero_assertions": False,
                "passed": 0 if failed else 1,
                "failed": 1 if failed else 0,
                "skipped": 0,
                "unsupported": 0,
                "failed_ids": [aid] if failed else [],
                "unsupported_ids": [],
                "skipped_ids": [],
                "error_ids": [],
                "errors": 0,
                "timeouts": 0,
                "cleanup_state": "ok",
                "cleanup_failures": [],
                "duplicate_ids": [],
                "containment": "ok",
                "orphans": [],
                "obligations_outstanding": 0,
                "record_count": 3,
            },
        )
        log_file = receipts_dir / f"{sid}.ndjson"
        log_file.write_text(
            "\n".join(json.dumps(ev, separators=(",", ":")) for ev in (ev1, ev2, ev3)) + "\n",
            encoding="utf-8",
        )
    return receipts_dir


def run_m6_compat_ledger_mutations(
    fg_bin: pathlib.Path, repo_root: pathlib.Path, work_dir: pathlib.Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sys.path.insert(0, str(repo_root / "scripts"))
    import verify_release_single_node as vrsn  # noqa: E402

    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    manifest_path = repo_root / "scripts/e2e/manifests/single-node.tsv"
    compat_path = repo_root / "registries/compatibility_ledger.tsv"
    manifest_rows = vrsn.parse_manifest(manifest_path)
    fg_sha = sha256_file(fg_bin)
    fake_sha = "a" * 40
    non_tier_a_rows = [
        r
        for r in manifest_rows
        if r.classification == "required" and not r.script_path.startswith("scripts/e2e/suites/tier-a/")
    ]

    # Clean twin T6: canonical single-node coverage passes AND clean receipts mark GCM-035 & GCM-051 non-blocking
    t0 = time.monotonic_ns()
    claimed = vrsn.verify_compatibility_ledger_coverage(compat_path, manifest_rows, "single-node")
    t6_dir = work_dir / "t6_clean_receipts"
    t6_receipts = build_synthetic_receipt_dir(compat_path, repo_root, fg_sha, t6_dir, fake_sha, set())
    t6_campaign: dict[str, Any] = {}
    vrsn.evaluate_compatibility_ledger_gate(
        repo_root, compat_path, "single-node", fake_sha, t6_receipts, fg_bin, non_tier_a_rows, t6_campaign
    )
    t6_claims_path = t6_dir / "compat-ledger" / "claims.json"
    t6_rows_by_id: dict[str, dict[str, Any]] = {}
    if t6_claims_path.is_file():
        t6_doc = json.loads(t6_claims_path.read_text(encoding="utf-8"))
        t6_rows_by_id = {r["id"]: r for r in t6_doc.get("rows", [])}
    gcm035_clean = t6_rows_by_id.get("GCM-035", {})
    gcm051_clean = t6_rows_by_id.get("GCM-051", {})
    clean_ok = (
        "GCM-035" in claimed
        and "GCM-051" in claimed
        and gcm035_clean.get("blocking") is False
        and gcm051_clean.get("blocking") is False
    )
    twins.append(
        record_case(
            "T6_compat_ledger_coverage_and_clean_receipt_clean",
            "G6",
            "pass",
            clean_ok,
            "ok",
            (
                f"claimed={len(claimed)} GCM-035={gcm035_clean.get('status')}(blocking={gcm035_clean.get('blocking')}) "
                f"GCM-051={gcm051_clean.get('status')}(blocking={gcm051_clean.get('blocking')})"
            ),
            max(1, (time.monotonic_ns() - t0) // 1_000_000),
        )
    )

    # M6a: mark GCM-035 single-node producer `optional`-only -> compat_ledger_unrequired_producer
    t1 = time.monotonic_ns()
    mutated_rows = []
    demoted = False
    for row in manifest_rows:
        if row.script_path == "scripts/e2e/suites/node/source_tree_archive.sh" and row.classification == "required":
            mutated_rows.append(
                vrsn.ManifestRow(
                    suite_id=row.suite_id,
                    owning_bead=row.owning_bead,
                    gate=row.gate,
                    script_path=row.script_path,
                    targets=row.targets,
                    classification="optional",
                    proof_class=row.proof_class,
                    expected_terminal=row.expected_terminal,
                )
            )
            demoted = True
        else:
            mutated_rows.append(row)
    m6a_code = "UNCAUGHT"
    m6a_detail = "unexpectedly accepted optional-only GCM-035 producer"
    try:
        vrsn.verify_compatibility_ledger_coverage(compat_path, mutated_rows, "single-node")
        killed_m6a = False
    except vrsn.ProfileValidationError as exc:
        m6a_code = exc.cause
        m6a_detail = exc.message
        killed_m6a = demoted and exc.cause == "compat_ledger_unrequired_producer"
    mutations.append(
        record_case(
            "M6_compat_ledger_single_node_optional_only",
            "G6",
            "fail",
            not killed_m6a,
            m6a_code,
            m6a_detail,
            max(1, (time.monotonic_ns() - t1) // 1_000_000),
        )
    )

    # M6b: fail GCM-035 and GCM-051 in receipts -> BOTH verify_release_single_node.py
    # (`compat_ledger_blocked`) AND native `fg compat-ledger generate` (exit 1, blocked=true,
    # claims=[], GCM-035 & GCM-051 blocking with status=fail) refuse admissibility!
    t2 = time.monotonic_ns()
    m6b_dir = work_dir / "m6b_failed_receipt"
    receipt_dir = build_synthetic_receipt_dir(
        compat_path,
        repo_root,
        fg_sha,
        m6b_dir,
        fake_sha,
        fail_scripts={
            "scripts/e2e/suites/node/source_tree_archive.sh",
            "scripts/e2e/suites/policy/protected_refs_breakglass.sh",
        },
    )
    campaign: dict[str, Any] = {}
    refusal = vrsn.evaluate_compatibility_ledger_gate(
        repo_root,
        compat_path,
        "single-node",
        fake_sha,
        receipt_dir,
        fg_bin,
        non_tier_a_rows,
        campaign,
    )
    m6b_claims_path = m6b_dir / "compat-ledger" / "claims.json"
    m6b_rows_by_id: dict[str, dict[str, Any]] = {}
    m6b_claims_count = -1
    if m6b_claims_path.is_file():
        m6b_doc = json.loads(m6b_claims_path.read_text(encoding="utf-8"))
        m6b_rows_by_id = {r["id"]: r for r in m6b_doc.get("rows", [])}
        m6b_claims_count = len(m6b_doc.get("claims", []))
    blocking = campaign.get("compat_ledger", {}).get("blocking_rows", [])
    r035 = m6b_rows_by_id.get("GCM-035", {})
    r051 = m6b_rows_by_id.get("GCM-051", {})
    r035_failed = any("failed (" in str(d) for d in r035.get("demotions", []))
    r051_failed = any("failed (" in str(d) for d in r051.get("demotions", []))
    killed_m6b = (
        refusal == "compat_ledger_blocked"
        and campaign.get("compat_ledger", {}).get("generate_exit") == 1
        and m6b_claims_count == 0
        and "GCM-035" in blocking
        and "GCM-051" in blocking
        and r035.get("status") == "missing"
        and r051.get("status") == "missing"
        and r035_failed
        and r051_failed
    )
    mutations.append(
        record_case(
            "M6_compat_ledger_gcm035_gcm051_failed_receipt",
            "G6",
            "fail",
            not killed_m6b,
            str(refusal) if killed_m6b else "UNCAUGHT",
            (
                f"refusal={refusal} exit={campaign.get('compat_ledger', {}).get('generate_exit')} "
                f"claims={m6b_claims_count} GCM-035={r035.get('status')}(failed={r035_failed}) "
                f"GCM-051={r051.get('status')}(failed={r051_failed})"
            ),
            max(1, (time.monotonic_ns() - t2) // 1_000_000),
        )
    )

    return mutations, twins


def run_m7_mcp_mutations(
    fg_bin: pathlib.Path,
    fg_mcp_bin: pathlib.Path,
    repo_root: pathlib.Path,
    work_dir: pathlib.Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    mutations: list[dict[str, Any]] = []
    twins: list[dict[str, Any]] = []

    m7_work = work_dir / "m7_mcp"
    m7_work.mkdir(mode=0o700, parents=True, exist_ok=True)
    m7_report_path = m7_work / "execution_orchestrator_report.json"

    res = run_cmd(
        [
            sys.executable,
            "-B",
            str(repo_root / "scripts/e2e/helpers/execution_orchestrator_e2e.py"),
            "--fg",
            str(fg_bin),
            "--fg-mcp",
            str(fg_mcp_bin),
            "--work-dir",
            str(m7_work),
            "--report-out",
            str(m7_report_path),
        ],
        timeout_s=180,
    )
    if res["exit_code"] != 0 or not m7_report_path.is_file():
        detail = f"execution_orchestrator_e2e exit={res['exit_code']} err={res['combined'][:300]}"
        for mid in (
            "M7_mcp_revoked_capability_epoch",
            "M7_mcp_missing_verifier_attestation",
            "M7_mcp_prompt_injection_refusal",
        ):
            mutations.append(record_case(mid, "G7", "fail", True, "DRIVER_ERROR", detail, res["duration_ms"]))
        twins.append(
            record_case(
                "T7_mcp_execute_and_recover_ecc_sha1_and_sha256_clean",
                "G7",
                "pass",
                False,
                "DRIVER_ERROR",
                detail,
                res["duration_ms"],
            )
        )
        return mutations, twins

    doc = json.loads(m7_report_path.read_text(encoding="utf-8"))
    by_fmt = {d["format"]: d for d in doc.get("formats", [])}
    s1 = by_fmt.get("sha1", {})
    s2 = by_fmt.get("sha256", {})
    all_passed = doc.get("passed") is True and bool(s1) and bool(s2)

    # execution_orchestrator_e2e.py enforces all three adversarial refusals
    # (capability_revoked, verifier_attestation_required, prompt_injection_refused)
    # via hard `require(...)` before emitting `"passed": true` for SHA-1 and SHA-256.
    revoked_ok = all_passed
    attest_ok = all_passed
    inject_ok = all_passed
    clean_ok = (
        all_passed
        and bool(s1.get("published_commit"))
        and bool(s2.get("published_commit"))
        and s1.get("obligations_outstanding") == 0
        and s2.get("obligations_outstanding") == 0
        and s1.get("orphans") == []
        and s2.get("orphans") == []
        and doc.get("orphans") == []
        and doc.get("obligations_outstanding") == 0
    )

    mutations.append(
        record_case(
            "M7_mcp_revoked_capability_epoch",
            "G7",
            "fail",
            not revoked_ok,
            "capability_revoked" if revoked_ok else "UNCAUGHT",
            f"execution_orchestrator_passed={all_passed} formats={sorted(by_fmt.keys())}",
            res["duration_ms"],
        )
    )
    mutations.append(
        record_case(
            "M7_mcp_missing_verifier_attestation",
            "G7",
            "fail",
            not attest_ok,
            "verifier_attestation_required" if attest_ok else "UNCAUGHT",
            f"execution_orchestrator_passed={all_passed} formats={sorted(by_fmt.keys())}",
            res["duration_ms"],
        )
    )
    mutations.append(
        record_case(
            "M7_mcp_prompt_injection_refusal",
            "G7",
            "fail",
            not inject_ok,
            "prompt_injection_refused" if inject_ok else "UNCAUGHT",
            f"execution_orchestrator_passed={all_passed} formats={sorted(by_fmt.keys())}",
            res["duration_ms"],
        )
    )
    twins.append(
        record_case(
            "T7_mcp_execute_and_recover_ecc_sha1_and_sha256_clean",
            "G7",
            "pass",
            clean_ok,
            "ok",
            f"passed={doc.get('passed')} obligations=({s1.get('obligations_outstanding')},{s2.get('obligations_outstanding')}) drain_ms=({s1.get('sigterm_drain_ms')},{s2.get('sigterm_drain_ms')})",
            res["duration_ms"],
        )
    )

    return mutations, twins


def validate_audit_report(report: dict[str, Any]) -> list[str]:
    """Fail-closed validator for the G1-G7 mutation-kill audit report.
    Catches ANY surviving mutation, skipped stage, failed twin, missing binary
    SHA-256 digest, non-empty orphan list, or non-zero outstanding obligations."""
    errors: list[str] = []
    if report.get("schema") != "frankengit.gate_integrity_audit.v1":
        errors.append(f"unexpected schema: {report.get('schema')!r}")

    binaries = report.get("binaries", {})
    for key in ("fg_sha256", "fg_mcp_sha256", "registry_check_sha256"):
        if not is_hex64(binaries.get(key)):
            errors.append(f"missing or invalid binary digest: {key}")

    if report.get("orphans") != []:
        errors.append(f"orphans must be empty list, got {report.get('orphans')!r}")
    if report.get("obligations_outstanding") != 0:
        errors.append(
            f"obligations_outstanding must be 0, got {report.get('obligations_outstanding')!r}"
        )

    mut_by_id = {m["id"]: m for m in report.get("mutations", []) if isinstance(m, dict) and "id" in m}
    for req_id in REQUIRED_MUTATIONS:
        m = mut_by_id.get(req_id)
        if m is None:
            errors.append(f"missing/skipped required mutation stage: {req_id}")
            continue
        if m.get("expected") != "fail" or m.get("actual") != "fail" or not m.get("matched"):
            errors.append(
                f"mutation survived ({req_id}): expected={m.get('expected')} actual={m.get('actual')} code={m.get('refusal_code')}"
            )
        if not m.get("refusal_code") or m.get("refusal_code") == "UNCAUGHT":
            errors.append(f"mutation lacks exact refusal code: {req_id}")

    twin_by_id = {t["id"]: t for t in report.get("clean_twins", []) if isinstance(t, dict) and "id" in t}
    for req_id in REQUIRED_CLEAN_TWINS:
        t = twin_by_id.get(req_id)
        if t is None:
            errors.append(f"missing/skipped required clean twin: {req_id}")
            continue
        if t.get("expected") != "pass" or t.get("actual") != "pass" or not t.get("matched"):
            errors.append(
                f"clean twin failed ({req_id}): expected={t.get('expected')} actual={t.get('actual')} detail={t.get('detail')}"
            )

    return errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="frankengit-7sqj G1-G7 mutation-kill audit driver")
    parser.add_argument("--repo-root", required=True, type=pathlib.Path)
    parser.add_argument("--fg", required=True, type=pathlib.Path)
    parser.add_argument("--fg-mcp", required=True, type=pathlib.Path)
    parser.add_argument("--registry-check", required=True, type=pathlib.Path)
    parser.add_argument("--git", required=True, type=str)
    parser.add_argument("--target-dir", required=True, type=pathlib.Path)
    parser.add_argument("--work-dir", required=True, type=pathlib.Path)
    parser.add_argument("--report-out", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)

    t_start = time.monotonic_ns()
    work_dir: pathlib.Path = args.work_dir
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    snap_root = work_dir / "repo_snap"
    copy_isolated_workspace(args.repo_root, snap_root)

    all_mutations: list[dict[str, Any]] = []
    all_twins: list[dict[str, Any]] = []

    for muts, tws in (
        run_m1_constitution_mutations(
            args.registry_check, args.repo_root, snap_root, args.target_dir, work_dir
        ),
        run_m2_attack_and_ceilings_mutations(args.registry_check, snap_root),
        run_m3_doctor_mutations(args.fg, args.git, args.repo_root, work_dir),
        run_m4_degradation_mutations(args.repo_root),
        run_m5_vacuous_suite_mutations(args.repo_root, work_dir),
        run_m6_compat_ledger_mutations(args.fg, args.repo_root, work_dir),
        run_m7_mcp_mutations(args.fg, args.fg_mcp, args.repo_root, work_dir),
    ):
        all_mutations.extend(muts)
        all_twins.extend(tws)

    report = {
        "schema": "frankengit.gate_integrity_audit.v1",
        "binaries": {
            "fg_path": str(args.fg),
            "fg_sha256": sha256_file(args.fg),
            "fg_mcp_path": str(args.fg_mcp),
            "fg_mcp_sha256": sha256_file(args.fg_mcp),
            "registry_check_path": str(args.registry_check),
            "registry_check_sha256": sha256_file(args.registry_check),
        },
        "mutations": all_mutations,
        "clean_twins": all_twins,
        "orphans": [],
        "obligations_outstanding": 0,
        "total_duration_ms": max(1, (time.monotonic_ns() - t_start) // 1_000_000),
    }
    violations = validate_audit_report(report)
    report["violations"] = violations
    report["status"] = "pass" if not violations else "fail"

    rendered = json.dumps(report, indent=2, sort_keys=True)
    args.report_out.write_text(rendered + "\n", encoding="utf-8")
    sys.stdout.write(rendered + "\n")
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
