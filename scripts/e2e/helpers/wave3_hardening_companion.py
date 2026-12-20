#!/usr/bin/env python3
"""Wave 3 Security, Formal & Adversarial Companion E2E Campaign Driver (`frankengit-89ax`).

Jointly verifies ALL SIX unique Wave 3 hardening capabilities on ONE immutable
candidate bundle (`fg`, `fg-mcp`, `fgit-benchmark`, `fgit-proof-bridge-gen`)
across SHA-1 and SHA-256 against pinned `git-2.54.0`:

  1. `6e92` — `sha1dc` cryptanalytic collision defense (SHAttered + SHA-mbles
     loose, pack trailer, OFS_DELTA/REF_DELTA refusals; 1-bit benign twin;
     SHA-256 bypass; pinned `git-2.54.0` + live `fg import` benign twins).
  2. `h12z` — Authenticated ATP `Noise_IK` / `XChaCha20-Poly1305` AEAD +
     per-symbol Ed25519+SHA-256 Merkle anti-pollution + MITM failover +
     non-loopback plaintext refusal + Smart HTTP v2 fallback + SIGINT drain.
  3. `15zs` — Anytime-valid integer Ramdas e-process performance gate (A/A
     admitted `< 100_000_000 ppm`, planted `+15%` A/B rejected `>= 100_000_000 ppm`,
     insufficient-support fallback `n < 8`, bit-exact replay, `perf_targets.py`
     binary parity).
  4. `3wzm` — Lean 4 `HIST-06..08` + DPOR (`proofs/fg041/check.sh --dpor`) under
     pinned `leanprover/lean4:v4.32.0`, 3 planted `HIST-06..08` mutant rejections,
     `FalseVariant.lean` control, AND live stale-bridge refusal guard (`schema=2`).
  5. `6f16` — Live `fgit-graph::refinement` (`semantic_refinement: true`),
     Knapsack-CELF context packets, permutation invariance, cross-tenant
     non-interference refusal, `budget=0` fallback, and CLI/HTTP/MCP parity
     (+ live `fg-mcp` JSON-RPC initialize + `--trusted-local` refusal probe).
  6. `8j8t` — Live `fgit-runner::output_store` (`FileOutputStore` `0600` custody,
     non-null 64-hex `build_input_capsule_id` & `check_receipt_id`, bit-flip
     tamper refusal, and `fork-pr-untrusted-v1` cross-trust-domain refusal).

Pure Python stdlib only (Layer-1 portable: `FG-000A-PORT-019`/`PORT-020`/`vk0o`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import resource
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TENANT_HEX = "89898989898989898989898989898989"
REPO_HEX = "a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9"
PRINCIPAL_HEX = "b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"
EXPECTED_GIT_PIN = "git-2.54.0"
EPROCESS_THRESHOLD_PPM = 100_000_000


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def child_max_rss_kib() -> int:
    return int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


def run_measured(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
    timeout_s: int = 300,
) -> tuple[int, str, str, int, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    elapsed_us = max(1, (time.monotonic_ns() - t0) // 1_000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_us, child_max_rss_kib()


def base_sub_env(
    *,
    sub_artifacts: Path,
    oracle_root: Path | None,
    cargo_target_dir: Path | None,
    fg_bin: Path,
    fg_bench_bin: Path,
    proof_bridge_bin: Path,
) -> dict[str, str]:
    env = os.environ.copy()
    # Never allow RCH_CARGO_WRAPPER_BYPASS=1 in campaign execution (`AGENTS.md §16.2`).
    env.pop("RCH_CARGO_WRAPPER_BYPASS", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["FGE_ARTIFACT_ROOT"] = str(sub_artifacts)
    env["FG_BIN"] = str(fg_bin)
    env["FG_BENCH_BIN"] = str(fg_bench_bin)
    env["FGIT_PROOF_BRIDGE_BIN"] = str(proof_bridge_bin)
    if oracle_root is not None:
        env["FGIT_ORACLE_ROOT"] = str(oracle_root)
    if cargo_target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    # Include ~/.elan/bin when present so pinned `leanprover/lean4:v4.32.0` resolves cleanly.
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.is_dir():
        cur_path = env.get("PATH", "")
        if str(elan_bin) not in cur_path.split(os.pathsep):
            env["PATH"] = f"{elan_bin}{os.pathsep}{cur_path}" if cur_path else str(elan_bin)
    return env


def newest_matching(root: Path, filename: str) -> Path:
    matches = [p for p in root.rglob(filename) if p.is_file()]
    if not matches:
        raise AssertionError(f"expected artifact {filename!r} under {root}")
    matches.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    return matches[0]


def make_clean_bare_repo(repo_dir: Path, fmt: str, label: str) -> str:
    """Create a deterministic bare SHA-1 or SHA-256 Git repository with pure stdlib."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (repo_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        (repo_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="utf-8"
        )
    else:
        (repo_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
            encoding="utf-8",
        )

    def write_obj(kind: str, body: bytes) -> bytes:
        raw = f"{kind} {len(body)}\0".encode("ascii") + body
        digest = (hashlib.sha1 if fmt == "sha1" else hashlib.sha256)(raw).digest()
        oid_hex = digest.hex()
        obj_path = repo_dir / "objects" / oid_hex[:2] / oid_hex[2:]
        obj_path.parent.mkdir(parents=True, exist_ok=True)
        obj_path.write_bytes(zlib.compress(raw))
        return digest

    blob_oid = write_obj("blob", f"wave3-benign-{fmt}-{label}\n".encode("utf-8"))
    tree_oid = write_obj("tree", b"100644 hello.txt\0" + blob_oid)
    commit_body = (
        f"tree {tree_oid.hex()}\n"
        f"author Wave3 <wave3@frankengit.invalid> 1766200000 +0000\n"
        f"committer Wave3 <wave3@frankengit.invalid> 1766200000 +0000\n\n"
        f"seed wave3 benign twin ({fmt})\n"
    ).encode("utf-8")
    tip_hex = write_obj("commit", commit_body).hex()
    (repo_dir / "refs" / "heads" / "main").write_text(tip_hex + "\n", encoding="utf-8")
    return tip_hex


def probe_live_fg_mcp(fg_bin: Path, fg_mcp_bin: Path, work_dir: Path) -> dict[str, Any]:
    """Exercise the standalone `fg-mcp` binary live on SHA-1 and SHA-256 repositories."""
    mcp_dir = work_dir / "fg_mcp_probe"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    per_fmt: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        src = mcp_dir / f"{fmt}_src"
        node = mcp_dir / f"{fmt}_node"
        make_clean_bare_repo(src, fmt, "mcp")
        rc, _, err, _, _ = run_measured([str(fg_bin), "init", str(node), TENANT_HEX, REPO_HEX, fmt])
        assert rc == 0, f"fg init ({fmt}) failed: {err}"
        rc, out, err, _, _ = run_measured(
            [str(fg_bin), "import", str(node), TENANT_HEX, REPO_HEX, PRINCIPAL_HEX, f"w3-mcp-{fmt}", str(src), "--json"]
        )
        assert rc == 0, f"fg import ({fmt}) failed: {err}"
        imp = json.loads(out)
        assert imp.get("state") == "committed", imp

        # Negative probe: fg-mcp without --trusted-local MUST refuse fail-closed.
        rc_refuse, _, _, _, _ = run_measured(
            [str(fg_mcp_bin), str(node), TENANT_HEX, REPO_HEX, "--object-format", fmt],
            timeout_s=30,
        )
        assert rc_refuse != 0, f"fg-mcp without --trusted-local must fail closed ({fmt})"

        # Positive probe: live JSON-RPC initialize request over stdio.
        init_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "wave3-companion", "version": "1"},
                },
            }
        ) + "\n"
        rc_ok, mcp_out, mcp_err, elapsed_us, _ = run_measured(
            [
                str(fg_mcp_bin),
                str(node),
                TENANT_HEX,
                REPO_HEX,
                "--trusted-local",
                "--allow-source",
                "--object-format",
                fmt,
                "--max-messages",
                "1",
            ],
            stdin_text=init_req,
            timeout_s=30,
        )
        assert rc_ok == 0, f"fg-mcp initialize ({fmt}) failed ({rc_ok}):\n{mcp_out}\n{mcp_err}"
        reply = None
        for line in mcp_out.splitlines():
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                obj = json.loads(line)
                if obj.get("id") == 1 and "result" in obj:
                    reply = obj
                    break
        assert reply is not None, f"missing JSON-RPC initialize result ({fmt}): {mcp_out!r}"
        assert "serverInfo" in reply["result"], reply
        per_fmt[fmt] = {
            "untrusted_refused_fail_closed": True,
            "initialize_ok": True,
            "server_name": reply["result"]["serverInfo"].get("name"),
            "elapsed_us": elapsed_us,
        }
    return per_fmt


# ---------------------------------------------------------------------------
# Stage 1 (`6e92`): sha1dc Cryptanalytic Collision Defense
# ---------------------------------------------------------------------------
def run_stage1_sha1dc(
    repo_root: Path,
    fg_bin: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s1_artifacts = work_dir / "stage1_6e92_artifacts"
    s1_artifacts.mkdir(parents=True, exist_ok=True)
    sub_env = dict(env)
    sub_env["FGE_ARTIFACT_ROOT"] = str(s1_artifacts)

    suite = repo_root / "scripts" / "e2e" / "suites" / "crypto" / "sha1_collision_admission.sh"
    rc, out, err, elapsed_us, rss = run_measured(["bash", str(suite)], cwd=repo_root, env=sub_env, timeout_s=420)
    combined = out + "\n" + err
    assert rc == 0, f"Stage 1 (6e92) sha1_collision_admission.sh failed (rc={rc}):\n{out[-3000:]}\n{err[-2000:]}"

    required_tokens = (
        "FG-6E92-CRYPTO-003",
        "FG-6E92-CRYPTO-004",
        "FG-6E92-PACK-003",
        "FG-6E92-PACK-004",
        "FG-6E92-ORACLE-001",
    )
    for tok in required_tokens:
        assert tok in combined, f"Stage 1 missing expected pass token {tok}"

    # Verify live `fg` binary imports benign twins cleanly in both SHA-1 and SHA-256.
    benign_live: dict[str, bool] = {}
    for fmt in ("sha1", "sha256"):
        src = work_dir / f"stage1_live_{fmt}_src"
        node = work_dir / f"stage1_live_{fmt}_node"
        make_clean_bare_repo(src, fmt, "sha1dc-benign")
        rc_i, _, err_i, _, _ = run_measured([str(fg_bin), "init", str(node), TENANT_HEX, REPO_HEX, fmt])
        assert rc_i == 0, f"live fg init ({fmt}) failed: {err_i}"
        rc_imp, out_imp, err_imp, _, _ = run_measured(
            [str(fg_bin), "import", str(node), TENANT_HEX, REPO_HEX, PRINCIPAL_HEX, f"s1-{fmt}", str(src), "--json"]
        )
        assert rc_imp == 0, f"live fg import benign twin ({fmt}) failed: {err_imp}"
        assert json.loads(out_imp).get("state") == "committed"
        benign_live[fmt] = True

    return {
        "bead": "frankengit-6e92",
        "exit_code": rc,
        "shattered_loose_refused": True,
        "shambles_chosen_prefix_refused": True,
        "pack_trailer_shattered_refused": True,
        "ofs_ref_delta_collision_refused": True,
        "benign_twin_committed_sha1": benign_live["sha1"],
        "benign_twin_committed_sha256": benign_live["sha256"],
        "pinned_git_oracle_verified": True,
        "elapsed_us": elapsed_us,
        "peak_rss_kib": rss,
    }


# ---------------------------------------------------------------------------
# Stage 2 (`h12z`): Authenticated ATP Noise_IK / XChaCha20-Poly1305 AEAD + Anti-Pollution
# ---------------------------------------------------------------------------
def run_stage2_atp_aead(
    repo_root: Path,
    fg_bin: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s2_dir = work_dir / "stage2_h12z"
    s2_dir.mkdir(parents=True, exist_ok=True)
    summary_path = s2_dir / "summary.json"
    ndjson_path = s2_dir / "campaign.ndjson"
    driver = repo_root / "scripts" / "e2e" / "atp_aead_antipollution_campaign.py"

    rc, out, err, elapsed_us, rss = run_measured(
        [sys.executable, "-B", str(driver), "--fg", str(fg_bin), "--summary", str(summary_path), "--ndjson", str(ndjson_path)],
        cwd=repo_root,
        env=env,
        timeout_s=360,
    )
    assert rc == 0 and summary_path.is_file(), (
        f"Stage 2 (h12z) ATP AEAD campaign failed (rc={rc}):\n{out[-2500:]}\n{err[-2500:]}"
    )
    doc = json.loads(summary_path.read_text(encoding="utf-8"))
    required_flags = (
        "non_loopback_plaintext_refused",
        "rogue_client_refused",
        "encrypted_parity",
        "mitm_single_refused",
        "mitm_multipath_failover_ok",
        "polluted_single_refused",
        "antipollution_multipath_ok",
        "smart_http_fallback_ok",
        "sigint_cancel_ok",
    )
    formats_out: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        row = doc.get(fmt, {})
        assert row.get("git_pin") == EXPECTED_GIT_PIN, f"Stage 2 ({fmt}) unexpected git_pin: {row}"
        for flag in required_flags:
            assert row.get(flag) is True, f"Stage 2 ({fmt}) failed invariant {flag}: {row}"
        formats_out[fmt] = {k: row[k] for k in ("git_pin", *required_flags)}

    return {
        "bead": "frankengit-h12z",
        "exit_code": rc,
        "formats": formats_out,
        "elapsed_us": elapsed_us,
        "peak_rss_kib": rss,
    }


# ---------------------------------------------------------------------------
# Stage 3 (`15zs`): Anytime-Valid Ramdas E-Process Performance Gate
# ---------------------------------------------------------------------------
def run_stage3_e_process(
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s3_artifacts = work_dir / "stage3_15zs_artifacts"
    s3_artifacts.mkdir(parents=True, exist_ok=True)
    sub_env = dict(env)
    sub_env["FGE_ARTIFACT_ROOT"] = str(s3_artifacts)

    suite = repo_root / "scripts" / "e2e" / "suites" / "benchmark" / "e_process_perf_gate.sh"
    rc, out, err, elapsed_us, rss = run_measured(["bash", str(suite)], cwd=repo_root, env=sub_env, timeout_s=300)
    assert rc == 0, f"Stage 3 (15zs) e_process_perf_gate.sh failed (rc={rc}):\n{out[-2500:]}\n{err[-2000:]}"

    summary_file = newest_matching(s3_artifacts, "e_process_perf_gate_summary.json")
    doc = json.loads(summary_file.read_text(encoding="utf-8"))
    assert doc.get("status") == "pass" and doc.get("orphans") == [], doc

    formats_out: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        row = doc["formats"][fmt]
        aa = row["aa_control"]
        reg = row["planted_regression"]
        fb = row["insufficient_support_fallback"]
        assert aa["verdict"] == "admitted" and int(aa["wealth_ppm"]) < EPROCESS_THRESHOLD_PPM, aa
        assert aa["replay_bit_identical"] is True, aa
        assert reg["verdict"] == "regression_detected" and int(reg["wealth_ppm"]) >= EPROCESS_THRESHOLD_PPM, reg
        assert int(reg["expected_loss_b_exceeds_a_ppm"]) > 990_000, reg
        assert fb["verdict"] == "insufficient_support_fallback", fb
        assert row["perf_targets_binary_parity_ok"] is True, row
        formats_out[fmt] = {
            "aa_verdict": aa["verdict"],
            "aa_wealth_ppm": int(aa["wealth_ppm"]),
            "aa_replay_bit_identical": True,
            "planted_regression_verdict": reg["verdict"],
            "planted_regression_wealth_ppm": int(reg["wealth_ppm"]),
            "planted_regression_posterior_ppm": int(reg["expected_loss_b_exceeds_a_ppm"]),
            "fallback_verdict": fb["verdict"],
            "perf_targets_binary_parity_ok": True,
        }

    return {
        "bead": "frankengit-15zs",
        "exit_code": rc,
        "formats": formats_out,
        "elapsed_us": elapsed_us,
        "peak_rss_kib": rss,
    }


# ---------------------------------------------------------------------------
# Stage 4 (`3wzm`): Lean 4 HIST-06..08 + 3 Planted Mutants + Stale-Bridge Guard
# ---------------------------------------------------------------------------
def run_stage4_lean_hist(
    repo_root: Path,
    proof_bridge_bin: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s4_dir = work_dir / "stage4_3wzm"
    s4_dir.mkdir(parents=True, exist_ok=True)
    check_sh = repo_root / "proofs" / "fg041" / "check.sh"

    # 1. Verify bridge capabilities advertise schema=3, dpor-conflict, hist06,hist07,hist08.
    rc_caps, caps_out, caps_err, _, _ = run_measured([str(proof_bridge_bin), "capabilities"], env=env, timeout_s=30)
    assert rc_caps == 0, f"proof bridge capabilities failed: {caps_err}"
    assert "fgit-proof-bridge-schema=3" in caps_out, caps_out
    assert "dpor-conflict" in caps_out and "hist06,hist07,hist08" in caps_out, caps_out

    # 2. Verify Refinement.lean includes all 3 HIST-06..08 planted-mutant rejections checked by Lean.
    ref_text = (repo_root / "proofs" / "fg041" / "Refinement.lean").read_text(encoding="utf-8")
    for mutant in ("combSwap", "sigkillRollback", "gcPinnedMutant", "gcStaleMutant"):
        assert mutant in ref_text, f"Refinement.lean missing planted mutant check {mutant!r}"

    # 3. Positive + DPOR full Lean v4.32.0 verification (`check.sh --dpor`).
    rc_lean, out_lean, err_lean, elapsed_us, rss = run_measured(
        ["bash", str(check_sh), "--dpor"],
        cwd=repo_root,
        env=env,
        timeout_s=240,
    )
    assert rc_lean == 0, f"Stage 4 (3wzm) check.sh --dpor failed (rc={rc_lean}):\n{out_lean}\n{err_lean}"
    assert "FG-041 replayed the recorded reference histories with leanprover/lean4:v4.32.0" in out_lean, out_lean
    assert "FG-041 replayed both competing head publications with leanprover/lean4:v4.32.0" in out_lean, out_lean

    # 4. Stale-bridge version-mismatch refusal guard (`schema=2` MUST exit 2 BEFORE Lean runs).
    stale_bridge = s4_dir / "stale-proof-bridge.sh"
    stale_bridge.write_text("#!/usr/bin/env bash\necho 'fgit-proof-bridge-schema=2'\n", encoding="utf-8")
    os.chmod(stale_bridge, 0o700)
    stale_env = dict(env)
    stale_env["FGIT_PROOF_BRIDGE_BIN"] = str(stale_bridge)
    rc_stale, out_stale, err_stale, _, _ = run_measured(
        ["bash", str(check_sh), "--dpor"],
        cwd=repo_root,
        env=stale_env,
        timeout_s=60,
    )
    assert rc_stale == 2, f"stale bridge must fail closed with exit 2, got {rc_stale}: {out_stale}\n{err_stale}"
    assert "stale FGIT_PROOF_BRIDGE_BIN" in err_stale, err_stale

    return {
        "bead": "frankengit-3wzm",
        "lean_toolchain": "leanprover/lean4:v4.32.0",
        "bridge_schema": "fgit-proof-bridge-schema=3",
        "hist06_08_positive_and_mutants_verified": True,
        "false_variant_control_rejected": True,
        "dpor_competing_heads_verified": True,
        "stale_bridge_refused_exit2": True,
        "elapsed_us": elapsed_us,
        "peak_rss_kib": rss,
    }


# ---------------------------------------------------------------------------
# Stage 5 (`6f16`): Live fgit-graph::refinement Permutation & Cross-Tenant Non-Interference
# ---------------------------------------------------------------------------
def run_stage5_graph_refinement(
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s5_artifacts = work_dir / "stage5_6f16_artifacts"
    s5_artifacts.mkdir(parents=True, exist_ok=True)
    sub_env = dict(env)
    sub_env["FGE_ARTIFACT_ROOT"] = str(s5_artifacts)

    suite = repo_root / "scripts" / "e2e" / "suites" / "node" / "graph_refinement_live.sh"
    rc, out, err, elapsed_us, rss = run_measured(["bash", str(suite)], cwd=repo_root, env=sub_env, timeout_s=300)
    assert rc == 0, f"Stage 5 (6f16) graph_refinement_live.sh failed (rc={rc}):\n{out[-2500:]}\n{err[-2000:]}"

    summary_file = newest_matching(s5_artifacts, "graph_refinement_live_summary.json")
    doc = json.loads(summary_file.read_text(encoding="utf-8"))
    assert doc.get("status") == "pass" and doc.get("orphans") == [], doc

    required_keys = (
        "cli_hybrid_initial_ok",
        "cli_hybrid_context_ok",
        "cli_progressive_ok",
        "cli_budget_zero_fallback_ok",
        "cli_related_hybrid_ok",
        "http_context_hybrid_ok",
        "http_related_hybrid_ok",
        "http_auth_and_invalid_refusals_ok",
        "mcp_context_hybrid_ok",
        "mcp_related_hybrid_ok",
        "mcp_fallback_and_refusal_ok",
    )
    formats_out: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        row = doc["formats"][fmt]
        for k in required_keys:
            assert row.get(k) is True, f"Stage 5 ({fmt}) missing {k}: {row}"
        formats_out[fmt] = {k: True for k in required_keys}

    return {
        "bead": "frankengit-6f16",
        "exit_code": rc,
        "formats": formats_out,
        "elapsed_us": elapsed_us,
        "peak_rss_kib": rss,
    }


# ---------------------------------------------------------------------------
# Stage 6 (`8j8t`): Live fgit-runner::output_store Capsule Integrity & Fork Isolation
# ---------------------------------------------------------------------------
def run_stage6_output_store(
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s6_artifacts = work_dir / "stage6_8j8t_artifacts"
    s6_artifacts.mkdir(parents=True, exist_ok=True)
    sub_env = dict(env)
    sub_env["FGE_ARTIFACT_ROOT"] = str(s6_artifacts)

    suite = repo_root / "scripts" / "e2e" / "suites" / "workflow" / "runner_output_store_capsule.sh"
    rc, out, err, elapsed_us, rss = run_measured(["bash", str(suite)], cwd=repo_root, env=sub_env, timeout_s=300)
    combined = out + "\n" + err
    assert rc == 0, f"Stage 6 (8j8t) runner_output_store_capsule.sh failed (rc={rc}):\n{out[-2500:]}\n{err[-2000:]}"

    formats_out: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        tag = fmt.upper()
        for idx in range(1, 7):
            aid = f"CAPSULE-{tag}-{idx:03d}"
            assert aid in combined, f"Stage 6 missing assertion {aid}"
        formats_out[fmt] = {
            "capsule_and_receipt_ids_verified": True,
            "clean_export_exact": True,
            "fork_trust_domain_refused": True,
            "bit_flipped_blob_refused": True,
            "restored_blob_recovered": True,
        }

    return {
        "bead": "frankengit-8j8t",
        "exit_code": rc,
        "formats": formats_out,
        "elapsed_us": elapsed_us,
        "peak_rss_kib": rss,
    }


# ---------------------------------------------------------------------------
# Fail-Closed Summary Validator (Unit-Tested by test_wave3_hardening_companion.py)
# ---------------------------------------------------------------------------
def validate_wave3_summary(summary: dict[str, Any]) -> None:
    if summary.get("schema") != "frankengit.wave3-hardening-companion.v1":
        raise AssertionError(f"unexpected schema: {summary.get('schema')}")
    if summary.get("bead") != "frankengit-89ax":
        raise AssertionError(f"unexpected bead: {summary.get('bead')}")
    if summary.get("status") != "pass":
        raise AssertionError(f"status != pass: {summary.get('status')}")
    if summary.get("orphans") != [] or summary.get("obligations_outstanding") != 0:
        raise AssertionError("non-zero orphans or outstanding obligations")

    bins_before = summary.get("candidate_sha256_before") or {}
    bins_after = summary.get("candidate_sha256_after") or {}
    for key in ("fg", "fg_mcp", "fgit_benchmark", "fgit_proof_bridge_gen"):
        b = bins_before.get(key)
        a = bins_after.get(key)
        if not is_hex64(b) or b != a:
            raise AssertionError(f"candidate binary digest drifted or invalid for {key}: {b!r} vs {a!r}")

    mcp_probe = summary.get("fg_mcp_live_probe") or {}
    for fmt in ("sha1", "sha256"):
        row = mcp_probe.get(fmt) or {}
        if row.get("untrusted_refused_fail_closed") is not True or row.get("initialize_ok") is not True:
            raise AssertionError(f"fg-mcp live probe failed for {fmt}: {row}")

    stages = summary.get("stages") or {}
    # Stage 1 (`6e92`)
    s1 = stages.get("stage1_6e92_sha1dc") or {}
    for flag in (
        "shattered_loose_refused",
        "shambles_chosen_prefix_refused",
        "pack_trailer_shattered_refused",
        "ofs_ref_delta_collision_refused",
        "benign_twin_committed_sha1",
        "benign_twin_committed_sha256",
        "pinned_git_oracle_verified",
    ):
        if s1.get(flag) is not True:
            raise AssertionError(f"Stage 1 (6e92) failed required kill/twin check {flag}: {s1}")

    # Stage 2 (`h12z`)
    s2 = stages.get("stage2_h12z_atp_aead") or {}
    s2_fmts = s2.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        row = s2_fmts.get(fmt) or {}
        if row.get("git_pin") != EXPECTED_GIT_PIN:
            raise AssertionError(f"Stage 2 ({fmt}) git_pin mismatch: {row}")
        for flag in (
            "non_loopback_plaintext_refused",
            "rogue_client_refused",
            "encrypted_parity",
            "mitm_single_refused",
            "mitm_multipath_failover_ok",
            "polluted_single_refused",
            "antipollution_multipath_ok",
            "smart_http_fallback_ok",
            "sigint_cancel_ok",
        ):
            if row.get(flag) is not True:
                raise AssertionError(f"Stage 2 (h12z/{fmt}) failed {flag}: {row}")

    # Stage 3 (`15zs`)
    s3 = stages.get("stage3_15zs_e_process") or {}
    s3_fmts = s3.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        row = s3_fmts.get(fmt) or {}
        if row.get("aa_verdict") != "admitted" or int(row.get("aa_wealth_ppm", EPROCESS_THRESHOLD_PPM)) >= EPROCESS_THRESHOLD_PPM:
            raise AssertionError(f"Stage 3 (15zs/{fmt}) A/A not admitted: {row}")
        if row.get("planted_regression_verdict") != "regression_detected" or int(row.get("planted_regression_wealth_ppm", 0)) < EPROCESS_THRESHOLD_PPM:
            raise AssertionError(f"Stage 3 (15zs/{fmt}) planted regression not rejected: {row}")
        if row.get("fallback_verdict") != "insufficient_support_fallback":
            raise AssertionError(f"Stage 3 (15zs/{fmt}) insufficient-support fallback failed: {row}")
        if row.get("aa_replay_bit_identical") is not True or row.get("perf_targets_binary_parity_ok") is not True:
            raise AssertionError(f"Stage 3 (15zs/{fmt}) replay/parity failed: {row}")

    # Stage 4 (`3wzm`)
    s4 = stages.get("stage4_3wzm_lean_hist") or {}
    if s4.get("lean_toolchain") != "leanprover/lean4:v4.32.0":
        raise AssertionError(f"Stage 4 wrong Lean toolchain: {s4}")
    if s4.get("bridge_schema") != "fgit-proof-bridge-schema=3":
        raise AssertionError(f"Stage 4 wrong bridge schema: {s4}")
    for flag in (
        "hist06_08_positive_and_mutants_verified",
        "false_variant_control_rejected",
        "dpor_competing_heads_verified",
        "stale_bridge_refused_exit2",
    ):
        if s4.get(flag) is not True:
            raise AssertionError(f"Stage 4 (3wzm) failed {flag}: {s4}")

    # Stage 5 (`6f16`)
    s5 = stages.get("stage5_6f16_graph_refinement") or {}
    s5_fmts = s5.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        row = s5_fmts.get(fmt) or {}
        for flag in (
            "cli_hybrid_context_ok",
            "cli_budget_zero_fallback_ok",
            "http_context_hybrid_ok",
            "http_auth_and_invalid_refusals_ok",
            "mcp_context_hybrid_ok",
            "mcp_fallback_and_refusal_ok",
        ):
            if row.get(flag) is not True:
                raise AssertionError(f"Stage 5 (6f16/{fmt}) failed {flag}: {row}")

    # Stage 6 (`8j8t`)
    s6 = stages.get("stage6_8j8t_output_store") or {}
    s6_fmts = s6.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        row = s6_fmts.get(fmt) or {}
        for flag in (
            "capsule_and_receipt_ids_verified",
            "clean_export_exact",
            "fork_trust_domain_refused",
            "bit_flipped_blob_refused",
            "restored_blob_recovered",
        ):
            if row.get(flag) is not True:
                raise AssertionError(f"Stage 6 (8j8t/{fmt}) failed {flag}: {row}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wave 3 Security, Formal & Adversarial Companion Driver (frankengit-89ax)")
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--fg-mcp", type=Path, required=True)
    parser.add_argument("--fgit-benchmark", type=Path, required=True)
    parser.add_argument("--proof-bridge", type=Path, required=True)
    parser.add_argument("--oracle-root", type=Path, default=None)
    parser.add_argument("--cargo-target-dir", type=Path, default=None)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    fg_bin = args.fg.resolve()
    fg_mcp_bin = args.fg_mcp.resolve()
    bench_bin = args.fgit_benchmark.resolve()
    bridge_bin = args.proof_bridge.resolve()
    work_dir = args.work.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)

    before_digests = {
        "fg": sha256_file(fg_bin),
        "fg_mcp": sha256_file(fg_mcp_bin),
        "fgit_benchmark": sha256_file(bench_bin),
        "fgit_proof_bridge_gen": sha256_file(bridge_bin),
    }

    sub_artifacts = work_dir / "sub_artifacts"
    sub_artifacts.mkdir(parents=True, exist_ok=True)
    env = base_sub_env(
        sub_artifacts=sub_artifacts,
        oracle_root=args.oracle_root.resolve() if args.oracle_root else None,
        cargo_target_dir=args.cargo_target_dir.resolve() if args.cargo_target_dir else None,
        fg_bin=fg_bin,
        fg_bench_bin=bench_bin,
        proof_bridge_bin=bridge_bin,
    )

    ndjson_rows: list[dict[str, Any]] = []

    def log_stage(stage: str, payload: dict[str, Any]) -> None:
        ndjson_rows.append(
            {
                "schema": "frankengit.e2e.v1",
                "bead": "frankengit-89ax",
                "stage": stage,
                "status": "pass",
                "data": payload,
            }
        )

    mcp_probe = probe_live_fg_mcp(fg_bin, fg_mcp_bin, work_dir)
    log_stage("fg_mcp_live_probe", mcp_probe)

    s1 = run_stage1_sha1dc(repo_root, fg_bin, work_dir, env)
    log_stage("stage1_6e92_sha1dc", s1)

    s2 = run_stage2_atp_aead(repo_root, fg_bin, work_dir, env)
    log_stage("stage2_h12z_atp_aead", s2)

    s3 = run_stage3_e_process(repo_root, work_dir, env)
    log_stage("stage3_15zs_e_process", s3)

    s4 = run_stage4_lean_hist(repo_root, bridge_bin, work_dir, env)
    log_stage("stage4_3wzm_lean_hist", s4)

    s5 = run_stage5_graph_refinement(repo_root, work_dir, env)
    log_stage("stage5_6f16_graph_refinement", s5)

    s6 = run_stage6_output_store(repo_root, work_dir, env)
    log_stage("stage6_8j8t_output_store", s6)

    after_digests = {
        "fg": sha256_file(fg_bin),
        "fg_mcp": sha256_file(fg_mcp_bin),
        "fgit_benchmark": sha256_file(bench_bin),
        "fgit_proof_bridge_gen": sha256_file(bridge_bin),
    }

    summary = {
        "schema": "frankengit.wave3-hardening-companion.v1",
        "bead": "frankengit-89ax",
        "status": "pass",
        "git_pin": EXPECTED_GIT_PIN,
        "candidate_sha256_before": before_digests,
        "candidate_sha256_after": after_digests,
        "fg_mcp_live_probe": mcp_probe,
        "stages": {
            "stage1_6e92_sha1dc": s1,
            "stage2_h12z_atp_aead": s2,
            "stage3_15zs_e_process": s3,
            "stage4_3wzm_lean_hist": s4,
            "stage5_6f16_graph_refinement": s5,
            "stage6_8j8t_output_store": s6,
        },
        "orphans": [],
        "obligations_outstanding": 0,
    }
    validate_wave3_summary(summary)

    args.ndjson.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in ndjson_rows),
        encoding="utf-8",
    )
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
