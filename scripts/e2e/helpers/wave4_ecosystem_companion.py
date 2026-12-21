#!/usr/bin/env python3
"""Stdlib-only live Wave 4 Companion Ecosystem E2E Campaign (`frankengit-zyut`).

Jointly verifies all four Wave 4 ecosystem pillars across BOTH SHA-1 and SHA-256
against ONE immutable prebuilt `fg` binary + ONE prebuilt `fgit-authorityd`
binary + built D-WEB TypeScript SDK / React 19 reference bundle with zero mocks:

  1. `rs36` (Plan §47 D2): 3-node `fgit-authorityd` cluster + 2-node `fg serve-http`
     concurrent Git/forge/CAS traffic + mid-flight `SIGKILL` leader failover +
     leader rejoin WAL catchup + `fg doctor` integrity parity.
  2. `pj3v` (Plan §12.5): Opt-in tenant-scoped cross-repository object deduplication
     (>= 40% physical disk savings, 0 cross-tenant sharing, fail-closed refusals,
     quarantine existence-oracle indistinguishability, authenticated multi-repo
     retention-root GC + pinned `git-2.54.0` `fsck --strict --full` parity).
  3. `tapj` (Plan §47 D-WEB / ADR-0013): `fgit-schema-gen check` zero drift +
     `web/sdk` strict `tsc --noEmit` & `bun test` + `web/react-reference` strict
     `tsc --noEmit` + real headless Google Chrome driving React 19 against live
     `fg serve-http` (offline WebCrypto Merkle + native Git verified reads, tamper
     rejection, reload idempotent retry, read-only fallback, 0 console/page errors).
  4. `ckw6` (Plan §25.9): Policy-gated autonomous merge adversarial race suite
     (all 8 refusal controls including live `fg agent revoke-capability` mid-queue
     revocation and concurrent target-branch movement, atomic single-RCR landing,
     cold reopen audit, and lost-response idempotent retry).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_step(
    cmd: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 360,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def require_ok(label: str, cmd: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None, timeout: int = 360) -> tuple[str, int]:
    rc, out, err, ms = run_step(cmd, cwd=cwd, env=env, timeout=timeout)
    if rc != 0:
        raise RuntimeError(
            f"Wave 4 pillar step `{label}` failed (exit {rc}, {ms}ms):\n"
            f"cmd: {' '.join(cmd)}\nstdout:\n{out[-3000:]}\nstderr:\n{err[-3000:]}"
        )
    return out, ms


def run_rs36_pillar(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    authorityd_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    receipts: list[dict],
) -> dict[str, object]:
    stage_dir = work_dir / "rs36_authorityd_cluster"
    stage_dir.mkdir(parents=True, exist_ok=True)
    report_path = stage_dir / "authorityd_cluster_report.json"
    helper = repo_root / "scripts" / "e2e" / "helpers" / "authorityd_cluster_e2e.py"
    _, duration_ms = require_ok(
        "rs36_authorityd_cluster",
        [
            sys.executable,
            "-IB",
            str(helper),
            "--fg",
            str(fg_bin),
            "--authorityd",
            str(authorityd_bin),
            "--work-dir",
            str(stage_dir / "live"),
            "--report-out",
            str(report_path),
        ],
        env=env,
        timeout=300,
    )
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    rejoin_term_matched = raw.get("rejoin_snapshot", {}).get("term") == raw.get("failover_term")
    doc_sha1 = raw.get("doctor_results", {}).get("sha1", {})
    doc_sha256 = raw.get("doctor_results", {}).get("sha256", {})
    pillar = {
        "passed": raw.get("status") == "ok",
        "duration_ms": duration_ms,
        "initial_leader": raw.get("initial_leader"),
        "failover_leader": raw.get("failover_leader"),
        "initial_term": raw.get("initial_term"),
        "failover_term": raw.get("failover_term"),
        "rejoin_term_matched": bool(rejoin_term_matched),
        "sha1_commits": raw.get("sha1_commits", 0),
        "sha256_commits": raw.get("sha256_commits", 0),
        "doctor_sha1_ok": bool(doc_sha1.get("doctor_ok")),
        "doctor_sha256_ok": bool(doc_sha256.get("doctor_ok")),
        "doctor_sha1_issues": int(doc_sha1.get("issues_count", 0)),
        "doctor_sha256_issues": int(doc_sha256.get("issues_count", 0)),
    }
    receipts.append({"pillar": "rs36_authorityd_cluster", "duration_ms": duration_ms, "report": pillar})
    return pillar


def run_pj3v_pillar(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    receipts: list[dict],
) -> dict[str, object]:
    stage_dir = work_dir / "pj3v_cross_repo_dedup"
    stage_dir.mkdir(parents=True, exist_ok=True)
    summary_path = stage_dir / "cross_repo_dedup_summary.json"
    ndjson_path = stage_dir / "cross_repo_dedup_receipts.ndjson"
    helper = repo_root / "scripts" / "e2e" / "helpers" / "cross_repo_dedup_e2e.py"
    _, duration_ms = require_ok(
        "pj3v_cross_repo_dedup",
        [
            sys.executable,
            "-IB",
            str(helper),
            "--repo-root",
            str(repo_root),
            "--fg",
            str(fg_bin),
            "--work",
            str(stage_dir / "run"),
            "--summary",
            str(summary_path),
            "--ndjson",
            str(ndjson_path),
        ],
        env=env,
        timeout=360,
    )
    raw = json.loads(summary_path.read_text(encoding="utf-8"))
    formats_summary: dict[str, object] = {}
    for fmt in ("sha1", "sha256"):
        entry = raw["formats"][fmt]
        refs = entry["refusals_verified"]
        formats_summary[fmt] = {
            "unshared_ab_bytes": int(entry["unshared_ab_bytes"]),
            "shared_ab_bytes": int(entry["shared_ab_bytes"]),
            "savings_bps": int(entry["savings_bps"]),
            "foreign_tenant_shared_bytes": int(entry["foreign_tenant_c_shared_bytes"]),
            "cross_tenant_probe_verified": bool(
                refs.get("cross_tenant_attach") and refs.get("cross_tenant_spoof")
            ),
            "all_refusals_verified": bool(all(refs.values())),
            "existence_oracle_indistinguishable": bool(entry["existence_oracle_indistinguishable"]),
            "git_fsck_strict_passed": bool(entry["repo_b_git_oracle"]["git_fsck_strict_passed"]),
            "gc_reclaimed_all": bool(
                entry["final_pool_objects"] == 0 and entry["gc_after_repo_b_freed_bytes"] > 0
            ),
            "gc_after_repo_b_freed_bytes": int(entry["gc_after_repo_b_freed_bytes"]),
        }
    pillar = {
        "passed": True,
        "duration_ms": duration_ms,
        "orphans": raw.get("orphans", []),
        "obligations_outstanding": raw.get("obligations_outstanding", 0),
        "sha1": formats_summary["sha1"],
        "sha256": formats_summary["sha256"],
    }
    receipts.append({"pillar": "pj3v_cross_repo_dedup", "duration_ms": duration_ms, "report": pillar})
    return pillar


def run_tapj_pillar(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    schema_gen_bin: pathlib.Path,
    chrome_bin: pathlib.Path,
    node_bin: pathlib.Path,
    bun_bin: pathlib.Path,
    tsc_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    receipts: list[dict],
) -> dict[str, object]:
    stage_dir = work_dir / "tapj_dweb_browser"
    stage_dir.mkdir(parents=True, exist_ok=True)
    report_path = stage_dir / "react_reference_report.json"

    _, schema_ms = require_ok(
        "tapj_schema_gen_check",
        [str(schema_gen_bin), "check", "--workspace-root", str(repo_root)],
        env=env,
        timeout=60,
    )
    _, sdk_tsc_ms = require_ok(
        "tapj_sdk_tsc",
        [str(tsc_bin), "--noEmit"],
        cwd=repo_root / "web" / "sdk",
        env=env,
        timeout=60,
    )
    _, sdk_test_ms = require_ok(
        "tapj_sdk_bun_test",
        [str(bun_bin), "test"],
        cwd=repo_root / "web" / "sdk",
        env=env,
        timeout=60,
    )
    _, react_tsc_ms = require_ok(
        "tapj_react_tsc",
        [str(tsc_bin), "--noEmit"],
        cwd=repo_root / "web" / "react-reference",
        env=env,
        timeout=60,
    )
    tapj_env = dict(env)
    react_nm = repo_root / "web" / "react-reference" / "node_modules"
    if react_nm.exists():
        resolved_nm = str(react_nm.resolve())
        existing_np = tapj_env.get("NODE_PATH", "")
        tapj_env["NODE_PATH"] = (
            f"{resolved_nm}:{existing_np}" if existing_np else resolved_nm
        )

    helper = repo_root / "scripts" / "e2e" / "helpers" / "react_reference_e2e.py"
    _, browser_ms = require_ok(
        "tapj_real_browser_e2e",
        [
            sys.executable,
            "-IB",
            str(helper),
            "--fg",
            str(fg_bin),
            "--chrome",
            str(chrome_bin),
            "--node",
            str(node_bin),
            "--repo-root",
            str(repo_root),
            "--work-dir",
            str(stage_dir / "live"),
            "--report-out",
            str(report_path),
        ],
        env=tapj_env,
        timeout=300,
    )
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    by_fmt: dict[str, dict[str, object]] = {}
    total_browser_errors = 0
    for item in raw.get("formats", []):
        fmt = item["format"]
        b = item["browser"]
        page_errs = len(b.get("pageErrors", []))
        rej_errs = len(b.get("unhandledRejections", []))
        console_errs = len(b.get("consoleErrors", []))
        net_errs = len(b.get("networkErrors", []))
        total_browser_errors += page_errs + rej_errs + console_errs + net_errs
        by_fmt[fmt] = {
            "passed": bool(b.get("passed")) and item.get("server_drained_exit") == 0,
            "server_drained_exit": item.get("server_drained_exit"),
            "page_error_count": page_errs,
            "unhandled_rejection_count": rej_errs,
            "console_error_count": console_errs,
            "network_error_count": net_errs,
            "issue_count_after_reload_retry": int(b.get("issueCountAfterReloadRetry", 0)),
            "read_only_fallback_active": bool(b.get("readOnlyFallbackActive")),
        }

    total_ms = schema_ms + sdk_tsc_ms + sdk_test_ms + react_tsc_ms + browser_ms
    pillar = {
        "passed": bool(raw.get("passed")) and total_browser_errors == 0,
        "duration_ms": total_ms,
        "schema_drift_clean": True,
        "sdk_tsc_and_unit_passed": True,
        "react_tsc_passed": True,
        "browser_console_and_network_errors": total_browser_errors,
        "orphans": raw.get("orphans", []),
        "obligations_outstanding": raw.get("obligations_outstanding", 0),
        "sha1": by_fmt.get("sha1", {}),
        "sha256": by_fmt.get("sha256", {}),
    }
    receipts.append({"pillar": "tapj_dweb_browser", "duration_ms": total_ms, "report": pillar})
    return pillar


def run_ckw6_pillar(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    work_dir: pathlib.Path,
    env: dict[str, str],
    receipts: list[dict],
) -> dict[str, object]:
    stage_dir = work_dir / "ckw6_autonomous_merge"
    stage_dir.mkdir(parents=True, exist_ok=True)
    summary_path = stage_dir / "autonomous_merge_summary.json"
    ndjson_path = stage_dir / "autonomous_merge_receipts.ndjson"
    helper = repo_root / "scripts" / "e2e" / "helpers" / "autonomous_merge_e2e.py"
    _, duration_ms = require_ok(
        "ckw6_autonomous_merge",
        [
            sys.executable,
            "-IB",
            str(helper),
            "--fg",
            str(fg_bin),
            "--work",
            str(stage_dir / "run"),
            "--summary",
            str(summary_path),
            "--ndjson",
            str(ndjson_path),
        ],
        env=env,
        timeout=360,
    )
    raw = json.loads(summary_path.read_text(encoding="utf-8"))
    by_fmt: dict[str, dict[str, object]] = {}
    for fmt in ("sha1", "sha256"):
        entry = raw["formats"][fmt]
        refs = entry["refusals"]
        by_fmt[fmt] = {
            "all_refusals_verified": bool(refs) and bool(all(refs.values())),
            "revocation_race_verified": bool(refs.get("mid_queue_sponsor_revocation_refused")),
            "target_move_race_verified": bool(refs.get("competing_target_advance_refused")),
            "sensitive_path_prompt_injection_verified": bool(
                refs.get("sensitive_path_prompt_injection_refused")
            ),
            "clean_atomic_landing": bool(entry.get("committed_tx_id"))
            and bool(entry.get("receipt_digest")),
            "cold_reopen_verified": bool(entry.get("cold_reopen_verified")),
            "idempotent_retry_recovered": bool(
                entry.get("lost_response_retry_recovered_identical_tx")
            ),
        }
    pillar = {
        "passed": True,
        "duration_ms": duration_ms,
        "orphans": raw.get("orphans", []),
        "obligations_outstanding": raw.get("obligations_outstanding", 0),
        "sha1": by_fmt["sha1"],
        "sha256": by_fmt["sha256"],
    }
    receipts.append({"pillar": "ckw6_autonomous_merge", "duration_ms": duration_ms, "report": pillar})
    return pillar


def validate_summary(summary: dict) -> None:
    if summary.get("schema_version") != 1:
        raise ValueError("invalid schema_version")
    if summary.get("bead") != "frankengit-zyut":
        raise ValueError("invalid bead")
    for key in ("fg_sha256", "authorityd_sha256"):
        before = summary.get(f"{key}_before")
        after = summary.get(f"{key}_after")
        if not isinstance(before, str) or len(before) != 64 or before != after:
            raise ValueError(f"binary drift or missing digest for {key}")
    if summary.get("orphans") != []:
        raise ValueError("non-empty campaign orphans")
    if summary.get("obligations_outstanding") != 0:
        raise ValueError("outstanding campaign obligations")

    pillars = summary.get("pillars")
    if not isinstance(pillars, dict):
        raise ValueError("missing pillars map")

    # 1. rs36 Clustered fgit-authorityd failover & split-brain checks
    rs36 = pillars.get("rs36_authorityd_cluster")
    if not isinstance(rs36, dict) or not rs36.get("passed"):
        raise ValueError("rs36 failover pillar missing or failed")
    if rs36.get("failover_leader") is None or rs36.get("failover_leader") == rs36.get("initial_leader"):
        raise ValueError("rs36 failover did not elect a distinct new leader")
    if int(rs36.get("failover_term", 0)) <= int(rs36.get("initial_term", 0)):
        raise ValueError("rs36 failover term did not strictly advance")
    if not rs36.get("rejoin_term_matched"):
        raise ValueError("rs36 leader rejoin WAL catchup term mismatch")
    if int(rs36.get("sha1_commits", 0)) < 6 or int(rs36.get("sha256_commits", 0)) < 6:
        raise ValueError("rs36 committed counts incomplete across SHA-1/SHA-256")
    if not (rs36.get("doctor_sha1_ok") and rs36.get("doctor_sha256_ok")):
        raise ValueError("rs36 fg doctor parity failed")

    # 2. pj3v Cross-repo dedup tenant isolation & GC checks
    pj3v = pillars.get("pj3v_cross_repo_dedup")
    if not isinstance(pj3v, dict) or not pj3v.get("passed"):
        raise ValueError("pj3v cross-repo dedup pillar missing or failed")
    for fmt in ("sha1", "sha256"):
        f = pj3v.get(fmt)
        if not isinstance(f, dict):
            raise ValueError(f"pj3v missing format {fmt}")
        if int(f.get("savings_bps", 0)) < 4000:
            raise ValueError(f"pj3v {fmt} savings_bps below 4000")
        if int(f.get("foreign_tenant_shared_bytes", 1)) != 0:
            raise ValueError(f"pj3v {fmt} leaked bytes across tenants")
        if not f.get("cross_tenant_probe_verified"):
            raise ValueError(f"pj3v {fmt} missing cross-tenant isolation probe")
        if not f.get("existence_oracle_indistinguishable"):
            raise ValueError(f"pj3v {fmt} existence-oracle probe failed")
        if not f.get("git_fsck_strict_passed"):
            raise ValueError(f"pj3v {fmt} pinned git fsck --strict failed")
        if not f.get("gc_reclaimed_all"):
            raise ValueError(f"pj3v {fmt} pool GC failed to reclaim all unreferenced bytes")

    # 3. tapj D-WEB TS SDK + React 19 live browser checks
    tapj = pillars.get("tapj_dweb_browser")
    if not isinstance(tapj, dict) or not tapj.get("passed"):
        raise ValueError("tapj D-WEB browser pillar missing or failed")
    if not (
        tapj.get("schema_drift_clean")
        and tapj.get("sdk_tsc_and_unit_passed")
        and tapj.get("react_tsc_passed")
    ):
        raise ValueError("tapj SDK/schema/typecheck gates incomplete")
    if int(tapj.get("browser_console_and_network_errors", 1)) != 0:
        raise ValueError("tapj browser reported console/network/page errors (> 0)")
    for fmt in ("sha1", "sha256"):
        f = tapj.get(fmt)
        if not isinstance(f, dict) or not f.get("passed"):
            raise ValueError(f"tapj {fmt} browser suite failed")
        if int(f.get("page_error_count", 1)) != 0 or int(f.get("unhandled_rejection_count", 1)) != 0:
            raise ValueError(f"tapj {fmt} page errors or unhandled rejections > 0")
        if int(f.get("issue_count_after_reload_retry", 0)) != 1 or not f.get("read_only_fallback_active"):
            raise ValueError(f"tapj {fmt} reload retry or read-only fallback assertion failed")

    # 4. ckw6 Autonomous merge revocation & race checks
    ckw6 = pillars.get("ckw6_autonomous_merge")
    if not isinstance(ckw6, dict) or not ckw6.get("passed"):
        raise ValueError("ckw6 autonomous merge pillar missing or failed")
    for fmt in ("sha1", "sha256"):
        f = ckw6.get(fmt)
        if not isinstance(f, dict):
            raise ValueError(f"ckw6 missing format {fmt}")
        if not f.get("revocation_race_verified"):
            raise ValueError(f"ckw6 {fmt} omitted mid-queue revocation race check")
        if not f.get("target_move_race_verified"):
            raise ValueError(f"ckw6 {fmt} omitted concurrent target-branch move race check")
        if not f.get("all_refusals_verified"):
            raise ValueError(f"ckw6 {fmt} incomplete refusal controls")
        if not (
            f.get("clean_atomic_landing")
            and f.get("cold_reopen_verified")
            and f.get("idempotent_retry_recovered")
        ):
            raise ValueError(f"ckw6 {fmt} atomic landing / cold reopen / retry check failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--authorityd", required=True)
    parser.add_argument("--schema-gen", required=True)
    parser.add_argument("--chrome", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--bun", required=True)
    parser.add_argument("--tsc", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    fg_bin = pathlib.Path(args.fg).resolve()
    authorityd_bin = pathlib.Path(args.authorityd).resolve()
    schema_gen_bin = pathlib.Path(args.schema_gen).resolve()
    chrome_bin = pathlib.Path(args.chrome).resolve()
    node_bin = pathlib.Path(args.node).resolve()
    bun_bin = pathlib.Path(args.bun).resolve()
    tsc_bin = pathlib.Path(args.tsc).resolve()
    work_dir = pathlib.Path(args.work).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    fg_sha_before = sha256_file(fg_bin)
    authd_sha_before = sha256_file(authorityd_bin)

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    receipts: list[dict] = []

    rs36 = run_rs36_pillar(repo_root, fg_bin, authorityd_bin, work_dir, env, receipts)
    pj3v = run_pj3v_pillar(repo_root, fg_bin, work_dir, env, receipts)
    tapj = run_tapj_pillar(
        repo_root,
        fg_bin,
        schema_gen_bin,
        chrome_bin,
        node_bin,
        bun_bin,
        tsc_bin,
        work_dir,
        env,
        receipts,
    )
    ckw6 = run_ckw6_pillar(repo_root, fg_bin, work_dir, env, receipts)

    fg_sha_after = sha256_file(fg_bin)
    authd_sha_after = sha256_file(authorityd_bin)

    all_orphans = (
        list(pj3v.get("orphans", []))
        + list(tapj.get("orphans", []))
        + list(ckw6.get("orphans", []))
    )
    obligations_outstanding = (
        int(pj3v.get("obligations_outstanding", 0))
        + int(tapj.get("obligations_outstanding", 0))
        + int(ckw6.get("obligations_outstanding", 0))
    )

    summary = {
        "schema_version": 1,
        "bead": "frankengit-zyut",
        "fg_bin": str(fg_bin),
        "fg_sha256_before": fg_sha_before,
        "fg_sha256_after": fg_sha_after,
        "authorityd_bin": str(authorityd_bin),
        "authorityd_sha256_before": authd_sha_before,
        "authorityd_sha256_after": authd_sha_after,
        "orphans": all_orphans,
        "obligations_outstanding": obligations_outstanding,
        "pillars": {
            "rs36_authorityd_cluster": rs36,
            "pj3v_cross_repo_dedup": pj3v,
            "tapj_dweb_browser": tapj,
            "ckw6_autonomous_merge": ckw6,
        },
    }
    validate_summary(summary)

    summary_path = pathlib.Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ndjson_path = pathlib.Path(args.ndjson)
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    with ndjson_path.open("w", encoding="utf-8") as fh:
        for row in receipts:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
