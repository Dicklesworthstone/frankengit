#!/usr/bin/env python3
"""Independent semantic and cost failure replay through the real benchmark consumer (frankengit-gzlq).

Drives the real `perf_targets.py` benchmark consumer against a disposable `fg`
binary and pinned sandboxed Git 2.54.0, independently recalculates transport
and storage accounting from raw observations, exercises a separate near-ceiling
paginated query trial, replays all nine required single-field mutations against
real captured observations, and verifies explicit no-credit on interrupted runs.
"""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import copy
from fractions import Fraction
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import perf_targets as pt  # noqa: E402
import perf_transport as transport  # noqa: E402

TARGET_ROWS = ("PERF-001", "PERF-002", "PERF-007", "PERF-008", "PERF-009", "PERF-010")
REQUIRED_MUTATIONS = (
    "swapped_refs",
    "reordered_pages",
    "stale_files",
    "wrong_byte_spans",
    "duplicate_packets",
    "unrelated_exit_101",
    "altered_helper",
    "changed_wire_framing",
    "partial_samples",
)


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def replay_latency(values: list) -> list[pt.Sample]:
    """Recover decimal milliseconds before the integer conversion to microseconds."""
    if not isinstance(values, list) or not values:
        raise AssertionError("missing latency observations")
    result = []
    for value in values:
        if type(value) not in (int, float) or value < 0 or (type(value) is float and not math.isfinite(value)):
            raise AssertionError("invalid latency observation")
        # Fraction(1.001) uses the binary approximation, which floors to
        # 1,000 microseconds and can turn a strictly slower pair into a tie.
        result.append(value if type(value) is int else Fraction(str(value)))
    return result


def check_sample_rows(report: dict, samples: list[dict]) -> None:
    """A digest binds bytes. Also check which measurements those bytes describe."""
    rows = report["rows"]
    if len(rows) != len(pt.WORKLOADS) or {row["id"] for row in rows} != pt.WORKLOADS.keys():
        raise AssertionError("missing or duplicate benchmark target")
    controls = report["e_process_aa_gates"]
    digest = report.get("fgit_benchmark_sha256")
    if digest is not None and (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise AssertionError("invalid native evaluator digest")
    evaluator = "fgit-benchmark-binary" if digest else "exact-integer-mirror"
    alarms = 0
    eligible = set()
    for row, sample in zip(rows, samples, strict=True):
        if (sample["schema"] != "frankengit.perf_target_sample.v1" or sample["row_id"] != row["id"]
                or sample["sha"] != report["sha"] or sample["fg_sha256"] != report["fg_sha256"]):
            raise AssertionError("sample identity differs from report")
        workload = pt.WORKLOADS[row["id"]]
        if (row["unit"] != workload.unit or row["object_format"] != workload.object_format
                or type(row["oracle_ok"]) is not bool):
            raise AssertionError(f"{row['id']} control eligibility differs from workload")
        for field in ("raw_samples_a1", "raw_samples_a2", "verdict", "stats", "timing_credit_allowed",
                      "measured_corpus", "object_format", "evidence_class", "oracle_ok", "threshold_ok",
                      "unit", "limits", "e_process_aa_gate"):
            # JSON distinguishes booleans from integer 0 and 1, unlike Python equality.
            if json.dumps(sample[field], sort_keys=True) != json.dumps(row[field], sort_keys=True):
                raise AssertionError(f"{row['id']} {field} differs between samples and report")
        if json.dumps(sample.get("extra", {}), sort_keys=True) != json.dumps(row["extra"], sort_keys=True):
            raise AssertionError(f"{row['id']} observations differ between samples and report")
        control = row["e_process_aa_gate"]
        if json.dumps(control, sort_keys=True) != json.dumps(controls.get(row["id"]), sort_keys=True):
            raise AssertionError("A/A control summary differs from sample")
        # Recompute the numeric verdict from the observations rather than trusting
        # a matching report/sample pair that may share a stale control receipt.
        expected = None
        if workload.unit in ("ms", "s") and row["oracle_ok"]:
            a1 = replay_latency(row["raw_samples_a1"])
            a2 = replay_latency(row["raw_samples_a2"])
            if len(a1) != len(a2):
                raise AssertionError("unbalanced latency observations")
            pairs = dict(row, raw_samples_a1=a1, raw_samples_a2=a2)
            expected = pt.compute_e_process_aa_gates([pairs])[row["id"]]
        if expected is None:
            if control is not None or row["verdict"] == "UNSTABLE_CONTROL":
                raise AssertionError("A/A control attached to ineligible row")
            if row["timing_credit_allowed"] is not row["oracle_ok"]:
                raise AssertionError("timing credit inconsistent with oracle")
            continue
        eligible.add(row["id"])
        if not isinstance(control, dict) or any(
            key != "evaluator" and (key not in control or json.dumps(control[key]) != json.dumps(value))
            for key, value in expected.items()
        ):
            raise AssertionError(f"{row['id']} A/A control disagrees with raw pairs")
        if control.get("evaluator") != evaluator:
            raise AssertionError(f"{row['id']} evaluator differs from campaign")
        if digest:
            fmt, oid = pt._gate_identity(row, report["sha"])
            tag = row["id"].lower()
            expected_links = dict(object_format=fmt, git_sha=oid, evidence_id=f"ev-eproc-{tag}",
                                  trace_id=f"trace-eproc-{tag}")
            card = control.get("galaxy_brain_card")
            links = card.get("evidence_links") if isinstance(card, dict) else None
            if (not isinstance(links, dict) or card.get("card_kind") != "e_fdr"
                    or any(links.get(k) != v for k, v in expected_links.items())):
                raise AssertionError(f"{row['id']} evaluator evidence belongs to another control")
        alarm = expected["verdict"] == "regression_detected"
        if (row["verdict"] == "UNSTABLE_CONTROL") != alarm or row["timing_credit_allowed"] is not (not alarm):
            raise AssertionError("A/A control inconsistent with timing credit")
        alarms += int(alarm)
    if set(controls) != eligible or type(report["e_process_aa_failures"]) is not int or report["e_process_aa_failures"] != alarms:
        raise AssertionError("wrong A/A control coverage or failure count")


def run_benchmark_consumer(
    fg_bin: Path,
    out_json: Path,
    out_ndjson: Path,
    *,
    smoke: bool,
    strict: bool,
) -> tuple[int, dict[str, Any], list[dict[str, Any]], str]:
    cmd = [
        sys.executable,
        str(HERE / "perf_targets.py"),
        "--fg",
        str(fg_bin),
        "--repo-root",
        str(REPO_ROOT),
        "--out-json",
        str(out_json),
        "--out-ndjson",
        str(out_ndjson),
    ]
    if smoke:
        cmd.append("--smoke")
    if strict:
        cmd.append("--strict-thresholds")
    # Give the consumer time to drain its own session leaders before escalating.
    proc = transport.capture(cmd, timeout=600, terminate_grace=90)
    if not out_json.exists() or not out_ndjson.exists():
        raise RuntimeError(
            f"perf_targets.py failed ({proc.returncode})\nSTDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
        )
    report = json.loads(out_json.read_text(encoding="utf-8"))
    if (report.get("oracle_failures") != 0 or report.get("e_process_aa_failures") != 0
            or proc.returncode != int(report["active_threshold_failures"] > 0)
            or report.get("gzl_smoke_mode") is not smoke
            or report.get("samples_sha256") != sha256_file(out_ndjson)):
        raise RuntimeError(f"unqualified benchmark consumer output: {proc.stderr[-600:]!r}")
    samples = [json.loads(line) for line in out_ndjson.read_text(encoding="utf-8").splitlines() if line.strip()]
    check_sample_rows(report, samples)
    return proc.returncode, report, samples, proc.stdout.decode()


def check_storage_components(snapshot: dict) -> None:
    parts = snapshot["components"]
    if set(parts) != set(pt.ladder.STORAGE_COMPONENTS):
        raise AssertionError("unexpected storage components")
    for field in ("regular_inodes", "logical_bytes", "allocated_bytes"):
        values = [part[field] for part in parts.values()]
        if (any(type(x) is not int or x < 0 for x in values)
                or type(snapshot[field]) is not int or sum(values) != snapshot[field]):
            raise AssertionError(f"storage component mismatch for {field}")


def check_restore_samples(restores: list[dict], a1: list, a2: list) -> None:
    observations = [(n, i, value) for n, samples in enumerate((a1, a2), 1)
                    for i, value in enumerate(samples)]
    if len(restores) != len(observations):
        raise AssertionError("missing restore samples")
    for op, (n, i, value) in zip(restores, observations, strict=True):
        phases = [op[k] for k in ("export_ms", "verify_ms", "restore_ms")]
        if (any(type(t) is not int or t < 0 for t in (*phases, op["rto_ms"], op["pass"], op["iteration"], value))
                or (op["pass"], op["iteration"], op["rto_ms"]) != (n, i, value)
                or sum(phases) != value):
            raise AssertionError("restore latency differs from the timed phases")
        check_storage_components(op["storage_at_close"])
        check_storage_components(op["storage_after_readback"])


def check_storage_samples(footprints: list[dict], a1: list, a2: list) -> list[dict]:
    if len(footprints) != 2:
        raise AssertionError("expected one storage measurement per pass")
    accounting = []
    for n, (fp, values) in enumerate(zip(footprints, (a1, a2), strict=True), 1):
        check_storage_components(fp["after_import"])
        check_storage_components(fp["fg_store"])
        stored = fp["fg_store"]["logical_bytes"]
        packed = fp["packed_git_objects"]["logical_bytes"]
        if (type(fp["pass"]) is not int or fp["pass"] != n
                or type(packed) is not int or packed <= 0 or stored <= 0):
            raise AssertionError("invalid storage pass or logical byte count")
        exact_amp = Fraction(100 * stored, packed)
        # The report serializes percentage samples as JSON numbers for display.
        if len(values) != 1 or type(values[0]) not in (int, float) or values[0] != float(exact_amp):
            raise AssertionError("storage amplification differs from logical byte counts")
        accounting.append({"pass": n, "fg_logical_bytes": stored, "packed_git_logical_bytes": packed,
                           "recomputed_amplification_pct": round(float(exact_amp), 4)})
    return accounting


def independently_verify_report(report: dict[str, Any], fg_sha256: str) -> dict[str, Any]:
    """Independently check raw accounting, ratios, oracle verdicts, and provenance."""
    if report.get("fg_sha256") != fg_sha256:
        raise AssertionError("report fg_sha256 mismatch")
    if report.get("oracle_failures") != 0:
        raise AssertionError(f"clean benchmark run had oracle_failures={report.get('oracle_failures')}")
    by_id = {row["id"]: row for row in report["rows"]}
    summary: dict[str, Any] = {}

    for row_id in TARGET_ROWS:
        if row_id not in by_id:
            raise AssertionError(f"missing required target row {row_id}")
        row = by_id[row_id]
        if not row.get("oracle_ok") or not row.get("timing_credit_allowed"):
            raise AssertionError(f"{row_id} did not pass oracle/timing_credit_allowed")
        a1 = row["raw_samples_a1"]
        a2 = row["raw_samples_a2"]
        if not a1 or not a2 or len(a1) != len(a2):
            raise AssertionError(f"{row_id} has unbalanced A/A samples: {len(a1)} vs {len(a2)}")

        row_summary: dict[str, Any] = {
            "verdict": row["verdict"],
            "evidence_class": row.get("evidence_class"),
            "raw_samples_a1": a1,
            "raw_samples_a2": a2,
            "p50": row["stats"]["p50"],
            "p95": row["stats"]["p95"],
            "p99": row["stats"]["p99"],
        }

        if row_id == "PERF-001":
            direct = row["extra"]["direct_clones"]
            for n, samples in enumerate((a1, a2), 1):
                if [x["clone_ms"] for x in direct if x["pass"] == n] != samples:
                    raise AssertionError("cold clone latency differs from direct listener samples")

        if row_id == "PERF-007":
            def key(entry):
                return entry["pass"], entry["object_format"]

            pages = row["extra"]["paginated"]
            restored = by_id["PERF-009"]["extra"]["paginated_restores"]
            snapshots = {(x["pass"], x["forge"]["object_format"]): x["forge"] for x in restored}
            if (len(restored) != 4 or len(pages) != 4 or sorted(map(key, pages)) !=
                    [(n, fmt) for n in (1, 2) for fmt in ("sha1", "sha256")]):
                raise AssertionError("missing dual-hash A/A page traversal")
            for observation in pages:
                recovered = snapshots[key(observation)]
                for field in ("snapshot_token", "issue_count", "pr_count", "issue_sha256", "pr_sha256"):
                    if observation[field] != recovered[field]:
                        raise AssertionError(f"restored forge differs on {field}")
                for sample in (observation, recovered):
                    if (sample["limit"] != 25 or sample["issue_count"] != 128 or sample["pr_count"] != 26
                            or len(sample["issue_page_ms"]) != 6 or len(sample["pr_page_ms"]) != 2):
                        raise AssertionError("wrong page workload or pooled latency samples")

        if row_id == "PERF-008":
            pairs = row["extra"]["index_pairs"]
            if any(sum(x["pass"] == n for x in pairs) != len(a1) for n in (1, 2)) or len(a1) < 2:
                raise AssertionError("unbalanced index build and refresh")
            for pair in pairs:
                for stage in ("genesis", "refresh"):
                    op = pair[stage]
                    metrics = op["measurements"]
                    if op["lag_ms"] != metrics["index"]["elapsed_ms"] + metrics["symbol-index"]["elapsed_ms"]:
                        raise AssertionError("index lag includes work outside activation")

        # Independently recalculate PERF-002 raw HTTP egress ratio from recorded byte totals.
        if row_id == "PERF-002":
            obs_list = row["extra"].get("observations", [])
            if len(obs_list) < 2:
                raise AssertionError("PERF-002 missing paired A1/A2 observations")
            recomputed: list[dict[str, Any]] = []
            for obs in obs_list:
                fg_obs = obs["fg"]
                up_obs = obs["upstream_same_requests"]
                fg_b = int(fg_obs["http_bytes"])
                up_b = int(up_obs["http_bytes"])
                if fg_b <= 0 or up_b <= 0:
                    raise AssertionError("PERF-002 non-positive HTTP byte count")
                reqs_detail = fg_obs.get("requests_detail", [])
                if not reqs_detail or len(reqs_detail) != int(fg_obs["requests"]):
                    raise AssertionError("PERF-002 requests_detail length mismatch")
                sum_http = sum(int(m["http_bytes"]) for m in reqs_detail)
                sum_parts = sum(
                    int(m["header_bytes"]) + int(m["body_bytes"]) + int(m["transfer_framing_bytes"])
                    for m in reqs_detail
                )
                if sum_http != fg_b or sum_parts != fg_b:
                    raise AssertionError(
                        f"PERF-002 raw HTTP accounting mismatch: fg_b={fg_b} sum_http={sum_http} sum_parts={sum_parts}"
                    )
                exact_pct = Fraction(fg_b * 100, up_b)
                recorded_pct = Fraction(str(obs["same_request_ratio_pct"]))
                if abs(exact_pct - recorded_pct) > Fraction(1, 1000):
                    raise AssertionError(f"PERF-002 ratio drift: recomputed={float(exact_pct)} recorded={float(recorded_pct)}")
                recomputed.append(
                    {
                        "pass": obs["pass"],
                        "source_tip": obs["source_tip"],
                        "objects": int(obs["objects"]),
                        "fg_requests": len(reqs_detail),
                        "fg_http_bytes": fg_b,
                        "upstream_http_bytes": up_b,
                        "fg_client_pack_bytes": fg_obs.get("client_pack_bytes"),
                        "recomputed_ratio_pct": round(float(exact_pct), 4),
                    }
                )
            row_summary["independent_transport_accounting"] = recomputed

            for n, samples in enumerate((a1, a2), 1):
                ratios = [x["same_request_ratio_pct"] for x in obs_list if x["pass"] == n]
                if samples != ratios:
                    raise AssertionError("PERF-002 samples differ from matched HTTP exchanges")

        if row_id == "PERF-009":
            check_restore_samples(row["extra"]["restores"], a1, a2)

        # Independently recalculate PERF-010 raw logical storage amplification from recorded totals.
        if row_id == "PERF-010":
            fps = row["extra"].get("footprints", [])
            row_summary["independent_storage_accounting"] = check_storage_samples(fps, a1, a2)

        summary[row_id] = row_summary

    return summary


def run_near_ceiling_trial(fg_bin: Path, work: Path) -> dict[str, Any]:
    """Separate real near-state-ceiling paginated forge query trial under actual limits."""
    store_root = work / "near-ceiling-store"
    tenant = "21" * 16
    repo = "22" * 16
    actor = "23" * 16
    issue_count = 128

    def fg_cmd(args: list[str], *, allow_fail: bool = False) -> tuple[int, str, str, int]:
        t0 = time.monotonic_ns()
        proc = subprocess.run([str(fg_bin), *args], capture_output=True, text=True, timeout=60)
        ms = max(1, (time.monotonic_ns() - t0) // 1_000_000)
        if not allow_fail and proc.returncode != 0:
            raise RuntimeError(f"fg {' '.join(args)} failed ({proc.returncode}): {proc.stderr}")
        return proc.returncode, proc.stdout, proc.stderr, ms

    fg_cmd(["init", str(store_root), tenant, repo, "sha1"])
    expected_issues: list[dict[str, Any]] = []
    for n in range(1, issue_count + 1):
        title = f"near-ceiling-issue-{n:04d}"
        fg_cmd([
            "issue", "open", str(store_root), tenant, repo, str(n),
            "--trusted-local", "--principal", actor,
            "--idempotency-key", f"nc-issue-{n:04d}",
            "--expected-version", "0",
            "--title", title,
            "--body", f"body {n:04d}",
        ])
        expected_issues.append({"number": n, "version": 1, "state": "open", "title": title})

    # Timed paginated reads (outside setup and outside verification!).
    page1_times: list[int] = []
    page2_times: list[int] = []
    page1_doc: dict[str, Any] | None = None
    page2_doc: dict[str, Any] | None = None
    for _ in range(3):
        _, out1, _, ms1 = fg_cmd([
            "issue", "list", str(store_root), tenant, repo,
            "--trusted-local", "--after", "0", "--limit", "100",
        ])
        page1_times.append(ms1)
        page1_doc = json.loads(out1)

        _, out2, _, ms2 = fg_cmd([
            "issue", "list", str(store_root), tenant, repo,
            "--trusted-local", "--after", "100", "--limit", "100",
            "--expected-head", str(page1_doc["snapshot_token"]),
        ])
        page2_times.append(ms2)
        page2_doc = json.loads(out2)

    assert page1_doc is not None and page2_doc is not None
    if page1_doc.get("count") != 100 or page1_doc.get("has_more") is not True or page1_doc.get("next_after") != 100:
        raise AssertionError(f"unexpected page1 envelope: {page1_doc}")
    if page2_doc.get("count") != issue_count - 100 or page2_doc.get("has_more") is not False:
        raise AssertionError(f"unexpected page2 envelope: {page2_doc}")

    observed_numbers = [i["number"] for i in page1_doc["issues"]] + [i["number"] for i in page2_doc["issues"]]
    if observed_numbers != list(range(1, issue_count + 1)):
        raise AssertionError("paginated near-ceiling order/completeness mismatch")

    # Actual boundary refusal at --limit 101.
    rc101, out101, err101, _ = fg_cmd(
        ["issue", "list", str(store_root), tenant, repo, "--trusted-local", "--after", "0", "--limit", "101"],
        allow_fail=True,
    )
    errs101 = pt.verify_perf007_limit_refusal("issues", rc101, out101, err101)
    if errs101:
        raise AssertionError(f"real --limit 101 refusal check failed: {errs101}")

    return {
        "issues_created": issue_count,
        "page1_count": page1_doc["count"],
        "page2_count": page2_doc["count"],
        "limit_101_refused": True,
        "page1_stats_ms": pt.summarize_samples(page1_times),
        "page2_stats_ms": pt.summarize_samples(page2_times),
        "captured_page1": page1_doc,
        "expected_page1": expected_issues[:100],
        "tenant": tenant,
        "repo": repo,
        "store_root": str(store_root),
    }


def capture_live_context_packet(fg_bin: Path, git: transport.PinnedGit, work: Path) -> tuple[str, dict[str, Any]]:
    """Capture a real live `fg search --context` packet and independent ground truth for mutation replay."""
    src = git.work / "ctx-src"
    src.mkdir()
    git.run(["init", "-q", "-b", "main", str(src)])
    blob_text = "pub fn anchor_token_gzlq() -> u64 { 42 }\n// café-utf8-marker\n"
    blob_bytes = blob_text.encode("utf-8")
    (src / "lib.rs").write_bytes(blob_bytes)
    env = {
        "GIT_AUTHOR_NAME": "Replay",
        "GIT_AUTHOR_EMAIL": "replay@example.invalid",
        "GIT_COMMITTER_NAME": "Replay",
        "GIT_COMMITTER_EMAIL": "replay@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-10T00:00:00+0000",
        "GIT_COMMITTER_DATE": "2026-12-10T00:00:00+0000",
    }
    git.run(["add", "lib.rs"], cwd=src, env=env)
    git.run(["commit", "-qm", "seed context packet"], cwd=src, env=env)
    _, raw_refs, _, _ = git.run(
        ["for-each-ref", "--format=%(refname)\t%(objectname)\t%(symref)"],
        cwd=src,
    )
    _, head_oid, _, _ = git.run(["rev-parse", "HEAD"], cwd=src)
    head_oid = head_oid.strip()
    expected_root_tree, expected_blobs = pt.git_commit_blobs(git, src / ".git", head_oid)
    blob_oid = expected_blobs[b"lib.rs"][0]

    store = work / "ctx-store"
    tenant, repo, actor = "31" * 16, "32" * 16, "33" * 16
    subprocess.run([str(fg_bin), "init", str(store), tenant, repo, "sha1"], check=True, capture_output=True)
    subprocess.run(
        [str(fg_bin), "import", str(store), tenant, repo, actor, "ctx-seed", str(src / ".git")],
        check=True,
        capture_output=True,
    )
    lex_out = subprocess.run(
        [str(fg_bin), "index", str(store), tenant, repo, "sha1", "refs/heads/main", "build", "genesis"],
        check=True,
        capture_output=True,
        text=True,
    )
    sym_out = subprocess.run(
        [str(fg_bin), "symbol-index", str(store), tenant, repo, "sha1", "refs/heads/main", "build", "genesis"],
        check=True,
        capture_output=True,
        text=True,
    )
    lex_gen, lex_errs = pt.parse_index_activation(
        pt.parse_json_line(lex_out.stdout, "fg index"),
        expected_type="index_activation",
        expected_commit=head_oid,
        expected_root_tree=expected_root_tree,
    )
    sym_gen, sym_errs = pt.parse_index_activation(
        pt.parse_json_line(sym_out.stdout, "fg symbol-index"),
        expected_type="symbol_index_activation",
        expected_commit=head_oid,
        expected_root_tree=expected_root_tree,
    )
    assert not lex_errs and lex_gen is not None, f"lexical activation errors: {lex_errs}"
    assert not sym_errs and sym_gen is not None, f"symbol activation errors: {sym_errs}"

    term_bytes = b"anchor_token_gzlq"
    term_hex = term_bytes.hex()
    ctx_proc = subprocess.run(
        [
            str(fg_bin), "search", "--context", str(store), tenant, repo,
            "--trusted-local", "--object-format", "sha1",
            "ref=refs/heads/main",
            f"term_hex={term_hex}",
            f"symbol_name_hex={term_hex}",
            "symbol_match=prefix",
            "symbol_policy=required",
            "context_selection=context-weighted-rrf-q16-v1",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    packet_text = ctx_proc.stdout
    ground_truth = {
        "src_raw_refs": f"HEAD\t{head_oid}\trefs/heads/main\n" + raw_refs,
        "tenant": tenant,
        "repo": repo,
        "head_oid": head_oid,
        "root_tree": expected_root_tree,
        "blob_oid": blob_oid,
        "expected_blobs": expected_blobs,
        "lex_gen": lex_gen,
        "sym_gen": sym_gen,
        "term_bytes": term_bytes,
    }
    return packet_text, ground_truth


def replay_nine_mutations(
    report: dict[str, Any],
    near_ceiling: dict[str, Any],
    ctx_packet_text: str,
    ctx_truth: dict[str, Any],
    git: transport.PinnedGit,
    work: Path,
) -> dict[str, Any]:
    """Replay all 9 single-field mutations preserving lengths/totals/timing and verify refusal."""
    results: dict[str, Any] = {}

    # 1. swapped_refs (PERF-001): swap two real OIDs preserving exact ref count and string lengths.
    oid_a = ctx_truth["head_oid"]
    oid_b = ctx_truth["blob_oid"]
    src_raw = f"HEAD\t{oid_a}\trefs/heads/main\nrefs/heads/main\t{oid_a}\t\nrefs/tags/v1\t{oid_b}\t\n"
    adv_ok = f"ref: refs/heads/main\tHEAD\n{oid_a}\tHEAD\n{oid_a}\trefs/heads/main\n{oid_b}\trefs/tags/v1\n"
    clone_ok = (
        f"HEAD\t{oid_a}\trefs/heads/main\nrefs/heads/main\t{oid_a}\t\n"
        f"refs/remotes/origin/HEAD\t{oid_a}\trefs/remotes/origin/main\n"
        f"refs/remotes/origin/main\t{oid_a}\t\nrefs/tags/v1\t{oid_b}\t\n"
    )
    adv_swapped = f"ref: refs/heads/main\tHEAD\n{oid_b}\tHEAD\n{oid_b}\trefs/heads/main\n{oid_a}\trefs/tags/v1\n"
    clone_swapped = (
        f"HEAD\t{oid_b}\trefs/heads/main\nrefs/heads/main\t{oid_b}\t\n"
        f"refs/remotes/origin/HEAD\t{oid_b}\trefs/remotes/origin/main\n"
        f"refs/remotes/origin/main\t{oid_b}\t\nrefs/tags/v1\t{oid_a}\t\n"
    )
    assert len(adv_ok) == len(adv_swapped)
    clean_p1 = pt.verify_perf001_ref_parity(src_raw, adv_ok, clone_ok, {oid_a, oid_b}, {oid_a, oid_b}, oid_width=40, local_head_oid=oid_a)
    bad_p1 = pt.verify_perf001_ref_parity(src_raw, adv_swapped, clone_swapped, {oid_a, oid_b}, {oid_a, oid_b}, oid_width=40, local_head_oid=oid_b)
    assert clean_p1 == [] and len(bad_p1) > 0
    results["swapped_refs"] = {"row": "PERF-001", "refused": True, "discrepancy": pt.bound_discrepancies(bad_p1)[0]}

    # 2. reordered_pages (PERF-007): swap first two real issues from near-ceiling page1 preserving exact length.
    page1_clean = copy.deepcopy(near_ceiling["captured_page1"])
    page1_reordered = copy.deepcopy(page1_clean)
    page1_reordered["issues"][0], page1_reordered["issues"][1] = page1_reordered["issues"][1], page1_reordered["issues"][0]
    assert len(json.dumps(page1_clean)) == len(json.dumps(page1_reordered))
    clean_p7 = pt.verify_perf007_issue_page(
        page1_clean, near_ceiling["expected_page1"],
        tenant_id=near_ceiling["tenant"], repo_id=near_ceiling["repo"], object_format="sha1", next_after=100,
    )
    bad_p7 = pt.verify_perf007_issue_page(
        page1_reordered, near_ceiling["expected_page1"],
        tenant_id=near_ceiling["tenant"], repo_id=near_ceiling["repo"], object_format="sha1", next_after=100,
    )
    assert clean_p7 == [] and len(bad_p7) > 0
    results["reordered_pages"] = {"row": "PERF-007", "refused": True, "discrepancy": pt.bound_discrepancies(bad_p7)[0]}

    # 3 & 4. stale_files & wrong_byte_spans (PERF-008): mutate real captured `fg search --context` packet!
    ctx_doc = json.loads(ctx_packet_text)
    p8_kwargs = dict(
        expected_tenant=ctx_truth["tenant"],
        expected_repo=ctx_truth["repo"],
        expected_format="sha1",
        expected_ref="refs/heads/main",
        expected_commit=ctx_truth["head_oid"],
        expected_root_tree=ctx_truth["root_tree"],
        expected_lex_gen=ctx_truth["lex_gen"],
        expected_sym_gen=ctx_truth["sym_gen"],
        expected_blobs=ctx_truth["expected_blobs"],
        expected_term_bytes=ctx_truth["term_bytes"],
    )
    clean_p8 = pt.verify_perf008_context_packet(ctx_packet_text, ctx_packet_text, **p8_kwargs)
    assert clean_p8 == [], f"clean real context packet failed verification: {clean_p8}"

    stale_doc = copy.deepcopy(ctx_doc)
    stale_doc["files"][0]["blob"] = ("0" if ctx_truth["blob_oid"][0] != "0" else "1") + ctx_truth["blob_oid"][1:]
    stale_text = json.dumps(stale_doc)
    bad_stale = pt.verify_perf008_context_packet(stale_text, stale_text, **p8_kwargs)
    assert len(bad_stale) > 0
    results["stale_files"] = {"row": "PERF-008", "refused": True, "discrepancy": pt.bound_discrepancies(bad_stale)[0]}

    span_doc = copy.deepcopy(ctx_doc)
    hits = span_doc["retrieval"]["content"]["hits"]
    assert hits and hits[0]["spans"], "captured context packet expected content hit spans"
    hits[0]["spans"][0]["byte_offset"] = int(hits[0]["spans"][0]["byte_offset"]) + 3
    span_text = json.dumps(span_doc)
    bad_span = pt.verify_perf008_context_packet(span_text, span_text, **p8_kwargs)
    assert len(bad_span) > 0
    results["wrong_byte_spans"] = {"row": "PERF-008", "refused": True, "discrepancy": pt.bound_discrepancies(bad_span)[0]}

    # 5. duplicate_packets (PERF-002): duplicate ACK pkt-line in protocol-v2 fetch response.
    def pkt(payload: bytes) -> bytes:
        return f"{len(payload) + 4:04x}".encode() + payload

    pack = b"PACK" + (2).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"\x00" * 20
    oid_bytes = ctx_truth["head_oid"].encode("ascii")
    dup_body = (
        pkt(b"acknowledgments\n")
        + pkt(b"ACK " + oid_bytes + b" ready\n")
        + pkt(b"ACK " + oid_bytes + b" ready\n")
        + b"0001"
        + pkt(b"packfile\n")
        + pkt(b"\x01" + pack)
        + b"0000"
    )
    try:
        transport.fetch_counts(dup_body)
        raise AssertionError("duplicate_packets did not fail")
    except transport.Incomplete as err:
        results["duplicate_packets"] = {"row": "PERF-002", "refused": True, "discrepancy": str(err)}

    # 6. unrelated_exit_101 (PERF-007): exit 2 with unrelated message.
    bad_101 = pt.verify_perf007_limit_refusal("issues", 2, "", "fg: unrelated I/O error")
    assert len(bad_101) > 0
    results["unrelated_exit_101"] = {"row": "PERF-007", "refused": True, "discrepancy": pt.bound_discrepancies(bad_101)[0]}

    # 7. altered_helper (PERF-002): flip 1 byte in a copy of pinned git-remote-http preserving size.
    orig_helper = git.tools / "git-remote-http"
    altered_copy = work / "altered-git-remote-http"
    raw_helper = bytearray(orig_helper.read_bytes())
    raw_helper[-1] ^= 0x01
    altered_copy.write_bytes(raw_helper)
    altered_copy.chmod(0o500)
    assert altered_copy.stat().st_size == orig_helper.stat().st_size
    try:
        transport.compare_tool(altered_copy, orig_helper)
        raise AssertionError("altered_helper did not fail")
    except transport.Incomplete as err:
        results["altered_helper"] = {"row": "PERF-002", "refused": True, "discrepancy": str(err)}

    # 8. changed_wire_framing (PERF-002): uppercase pkt-line length hex preserving exact byte length.
    framed_ok = pkt(b"packfile\n") + pkt(b"\x01" + pack) + b"0000"
    framed_bad = b"000Dpackfile\n" + pkt(b"\x01" + pack) + b"0000"
    assert len(framed_ok) == len(framed_bad)
    assert transport.fetch_counts(framed_ok)["pack_bytes"] == len(pack)
    try:
        transport.fetch_counts(framed_bad)
        raise AssertionError("changed_wire_framing did not fail")
    except transport.Incomplete as err:
        results["changed_wire_framing"] = {"row": "PERF-002", "refused": True, "discrepancy": str(err)}

    # 9. partial_samples: truncate A2 on PERF-001 only -> row-specific INCOMPLETE + no timing claim!
    rows = {r.row_id: r for r in pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)}
    by_id = {row["id"]: row for row in report["rows"]}
    p1_row, p7_row = by_id["PERF-001"], by_id["PERF-007"]
    obs = [
        pt.RowMeasurement(rows["PERF-001"], p1_row["unit"], list(p1_row["raw_samples_a1"]), [], True, "interrupted A2"),
        pt.RowMeasurement(rows["PERF-007"], p7_row["unit"], list(p7_row["raw_samples_a1"]), list(p7_row["raw_samples_a2"]), True, "clean twin"),
    ]
    partial_args = argparse.Namespace(smoke=False, strict_thresholds=False, fg="fg")
    hw = {"os": "linux", "arch": "x86_64", "nvme_observed": True, "cpu_model": "x", "ram_gib": 64, "cpu_cores": 8}
    partial_report, _ = pt.prepare_report(partial_args, obs, report["sha"], False, report["fg_sha256"], {}, "", {}, hw)
    p_by_id = {r["id"]: r for r in partial_report["rows"]}
    assert p_by_id["PERF-001"]["verdict"] == "INCOMPLETE"
    assert p_by_id["PERF-001"]["timing_credit_allowed"] is False
    assert p_by_id["PERF-001"]["threshold_ok"] is None
    assert p_by_id["PERF-007"]["verdict"] == "PASS"
    buf = io.StringIO()
    with redirect_stdout(buf):
        pt.print_report(partial_report)
    rendered = buf.getvalue()
    p1_line = next(ln for ln in rendered.splitlines() if "  PERF-001 " in ln)
    assert "timing=WITHHELD(no_credit)" in p1_line and "p50=" not in p1_line
    results["partial_samples"] = {
        "row": "PERF-001",
        "refused": True,
        "sibling_clean_row_verdict": p_by_id["PERF-007"]["verdict"],
        "discrepancy": p_by_id["PERF-001"]["oracle_detail"],
    }

    return results


def test_interrupted_run_gives_no_credit(fg_bin: Path, work: Path, sig: signal.Signals) -> dict[str, Any]:
    """Send a cancellation signal mid-run to real perf_targets.py and assert explicit no-credit & clean exit."""
    out_json = work / f"interrupted-{sig.name}.json"
    out_ndjson = work / f"interrupted-{sig.name}.ndjson"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(HERE / "perf_targets.py"),
            "--fg",
            str(fg_bin),
            "--repo-root",
            str(REPO_ROOT),
            "--smoke",
            "--out-json",
            str(out_json),
            "--out-ndjson",
            str(out_ndjson),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        time.sleep(1.5)
        proc.send_signal(sig)
        _, err = proc.communicate(timeout=90)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.communicate(timeout=90)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate(timeout=5)
                raise
    doc = json.loads(out_json.read_bytes())
    terminal = json.loads(out_ndjson.read_bytes().splitlines()[-1])
    verdicts = sorted({r.get("verdict") for r in doc["rows"]})
    if (proc.returncode != 130 or doc.get("status") != "cancelled" or doc["rows_measured"] != 0
            or terminal != {"type": "terminal", "status": "cancelled", "rows_measured": 0}
            or verdicts != ["INCOMPLETE"] or len(doc["rows"]) != len(pt.WORKLOADS)
            or doc["samples_sha256"] != sha256_file(out_ndjson)):
        raise AssertionError(f"{sig.name} did not publish a cancelled, zero-credit result")
    return {"signal": sig.name, "interrupted_exit_code": proc.returncode, "terminal": terminal,
            "report_written": True, "verdicts": verdicts, "no_credit_enforced": True,
            "stderr_excerpt": err.strip()[:160]}


def main() -> int:
    if not __debug__:
        raise SystemExit("independent replay requires Python assertions enabled")
    parser = argparse.ArgumentParser(description="Independent semantic & cost replay consumer (frankengit-gzlq)")
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true", help="Use reduced smoke corpus for fast local replay")
    parser.add_argument("--strict-thresholds", action="store_true")
    args = parser.parse_args()

    fg_bin = args.fg.resolve(strict=True)
    fg_sha256 = sha256_file(fg_bin)
    inputs = pt.input_digests(REPO_ROOT)

    with tempfile.TemporaryDirectory(prefix="fgit-gzlq-replay-") as tmp:
        work = Path(tmp).resolve()
        git = transport.PinnedGit(REPO_ROOT, work, pt.TOKEN_HEX)
        sha, dirty = git.metadata()

        # 1. Two clean repeats through the REAL benchmark consumer (separate benchmark evidence).
        repeats = [run_benchmark_consumer(fg_bin, work / f"r{i}.json", work / f"r{i}.ndjson",
                                          smoke=args.smoke, strict=args.strict_thresholds) for i in (1, 2)]
        (_, rep1, samples1, _), (_, rep2, samples2, _) = repeats
        if (rep1["threshold_enforcement_state"] != rep2["threshold_enforcement_state"]
                or any(r["sha"] != sha or r["input_sha256"] != inputs for r in (rep1, rep2))):
            raise AssertionError("benchmark source or policy moved during replay")
        s1 = independently_verify_report(rep1, fg_sha256)
        s2 = independently_verify_report(rep2, fg_sha256)

        # Verify stable clean repeats agree on clone identities/byte counts and logical storage bytes.
        p2_sig_1 = [
            (x["source_tip"], x["objects"], x["fg_client_pack_bytes"])
            for x in s1["PERF-002"]["independent_transport_accounting"]
        ]
        p2_sig_2 = [
            (x["source_tip"], x["objects"], x["fg_client_pack_bytes"])
            for x in s2["PERF-002"]["independent_transport_accounting"]
        ]
        if p2_sig_1 != p2_sig_2:
            raise AssertionError(f"clean repeat clone identity/pack mismatch: {p2_sig_1} vs {p2_sig_2}")
        p10_bytes_1 = [x["fg_logical_bytes"] for x in s1["PERF-010"]["independent_storage_accounting"]]
        p10_bytes_2 = [x["fg_logical_bytes"] for x in s2["PERF-010"]["independent_storage_accounting"]]
        if p10_bytes_1 != p10_bytes_2:
            raise AssertionError(f"clean repeat storage byte mismatch: {p10_bytes_1} vs {p10_bytes_2}")

        # 2. Separate near-state-ceiling paginated trial + live context packet capture.
        near_ceiling = run_near_ceiling_trial(fg_bin, work)
        ctx_text, ctx_truth = capture_live_context_packet(fg_bin, git, work)

        # 3. All 9 single-field mutations replayed against real captured observations.
        mutations = replay_nine_mutations(rep1, near_ceiling, ctx_text, ctx_truth, git, work)
        assert tuple(mutations.keys()) == REQUIRED_MUTATIONS
        assert all(v["refused"] is True for v in mutations.values())

        # 4. Real interrupted subprocess run -> explicit no-credit.
        interrupted = test_interrupted_run_gives_no_credit(fg_bin, work, signal.SIGINT)
        terminated = test_interrupted_run_gives_no_credit(fg_bin, work, signal.SIGTERM)
        if git.metadata()[0] != sha or pt.input_digests(REPO_ROOT) != inputs or sha256_file(fg_bin) != fg_sha256:
            raise AssertionError("source or binary moved before replay publication")

        # 5. Assemble classified evidence summary (fixture vs live vs benchmark separated!).
        payload = {
            "schema": "frankengit.gzlq_independent_replay.v1",
            "schema_version": 1,
            "bead": "frankengit-gzlq",
            "sha": sha,
            "dirty": dirty,
            "gzl_smoke_mode": args.smoke,
            "threshold_enforcement_state": rep1["threshold_enforcement_state"],
            "specified_threshold_exceeded": sum(r["specified_threshold_exceeded"] for r in (rep1, rep2)),
            "active_threshold_failures": sum(r["active_threshold_failures"] for r in (rep1, rep2)),
            "fg_binary": str(fg_bin),
            "fg_sha256": fg_sha256,
            "git_provenance": git.identity,
            "input_sha256": inputs,
            "evidence_classification": {
                "benchmark_evidence": {
                    "mode": "smoke" if args.smoke else "full",
                    "clean_repeats": 2,
                    "repeats_identical_identities": True,
                    "repeat_1": s1,
                    "repeat_2": s2,
                    "samples": [samples1, samples2],
                },
                "live_evidence": {
                    "near_state_ceiling_trial": {
                        k: v for k, v in near_ceiling.items()
                        if k not in ("captured_page1", "expected_page1", "store_root")
                    },
                    "interrupted_run_no_credit": interrupted,
                    "terminated_run_no_credit": terminated,
                },
                "fixture_and_mutation_replay_evidence": {
                    "mutations_replayed": len(mutations),
                    "all_refused": all(v["refused"] for v in mutations.values()),
                    "mutations": mutations,
                },
            },
            "neg_058_retained": True,
            "cleanup_ok": True,
            "zero_token_leak": True,
        }
        rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        if pt.TOKEN_HEX in rendered:
            raise AssertionError("synthetic benchmark token leaked into independent replay output")

    # Confirm tempdir was cleaned up cleanly.
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
        raise AssertionError("temporary workspace was not cleaned up")
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(rendered, encoding="utf-8")
    return int(payload["active_threshold_failures"] > 0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print(json.dumps({"type": "terminal", "status": "cancelled"}), file=sys.stderr)
        raise SystemExit(130)
