#!/usr/bin/env python3
"""Independent receipt and candidate oracle for single-node release rehearsal (frankengit-fxol).

Deliberately shares zero validation logic with `scripts/verify_release_single_node.py`
or `scripts/single_node_campaign.py`. Independently checks:
  - Packaged candidate archive SHA-256;
  - Candidate executable SHA-256 across summary and per-suite child logs (stale tool guard);
  - Retained `frankengit.e2e.suite.v1` receipt integrity and SHA-256;
  - Declared target triple consistency across summary, receipt, and child logs;
  - Exact suite ID set equality (equal-count wrong-ID guard);
  - Unique `run_begin` and single passing first-attempt `terminal` per suite
    (missing-terminal and late-retry guards);
  - Intra-suite and cross-suite assertion ID uniqueness (duplicate-assertion guard);
  - Clean teardown, zero orphans, zero cleanup failures, and zero outstanding
    obligations (interrupted-cleanup guard).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


def sha256_file(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _parse_ndjson(path: Path, label: str) -> tuple[list[dict[str, Any]], list[str]]:
    raw = path.read_bytes()
    if not raw:
        return [], [f"{label}: empty NDJSON file"]
    if not raw.endswith(b"\n"):
        return [], [f"{label}: truncated NDJSON file (missing trailing newline)"]
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    for lineno, line in enumerate(raw.decode("utf-8", errors="strict").splitlines(), 1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{label} line {lineno}: invalid JSON ({exc})")
            continue
        if not isinstance(obj, dict):
            errors.append(f"{label} line {lineno}: expected JSON object")
            continue
        rows.append(obj)
    return rows, errors


def _extract_digests(rec: dict[str, Any]) -> list[str]:
    found: list[str] = []
    fields = rec.get("fields")
    if isinstance(fields, dict):
        for key in ("fg_digest", "binary_sha256", "candidate_sha256"):
            val = fields.get(key)
            if isinstance(val, str) and val:
                found.append(val)
    return found


def _verify_child_log(
    suite_id: str,
    child_path: Path,
    *,
    expected_log_digest: str | None,
    expected_candidate_sha256: str,
    expected_target: str,
    expected_passed_ids: list[str],
    require_fg_digest: bool,
) -> list[str]:
    errors: list[str] = []
    if not child_path.is_file() or child_path.is_symlink():
        return [f"suite {suite_id}: retained child log missing or not a regular file: {child_path}"]

    actual_digest = f"sha256:{sha256_file(child_path)}"
    if expected_log_digest and actual_digest != expected_log_digest:
        errors.append(
            f"suite {suite_id}: child log digest mismatch: expected {expected_log_digest}, got {actual_digest}"
        )

    try:
        rows, parse_errors = _parse_ndjson(child_path, f"child:{suite_id}")
    except UnicodeDecodeError as exc:
        return errors + [f"suite {suite_id}: child log invalid UTF-8 ({exc})"]
    errors.extend(parse_errors)
    if not rows:
        return errors + [f"suite {suite_id}: child log has zero records"]

    run_begins = 0
    terminals: list[dict[str, Any]] = []
    stream_aids: list[str] = []
    observed_digests: set[str] = set()

    for idx, rec in enumerate(rows, 1):
        if rec.get("schema") != "frankengit.e2e.v1":
            errors.append(f"suite {suite_id} line {idx}: unexpected child schema {rec.get('schema')!r}")
            continue
        for dig in _extract_digests(rec):
            observed_digests.add(dig)
        kind = rec.get("kind")
        if kind == "run_begin":
            run_begins += 1
            if rec.get("attempt") not in (None, 1):
                errors.append(f"suite {suite_id}: late retry detected on child run_begin (attempt={rec.get('attempt')})")
        elif kind == "assert":
            aid = rec.get("acceptance_id")
            if isinstance(aid, str) and aid:
                stream_aids.append(aid)
            res = rec.get("result")
            if not isinstance(res, dict) or res.get("status") != "pass":
                errors.append(f"suite {suite_id}: non-passing assert record for {aid!r}")
        elif kind == "terminal":
            terminals.append(rec)

    if run_begins != 1:
        errors.append(f"suite {suite_id}: expected exactly 1 child run_begin, observed {run_begins}")

    if len(terminals) == 0:
        errors.append(f"suite {suite_id}: missing terminal record in child log")
        return errors
    if len(terminals) > 1:
        errors.append(f"suite {suite_id}: late-retry or duplicate terminal records in child log ({len(terminals)})")
        return errors
    if rows[-1].get("kind") != "terminal":
        errors.append(f"suite {suite_id}: terminal record is not the last record in child log")

    trec = terminals[0]
    if trec.get("attempt") not in (None, 1):
        errors.append(f"suite {suite_id}: late retry detected on child terminal (attempt={trec.get('attempt')})")

    env = trec.get("env")
    if not isinstance(env, dict) or env.get("target") != expected_target:
        errors.append(
            f"suite {suite_id}: child terminal env.target mismatch: expected {expected_target!r}, "
            f"got {env.get('target') if isinstance(env, dict) else None!r}"
        )

    term = trec.get("terminal")
    if not isinstance(term, dict):
        return errors + [f"suite {suite_id}: child terminal missing terminal summary object"]

    if term.get("status") != "pass" or term.get("exit_code") != 0:
        errors.append(
            f"suite {suite_id}: child terminal status={term.get('status')!r} exit_code={term.get('exit_code')!r}"
        )
    if term.get("first_attempt_status") != "pass":
        errors.append(
            f"suite {suite_id}: late retry masked non-pass first_attempt_status={term.get('first_attempt_status')!r}"
        )

    # Duplicate assertion checks (both terminal summary and independent stream scan).
    dup_ids = term.get("duplicate_ids") or []
    stream_dups = sorted({a for a in stream_aids if stream_aids.count(a) > 1})
    if dup_ids or stream_dups:
        errors.append(
            f"suite {suite_id}: duplicate assertions detected (terminal={dup_ids}, stream={stream_dups})"
        )
    discovered = term.get("assertions_discovered", 0)
    passed = term.get("passed", 0)
    failed = term.get("failed", 0)
    if not isinstance(discovered, int) or discovered <= 0 or passed != discovered or failed != 0:
        errors.append(
            f"suite {suite_id}: invalid assertion counts discovered={discovered} passed={passed} failed={failed}"
        )
    if sorted(stream_aids) != sorted(expected_passed_ids):
        errors.append(
            f"suite {suite_id}: child stream assertions mismatch receipt passed_ids "
            f"(stream={len(stream_aids)}, receipt={len(expected_passed_ids)})"
        )

    # Interrupted cleanup / containment / obligation checks.
    if term.get("containment") != "ok":
        errors.append(f"suite {suite_id}: interrupted cleanup/containment={term.get('containment')!r}")
    if term.get("cleanup_state") not in {"ok", "skipped"}:
        errors.append(f"suite {suite_id}: interrupted cleanup_state={term.get('cleanup_state')!r}")
    if term.get("orphans"):
        errors.append(f"suite {suite_id}: leaked orphan processes {term.get('orphans')}")
    if term.get("cleanup_failures"):
        errors.append(f"suite {suite_id}: cleanup failures {term.get('cleanup_failures')}")
    ob = trec.get("obligations")
    outstanding = ob.get("outstanding", 0) if isinstance(ob, dict) else term.get("obligations_outstanding", 0)
    if outstanding != 0:
        errors.append(f"suite {suite_id}: obligations_outstanding={outstanding}")

    # Stale tool guard.
    if require_fg_digest and not observed_digests:
        errors.append(f"suite {suite_id}: missing executable digest in child log (stale tool unverified)")
    elif observed_digests and observed_digests != {expected_candidate_sha256}:
        errors.append(
            f"suite {suite_id}: stale tool digest mismatch in child log: "
            f"expected {expected_candidate_sha256}, observed {sorted(observed_digests)}"
        )

    return errors


def _load_manifest_tuples(path: Path) -> dict[str, tuple[str, str, str, str, str]]:
    """Independently read required (owning_bead, gate, targets, proof_class, expected_terminal) tuples."""
    tuples: dict[str, tuple[str, str, str, str, str]] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) >= 8 and cols[5] == "required":
            tuples[cols[0]] = (cols[1], cols[2], cols[4], cols[6], cols[7])
    return tuples


def verify_rehearsal_receipt(
    summary: dict[str, Any],
    receipt_path: Path,
    *,
    expected_suite_ids: list[str],
    expected_candidate_sha256: str,
    expected_target: str,
    suite_logs_dir: Path | None = None,
    manifest_path: Path | None = None,
    expected_package_sha256: str | None = None,
    package_path: Path | None = None,
    require_child_fg_digest: bool = True,
) -> list[str]:
    """Independently validate one retained candidate rehearsal receipt, child logs, and summary."""
    errors: list[str] = []

    if not isinstance(summary, dict):
        return ["summary record is not a JSON object"]

    if summary.get("declared_target") != expected_target:
        errors.append(
            f"declared_target mismatch: expected {expected_target!r}, got {summary.get('declared_target')!r}"
        )

    outcome = summary.get("outcome")
    if outcome not in ("pass", "dormant_open_owners"):
        errors.append(f"unexpected non-pass summary outcome: {outcome!r}")
    if outcome == "dormant_open_owners":
        if summary.get("suites_missing", 0) != 0:
            errors.append("dormant_open_owners claimed despite missing suites")
        if summary.get("suites_passed") != summary.get("suites_required"):
            errors.append("dormant_open_owners claimed despite incomplete suite passes")

    if expected_package_sha256 is not None:
        if package_path is None or not package_path.is_file():
            errors.append("packaged candidate artifact missing")
        else:
            actual_pkg_sha = sha256_file(package_path)
            if actual_pkg_sha != expected_package_sha256:
                errors.append(
                    f"package digest mismatch: expected {expected_package_sha256}, got {actual_pkg_sha}"
                )

    campaign = summary.get("campaign")
    if not isinstance(campaign, dict):
        return errors + ["summary missing campaign object"]

    cand_sha = campaign.get("fg_sha256")
    if cand_sha != expected_candidate_sha256:
        errors.append(
            f"stale tool candidate fg_sha256 mismatch: expected {expected_candidate_sha256}, got {cand_sha!r}"
        )

    if campaign.get("orphans_total", 0) != 0:
        errors.append(f"interrupted cleanup: campaign.orphans_total={campaign.get('orphans_total')}")
    if campaign.get("aborted_attempts", 0) != 0:
        errors.append(f"late retry or abort: campaign.aborted_attempts={campaign.get('aborted_attempts')}")

    if not receipt_path.is_file() or receipt_path.is_symlink():
        return errors + [f"retained receipt is missing or not a regular file: {receipt_path}"]

    actual_receipt_sha = sha256_file(receipt_path)
    recorded_receipt_sha = campaign.get("receipt_sha256")
    if recorded_receipt_sha != actual_receipt_sha:
        errors.append(
            f"receipt_sha256 mismatch: recorded {recorded_receipt_sha!r}, actual {actual_receipt_sha}"
        )

    # Verify summary per-suite metadata independently.
    summary_suites = campaign.get("suites")
    if not isinstance(summary_suites, list):
        errors.append("campaign.suites is not a list")
        summary_suites = []
    summary_by_id: dict[str, dict[str, Any]] = {}
    summary_suite_ids: list[str] = []
    for s in summary_suites:
        if not isinstance(s, dict):
            errors.append("non-dict entry in campaign.suites")
            continue
        sid = s.get("suite_id")
        if not isinstance(sid, str) or not sid:
            errors.append("campaign.suites entry missing suite_id")
            continue
        summary_suite_ids.append(sid)
        summary_by_id[sid] = s
        if s.get("env_target") != expected_target:
            errors.append(f"suite {sid}: summary env_target {s.get('env_target')!r} != {expected_target!r}")
        if s.get("actual_terminal") != "pass":
            errors.append(f"suite {sid}: summary actual_terminal is {s.get('actual_terminal')!r}, expected 'pass'")
        if s.get("first_attempt_terminal") != "pass":
            errors.append(
                f"suite {sid}: late retry in summary first_attempt_terminal={s.get('first_attempt_terminal')!r}"
            )
        if s.get("attempts_run") != 1:
            errors.append(f"suite {sid}: late retry in summary attempts_run={s.get('attempts_run')!r}")
        if s.get("orphans_count", 0) != 0:
            errors.append(f"suite {sid}: interrupted cleanup orphans_count={s.get('orphans_count')}")
        if s.get("outstanding_obligations", 0) != 0:
            errors.append(
                f"suite {sid}: interrupted cleanup outstanding_obligations={s.get('outstanding_obligations')}"
            )
        if s.get("cleanup_state") not in {"ok", "skipped"}:
            errors.append(f"suite {sid}: interrupted cleanup_state={s.get('cleanup_state')!r}")
        fg_dig = s.get("fg_digest")
        if fg_dig is not None and fg_dig != expected_candidate_sha256:
            errors.append(
                f"suite {sid}: stale tool fg_digest in summary: expected {expected_candidate_sha256}, got {fg_dig!r}"
            )

    if sorted(summary_suite_ids) != sorted(expected_suite_ids):
        errors.append(
            f"suite ID set mismatch in summary (equal-count wrong-ID guard): "
            f"expected {sorted(expected_suite_ids)}, got {sorted(summary_suite_ids)}"
        )

    if manifest_path is not None:
        if not manifest_path.is_file():
            errors.append(f"manifest missing for tuple verification: {manifest_path}")
        else:
            expected_tuples = _load_manifest_tuples(manifest_path)
            if sorted(expected_tuples.keys()) != sorted(expected_suite_ids):
                errors.append(
                    f"manifest required suite IDs {sorted(expected_tuples.keys())} != "
                    f"expected {sorted(expected_suite_ids)}"
                )
            for sid, want_tuple in expected_tuples.items():
                s = summary_by_id.get(sid)
                if not s:
                    continue
                got_tuple = (
                    s.get("owning_bead"),
                    s.get("gate"),
                    s.get("declared_targets"),
                    s.get("proof_class"),
                    s.get("expected_terminal"),
                )
                if got_tuple != want_tuple:
                    errors.append(
                        f"suite {sid}: registered tuple mismatch: manifest={want_tuple}, summary={got_tuple}"
                    )

    # Parse every record directly from the retained frankengit.e2e.suite.v1 receipt.
    try:
        rows, parse_errors = _parse_ndjson(receipt_path, "receipt")
    except UnicodeDecodeError as exc:
        return errors + [f"receipt invalid UTF-8: {exc}"]
    errors.extend(parse_errors)
    if not rows:
        return errors + ["retained receipt contains zero records"]

    run_id = rows[0].get("run_id")
    if not isinstance(run_id, str) or not run_id:
        errors.append("receipt suite_begin missing run_id")
    for idx, row in enumerate(rows, 1):
        if row.get("schema") != "frankengit.e2e.suite.v1":
            errors.append(f"receipt line {idx}: unexpected schema {row.get('schema')!r}")
        if row.get("seq") != idx:
            errors.append(f"receipt line {idx}: non-monotonic seq {row.get('seq')!r}")
        if run_id and row.get("run_id") != run_id:
            errors.append(f"receipt line {idx}: mixed run_id {row.get('run_id')!r} != {run_id!r}")
        env = row.get("env")
        if not isinstance(env, dict) or env.get("target") != expected_target:
            errors.append(
                f"receipt line {idx}: env.target mismatch: expected {expected_target!r}, "
                f"got {env.get('target') if isinstance(env, dict) else None!r}"
            )

    if rows[0].get("kind") != "suite_begin":
        errors.append(f"receipt first record kind is {rows[0].get('kind')!r}, expected 'suite_begin'")
    if rows[-1].get("kind") != "suite_terminal":
        errors.append(f"receipt missing terminal record (last record kind={rows[-1].get('kind')!r})")
        return errors

    script_rows = rows[1:-1]
    seen_script_ids: list[str] = []
    all_passed_assertions: list[str] = []

    for row in script_rows:
        if row.get("kind") != "suite_script":
            errors.append(f"unexpected middle receipt record kind {row.get('kind')!r}")
            continue
        sid = row.get("script_id")
        if not isinstance(sid, str) or not sid:
            errors.append("suite_script missing script_id")
            continue
        seen_script_ids.append(sid)

        if row.get("disposition") != "ok" or row.get("exit_code") != 0:
            errors.append(
                f"suite {sid}: non-ok suite_script disposition={row.get('disposition')!r} "
                f"exit_code={row.get('exit_code')!r}"
            )
        if row.get("first_attempt_disposition") != "ok":
            errors.append(
                f"suite {sid}: late retry masked non-ok first_attempt_disposition="
                f"{row.get('first_attempt_disposition')!r}"
            )
        if row.get("attempts_run") != 1:
            errors.append(f"suite {sid}: late retry detected (attempts_run={row.get('attempts_run')!r})")
        if row.get("duplicate_ids"):
            errors.append(f"suite {sid}: duplicate assertions in suite_script: {row.get('duplicate_ids')}")

        aids = row.get("assertion_ids") or []
        pids = row.get("passed_ids") or []
        fids = row.get("failed_ids") or []
        if not aids or sorted(aids) != sorted(pids) or fids:
            errors.append(
                f"suite {sid}: invalid suite_script assertions (ids={len(aids)}, passed={len(pids)}, failed={len(fids)})"
            )
        if len(set(aids)) != len(aids):
            errors.append(f"suite {sid}: duplicate assertions in suite_script assertion_ids")
        all_passed_assertions.extend(pids)

        # Verify the independently retained child e2e.ndjson if provided (or still on disk).
        child_path: Path | None = None
        if suite_logs_dir is not None:
            child_path = suite_logs_dir / f"{sid}.e2e.ndjson"
        elif isinstance(row.get("log_path"), str) and row["log_path"]:
            child_path = Path(row["log_path"])

        if child_path is not None:
            sum_entry = summary_by_id.get(sid, {})
            if sum_entry.get("log_digest") and sum_entry.get("log_digest") != row.get("log_digest"):
                errors.append(
                    f"suite {sid}: summary log_digest {sum_entry.get('log_digest')!r} != "
                    f"receipt log_digest {row.get('log_digest')!r}"
                )
            errors.extend(
                _verify_child_log(
                    sid,
                    child_path,
                    expected_log_digest=row.get("log_digest"),
                    expected_candidate_sha256=expected_candidate_sha256,
                    expected_target=expected_target,
                    expected_passed_ids=pids,
                    require_fg_digest=require_child_fg_digest,
                )
            )
        elif require_child_fg_digest:
            errors.append(f"suite {sid}: missing child log path (stale tool and terminal unverified)")

    if len(seen_script_ids) != len(set(seen_script_ids)):
        errors.append(f"duplicate suite_script entries in receipt: {seen_script_ids}")
    if sorted(seen_script_ids) != sorted(expected_suite_ids):
        errors.append(
            f"receipt suite ID set mismatch (equal-count wrong-ID guard): "
            f"expected {sorted(expected_suite_ids)}, observed {sorted(seen_script_ids)}"
        )

    cross_dups = sorted({a for a in all_passed_assertions if all_passed_assertions.count(a) > 1})
    if cross_dups:
        errors.append(f"cross-suite duplicate assertions detected: {cross_dups}")

    # Verify suite_terminal exact sets and zero-defect counters.
    term = rows[-1]
    if term.get("status") != "pass":
        errors.append(f"suite_terminal status is {term.get('status')!r}, expected 'pass'")
    for set_field in ("selected", "started", "passed", "manifest_required"):
        vals = term.get(set_field)
        if not isinstance(vals, list) or sorted(vals) != sorted(expected_suite_ids):
            errors.append(
                f"suite_terminal.{set_field} suite ID set mismatch: "
                f"expected {sorted(expected_suite_ids)}, got {vals!r}"
            )
    zero_defect_counters = (
        ("failed_count", "failed suite"),
        ("missing_terminal_count", "missing terminal"),
        ("zero_assertion_count", "zero assertion"),
        ("duplicate_id_count", "duplicate assertions"),
        ("containment_failed_count", "interrupted cleanup/containment"),
        ("cleanup_failed_count", "interrupted cleanup"),
        ("flaky_count", "late retry (flaky)"),
        ("exit_mismatch_count", "exit mismatch"),
        ("timed_out_count", "timeout"),
    )
    for key, label in zero_defect_counters:
        val = term.get(key, 0)
        if val != 0:
            errors.append(f"suite_terminal.{key}={val} ({label})")
    if term.get("cross_script_duplicate_ids"):
        errors.append(f"suite_terminal cross_script_duplicate_ids={term.get('cross_script_duplicate_ids')}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent candidate rehearsal receipt verifier (frankengit-fxol)")
    parser.add_argument("--summary", type=Path, required=True, help="Path to single-node summary NDJSON file")
    parser.add_argument("--receipt", type=Path, required=True, help="Path to retained run_all suite receipt file")
    parser.add_argument("--suite-logs-dir", type=Path, default=None, help="Directory holding retained <suite_id>.e2e.ndjson child logs")
    parser.add_argument("--manifest", type=Path, default=None, help="Optional manifest TSV for independent registered-tuple verification")
    parser.add_argument("--expected-fg-sha256", required=True)
    parser.add_argument("--expected-target", required=True)
    parser.add_argument("--expected-suites", required=True, help="Comma-separated expected suite IDs")
    parser.add_argument("--package", type=Path, default=None)
    parser.add_argument("--expected-package-sha256", default=None)
    args = parser.parse_args(argv)

    lines = [ln for ln in args.summary.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        print("empty summary file", file=sys.stderr)
        return 1
    summary = json.loads(lines[-1])
    expected_suites = [s.strip() for s in args.expected_suites.split(",") if s.strip()]
    errors = verify_rehearsal_receipt(
        summary,
        args.receipt,
        expected_suite_ids=expected_suites,
        expected_candidate_sha256=args.expected_fg_sha256,
        expected_target=args.expected_target,
        suite_logs_dir=args.suite_logs_dir,
        manifest_path=args.manifest,
        expected_package_sha256=args.expected_package_sha256,
        package_path=args.package,
    )
    if errors:
        for err in errors:
            print(f"REHEARSAL_ORACLE_FAIL: {err}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "ok": True,
                "bead": "frankengit-fxol",
                "target": args.expected_target,
                "candidate_sha256": args.expected_fg_sha256,
                "package_sha256": args.expected_package_sha256,
                "suites_verified": expected_suites,
                "receipt_sha256": sha256_file(args.receipt),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
