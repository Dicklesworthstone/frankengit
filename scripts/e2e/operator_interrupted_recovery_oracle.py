#!/usr/bin/env python3
"""Independent event comparator for interrupted issue + backup recovery (frankengit-arji).

Deliberately shares zero validation logic with `operator_issue_smoke.py`,
`operator_backup_smoke.py`, `operator_backup_https.py`, or `scripts/verify_js.mjs`.

Independently verifies:
  - Executable provenance (rejects right source SHA paired with a different executable digest);
  - Per-format (SHA-1 and SHA-256) single-decision recovery with exact idempotency-key parity
    (rejects wrong keys and duplicate requests);
  - Position-aware reconciliation: backed-up snapshot matches canonical Rust reads at its own
    earlier basis WITHOUT containing the later held-reply issue mutation, while the recovered
    issue decision matches canonical Rust reads at its later position (rejects stale outcomes);
  - Separate acquisition and native-verification backup interruptions leave zero partial
    destination and zero leaked child processes, and every listener/process drains cleanly
    (rejects missing drain);
  - All required controls/refusals: clean control, unsent cancellation, denied grant,
    stale key body, same-key retry, and missing root/unresolved evidence;
  - Complete operator discovery parity against an independently enumerated sorted file set,
    explicit interrupted-discovery cleanup, separation of live vs fixture evidence, and zero
    leaked secrets/canaries.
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


def verify_interrupted_recovery_bundle(
    bundle: dict[str, Any],
    *,
    expected_source_sha: str,
    expected_binary_sha256: str,
    expected_node_version: str | None = None,
    expected_operator_files: list[str] | None = None,
    forbidden_secrets: list[str] | None = None,
) -> list[str]:
    """Independently audit one retained joint interrupted issue+backup recovery bundle."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["bundle is not a JSON object"]

    # 1. Separate live admission/native evidence from fixture/unit evidence.
    live = bundle.get("live_admission_and_native_evidence")
    fixture = bundle.get("fixture_and_unit_evidence")
    if not isinstance(live, dict):
        return ["missing separated live_admission_and_native_evidence section"]
    if not isinstance(fixture, dict):
        errors.append("missing separated fixture_and_unit_evidence section")

    # 2. Source + executable provenance guard (rejects right source paired with wrong executable).
    src_sha = bundle.get("source_sha")
    if src_sha != expected_source_sha:
        errors.append(f"source_sha mismatch: expected {expected_source_sha!r}, got {src_sha!r}")

    bin_sha = bundle.get("binary_sha256")
    if bin_sha != expected_binary_sha256:
        errors.append(
            f"executable digest mismatch (right source paired with wrong executable): "
            f"expected {expected_binary_sha256!r}, got {bin_sha!r}"
        )

    observed_exec_digests = live.get("observed_executable_digests")
    if not isinstance(observed_exec_digests, list) or not observed_exec_digests:
        errors.append("live_admission_and_native_evidence missing observed_executable_digests")
    elif set(observed_exec_digests) != {expected_binary_sha256}:
        errors.append(
            f"executable digest mismatch across live invocations: "
            f"expected only {expected_binary_sha256!r}, observed {sorted(set(observed_exec_digests))!r}"
        )

    if expected_node_version is not None and bundle.get("node_version") != expected_node_version:
        errors.append(
            f"node_version mismatch: expected {expected_node_version!r}, got {bundle.get('node_version')!r}"
        )

    # 3. Per-hash-domain (SHA-1 and SHA-256) joint recovery & control verification.
    formats = live.get("formats")
    if not isinstance(formats, dict):
        return errors + ["live_admission_and_native_evidence missing formats map"]

    for fmt in ("sha1", "sha256"):
        rec = formats.get(fmt)
        if not isinstance(rec, dict):
            errors.append(f"{fmt}: missing format record")
            continue

        # 3a. Executable binding per format.
        if rec.get("binary_sha256") != expected_binary_sha256:
            errors.append(
                f"{fmt}: format executable digest mismatch: "
                f"expected {expected_binary_sha256!r}, got {rec.get('binary_sha256')!r}"
            )

        # 3b. Held-reply issue admission & post-restart single-decision recovery.
        held = rec.get("held_issue_recovery")
        if not isinstance(held, dict):
            errors.append(f"{fmt}: missing held_issue_recovery section")
        else:
            orig_key = held.get("idempotency_key")
            rec_key = held.get("recovered_idempotency_key")
            retry_key = held.get("same_key_retry_idempotency_key")
            if not isinstance(orig_key, str) or not orig_key:
                errors.append(f"{fmt}: missing original idempotency_key")
            if rec_key != orig_key:
                errors.append(f"{fmt}: wrong key on recovery: expected {orig_key!r}, got {rec_key!r}")
            if retry_key != orig_key:
                errors.append(f"{fmt}: wrong key on same-key retry: expected {orig_key!r}, got {retry_key!r}")

            if held.get("proxy_admitted_before_hold") is not True:
                errors.append(f"{fmt}: issue reply was not proven admitted before hold")
            if held.get("initial_client_uncertain") is not True:
                errors.append(f"{fmt}: held reply did not leave client in uncertain/interrupted state")
            if held.get("absence_proves_non_commit") is not False:
                errors.append(f"{fmt}: uncertain issue error must set absence_proves_non_commit=false")
            if held.get("server_restarted_before_recovery") is not True:
                errors.append(f"{fmt}: recovery did not run after native server restart")

            admitted_tx = held.get("admitted_tx_id")
            recovered_tx = held.get("recovered_tx_id")
            retry_tx = held.get("same_key_retry_tx_id")
            canonical_tx = held.get("canonical_tx_id")
            if not isinstance(admitted_tx, str) or not admitted_tx:
                errors.append(f"{fmt}: missing admitted_tx_id")
            if recovered_tx != admitted_tx:
                errors.append(
                    f"{fmt}: stale outcome mismatch on recovery: admitted={admitted_tx!r}, recovered={recovered_tx!r}"
                )
            if canonical_tx != admitted_tx:
                errors.append(
                    f"{fmt}: stale outcome mismatch vs canonical Rust read: admitted={admitted_tx!r}, canonical={canonical_tx!r}"
                )
            if retry_tx != admitted_tx:
                errors.append(
                    f"{fmt}: duplicate request created a different decision on same-key retry: "
                    f"admitted={admitted_tx!r}, retry={retry_tx!r}"
                )
            if held.get("status_mutation_submitted") is not False:
                errors.append(f"{fmt}: duplicate request: status recovery submitted a mutation")
            if held.get("same_key_retry_mutation_submitted") is not False:
                errors.append(f"{fmt}: duplicate request: same-key retry after commit resubmitted a mutation")
            if held.get("canonical_matching_event_count") != 1:
                errors.append(
                    f"{fmt}: duplicate request: expected exactly 1 canonical matching event, "
                    f"observed {held.get('canonical_matching_event_count')!r}"
                )

            # Position-aware basis comparison: do NOT assume an in-flight issue belongs in an older snapshot!
            basis_gen = held.get("backup_basis_head_generation")
            issue_gen = held.get("recovered_head_generation")
            after_gen = held.get("post_recovery_backup_head_generation")
            if not (
                isinstance(basis_gen, int)
                and isinstance(issue_gen, int)
                and isinstance(after_gen, int)
                and basis_gen < issue_gen <= after_gen
            ):
                errors.append(
                    f"{fmt}: stale outcome / invalid durable generation ordering: "
                    f"basis={basis_gen!r}, issue={issue_gen!r}, post_recovery={after_gen!r}"
                )
            if held.get("restored_basis_contains_inflight_issue") is not False:
                errors.append(
                    f"{fmt}: stale outcome / basis conflation: older restored backup snapshot "
                    f"must NOT contain the later held-reply issue"
                )
            if held.get("restored_basis_matches_canonical_at_basis") is not True:
                errors.append(f"{fmt}: restored backup basis does not match canonical Rust read at basis")
            if held.get("restored_post_recovery_contains_recovered_issue") is not True:
                errors.append(f"{fmt}: post-recovery backup restore missing recovered issue decision")

        # 3c. Separate backup interruptions (acquisition, then native verification) & exact resume.
        bk = rec.get("backup_interruption_recovery")
        if not isinstance(bk, dict):
            errors.append(f"{fmt}: missing backup_interruption_recovery section")
        else:
            acq = bk.get("acquisition_interruption") or {}
            nat = bk.get("native_verify_interruption") or {}
            res = bk.get("post_restart_resume") or {}
            if acq.get("interrupted") is not True or acq.get("phase") != "acquiring":
                errors.append(f"{fmt}: acquisition interruption did not fail in acquiring phase ({acq})")
            if acq.get("partial_destination_exists") is not False:
                errors.append(f"{fmt}: missing drain / cleanup: partial destination left after acquisition interrupt")
            if acq.get("leaked_children", 0) != 0:
                errors.append(f"{fmt}: missing drain: leaked children after acquisition interrupt")

            if nat.get("interrupted") is not True or nat.get("phase") != "native":
                errors.append(f"{fmt}: native verification interruption did not occur in native phase ({nat})")
            if nat.get("partial_destination_exists") is not False:
                errors.append(f"{fmt}: missing drain / cleanup: partial destination left after native interrupt")
            if nat.get("leaked_children", 0) != 0:
                errors.append(f"{fmt}: missing drain: leaked children after native interrupt")

            if res.get("completed") is not True:
                errors.append(f"{fmt}: post-restart backup resume did not complete")
            if res.get("supported_durable_material_only") is not True:
                errors.append(f"{fmt}: post-restart backup resume relied on original source/export paths")
            if res.get("canonical_git_and_forge_verified") is not True:
                errors.append(f"{fmt}: restored backup failed canonical Rust Git/forge verification")

        # 3d. Six required controls & refusals.
        ctrls = rec.get("controls")
        if not isinstance(ctrls, dict):
            errors.append(f"{fmt}: missing controls section")
        else:
            required_true = (
                ("clean_control_committed", "clean control did not commit and match canonical Rust read"),
                ("unsent_cancellation_no_dispatch", "unsent cancellation dispatched or mutated canonical state"),
                ("denied_grant_refused_then_permitted", "denied grant twin did not refuse cleanly then commit on restore"),
                ("stale_key_body_refused_preserving_decision", "stale key body was not refused or corrupted original decision"),
                ("same_key_retry_single_decision", "same-key retry failed single-decision invariant"),
                ("missing_root_explicit_unresolved", "missing root/evidence did not return explicit typed unresolved/refusal"),
            )
            for key, msg in required_true:
                if ctrls.get(key) is not True:
                    errors.append(f"{fmt}: {msg} ({key}={ctrls.get(key)!r})")

        # 3e. Listener & subprocess drain + cleanup + phase timings.
        drains = rec.get("drains")
        if not isinstance(drains, list) or not drains:
            errors.append(f"{fmt}: missing drain records (missing drain)")
        else:
            for d in drains:
                if not isinstance(d, dict):
                    errors.append(f"{fmt}: malformed drain entry")
                    continue
                if d.get("drained") is not True or d.get("active_sockets", 0) != 0 or d.get("orphans"):
                    errors.append(f"{fmt}: missing drain on {d.get('name', '<unknown>')}: {d}")
                if d.get("cleanup_failures"):
                    errors.append(f"{fmt}: cleanup failures on {d.get('name', '<unknown>')}: {d.get('cleanup_failures')}")

        timings = rec.get("phase_timings_ms")
        if not isinstance(timings, dict) or not timings:
            errors.append(f"{fmt}: missing phase_timings_ms")
        elif any(not isinstance(v, (int, float)) or v < 0 for v in timings.values()):
            errors.append(f"{fmt}: invalid negative/non-numeric phase_timings_ms")

        # 3f. Input & artifact SHA-256 digests + execution counters.
        digests = rec.get("input_and_artifact_digests")
        required_digests = (
            "issue_cli_sha256",
            "backup_cli_sha256",
            "basis_archive_sha256",
            "basis_approval_sha256",
            "post_archive_sha256",
            "post_approval_sha256",
            "held_record_sha256",
            "grant_record_sha256",
        )
        if not isinstance(digests, dict):
            errors.append(f"{fmt}: missing input_and_artifact_digests")
        else:
            for dk in required_digests:
                val = digests.get(dk)
                if not isinstance(val, str) or len(val) != 64 or any(ch not in "0123456789abcdef" for ch in val):
                    errors.append(f"{fmt}: invalid or missing artifact digest {dk}={val!r}")

        counters = rec.get("counters")
        required_counters = (
            "proxy_get_count",
            "proxy_post_count",
            "admitted_post_count",
            "drains_verified",
            "retained_first_failures_count",
            "contention_first_failures",
            "contention_retries_committed",
        )
        if not isinstance(counters, dict):
            errors.append(f"{fmt}: missing counters")
        else:
            for ck in required_counters:
                val = counters.get(ck)
                if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                    errors.append(f"{fmt}: invalid counter {ck}={val!r}")
            if isinstance(drains, list) and counters.get("drains_verified") != len(drains):
                errors.append(
                    f"{fmt}: counter mismatch drains_verified={counters.get('drains_verified')!r} != {len(drains)}"
                )

        # 3g. Retained first failures and separate contention retry.
        retained_ff = rec.get("retained_first_failures")
        required_ff = (
            "held_issue_initial_uncertain",
            "backup_acquisition_first_failure",
            "backup_native_verify_first_failure",
            "denied_grant_first_failure",
        )
        if not isinstance(retained_ff, dict):
            errors.append(f"{fmt}: missing retained_first_failures")
        else:
            for fk in required_ff:
                entry = retained_ff.get(fk)
                if not isinstance(entry, dict) or entry.get("attempt") != 1:
                    errors.append(f"{fmt}: dropped or malformed retained first failure {fk}={entry!r}")

        cont = rec.get("contention_retry")
        if not isinstance(cont, dict):
            errors.append(f"{fmt}: missing contention_retry section")
        else:
            ff = cont.get("first_failure")
            rr = cont.get("retry_result")
            if not isinstance(ff, dict) or ff.get("attempt") != 1 or ff.get("exit_code") == 0:
                errors.append(f"{fmt}: contention first failure missing or collapsed: {ff!r}")
            if not isinstance(rr, dict) or rr.get("attempt") != 2 or rr.get("exit_code") != 0 or rr.get("outcome") != "committed":
                errors.append(f"{fmt}: contention separate retry did not commit cleanly: {rr!r}")
            w_tx = cont.get("winner_tx_id")
            r_tx = cont.get("retry_tx_id")
            if not w_tx or not r_tx or w_tx == r_tx or cont.get("winner_and_retry_distinct") is not True:
                errors.append(f"{fmt}: contention winner and retry collapsed onto same tx: winner={w_tx!r}, retry={r_tx!r}")
            if cont.get("canonical_both_comments_present_once") is not True:
                errors.append(f"{fmt}: contention canonical readback missing or duplicated comments")
            if cont.get("first_failure_retained_separately_and_retry_committed") is not True:
                errors.append(f"{fmt}: contention retry flag not confirmed")

    # 4. Complete operator discovery parity & interrupted discovery drain.
    disc = fixture.get("operator_discovery") if isinstance(fixture, dict) else None
    if not isinstance(disc, dict):
        errors.append("fixture_and_unit_evidence missing operator_discovery calibration")
    else:
        enum_files = disc.get("independently_enumerated_files")
        prof_files = disc.get("profile_accounted_files")
        if not isinstance(enum_files, list) or not enum_files:
            errors.append("operator_discovery missing independently_enumerated_files")
        elif enum_files != sorted(set(enum_files)):
            errors.append("operator_discovery independently_enumerated_files not strictly sorted/unique")
        if not isinstance(prof_files, list) or prof_files != enum_files:
            errors.append(
                f"operator_discovery file mismatch: enumerated={len(enum_files or [])}, "
                f"profile={len(prof_files or [])}"
            )
        if expected_operator_files is not None and enum_files != sorted(set(expected_operator_files)):
            errors.append("operator_discovery does not match caller's independently enumerated sorted file set")
        if disc.get("interrupted_run_nonzero") is not True or disc.get("interrupted_run_cleaned_up") is not True:
            errors.append("operator_discovery deliberately interrupted run did not fail closed with clean teardown")
        if disc.get("clean_profile_ok") is not True:
            errors.append("operator_discovery clean pinned profile run did not pass")
        ind_csha = disc.get("independent_corpus_sha256")
        prof_csha = disc.get("profile_corpus_sha256")
        if ind_csha is not None and prof_csha != ind_csha:
            errors.append(
                f"operator_discovery corpus_sha256 mismatch: independent={ind_csha!r}, profile={prof_csha!r}"
            )
        if disc.get("revision") != expected_source_sha:
            errors.append(
                f"operator_discovery revision mismatch: expected {expected_source_sha!r}, got {disc.get('revision')!r}"
            )

    # 5. Secret / canary redaction scan over entire serialized bundle.
    if forbidden_secrets:
        serialized = json.dumps(bundle, sort_keys=True)
        for secret in forbidden_secrets:
            if secret and secret in serialized:
                errors.append("secret/canary leakage detected in retained bundle")
                break

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent event comparator for frankengit-arji interrupted issue+backup recovery"
    )
    parser.add_argument("--bundle", type=Path, required=True, help="Path to retained campaign summary JSON")
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--expected-fg-sha256", required=True)
    parser.add_argument("--expected-node-version", default=None)
    parser.add_argument("--repo-root", type=Path, default=None, help="Optional repo root to independently enumerate tests/operator/*.test.mjs")
    parser.add_argument("--forbidden-secret", action="append", default=[])
    args = parser.parse_args(argv)

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    expected_files: list[str] | None = None
    if args.repo_root is not None:
        op_dir = args.repo_root.resolve() / "tests" / "operator"
        expected_files = sorted(
            str(p.relative_to(args.repo_root.resolve()))
            for p in op_dir.iterdir()
            if p.is_file() and p.name.endswith(".test.mjs")
        )

    errors = verify_interrupted_recovery_bundle(
        bundle,
        expected_source_sha=args.expected_source_sha,
        expected_binary_sha256=args.expected_fg_sha256,
        expected_node_version=args.expected_node_version,
        expected_operator_files=expected_files,
        forbidden_secrets=args.forbidden_secret,
    )
    if errors:
        for err in errors:
            print(f"ARJI_ORACLE_FAIL: {err}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "bead": "frankengit-arji",
                "source_sha": args.expected_source_sha,
                "binary_sha256": args.expected_fg_sha256,
                "bundle_sha256": sha256_file(args.bundle),
                "formats_verified": ["sha1", "sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
