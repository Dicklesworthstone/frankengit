#!/usr/bin/env bash
# e2e: FG-038c forge-state bisection campaign across SHA-1 and SHA-256
# Owner bead: frankengit-fg038c-bisection-evidence-mtpu
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init fg038c-forge-bisect
fge_kind e2e-binary
fge_context bead frankengit-fg038c-bisection-evidence-mtpu
fge_context evidence_class e2e_binary_bisection_evidence
fge_context non_claim 'Exercises trusted-local native forge-state bisection against an independent linear fg-at oracle across SHA-1 and SHA-256 including mid-history checkpoints, multi-flip predicates, monotone policy epochs, boundary non-matches, and refusals; does not claim remote hosted authorization or shell predicate execution.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd FG038C-BISECT-001 'FG_BIN is set to a prebuilt fg executable' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd FG038C-BISECT-002 'python3 is available for oracle cross-check and NDJSON emission' command -v python3

FG_SHA256="$(fge_digest_file "$FG_BIN")"
SOURCE_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || printf 'unknown')"
TOOLCHAIN="$(rustc --version 2>/dev/null || printf 'unknown')"
WORK="$(fge_tempdir fg038c-forge-bisect)"
EVIDENCE_NDJSON="$WORK/bisect-evidence.ndjson"
REPLAY_SCRIPT="$WORK/replay.sh"

cat >"$REPLAY_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export FG_BIN="$FG_BIN"
exec bash "$REPO_ROOT/scripts/e2e/forge_bisect.sh"
EOF
chmod +x "$REPLAY_SCRIPT"

fge_phase action
DRIVER_OUT="$WORK/driver.out"
DRIVER_ERR="$WORK/driver.err"
DRIVER_RC=0
python3 - "$FG_BIN" "$WORK" "$EVIDENCE_NDJSON" "$SOURCE_SHA" "$TOOLCHAIN" "$FG_SHA256" >"$DRIVER_OUT" 2>"$DRIVER_ERR" <<'PY' || DRIVER_RC=$?
import hashlib
import json
import pathlib
import subprocess
import sys
import time
import zlib

fg, work_str, ndjson_str, source_sha, toolchain, binary_sha = sys.argv[1:7]
work = pathlib.Path(work_str)
ndjson_path = pathlib.Path(ndjson_str)
receipts_dir = work / "receipts"
receipts_dir.mkdir(parents=True, exist_ok=True)

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
SEED = "0xF6038C0020261214"
PROFILE = "forge-state-bisect-local-v1"

passed = 0
failed = 0
unsupported = 0
step_seq = 0


def log_step(record: dict) -> None:
    line = json.dumps(record, sort_keys=True)
    with ndjson_path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


def run_fg(label: str, args: list[str], expected_exit: int = 0) -> tuple[bytes, bytes, int, int]:
    global step_seq
    step_seq += 1
    cmd = [fg, "--timeout-secs", "120", *map(str, args)]
    t0 = time.monotonic_ns()
    proc = subprocess.run(cmd, capture_output=True, timeout=180)
    dur_ms = (time.monotonic_ns() - t0) // 1_000_000
    (receipts_dir / f"{step_seq:03d}-{label}.out").write_bytes(proc.stdout)
    (receipts_dir / f"{step_seq:03d}-{label}.err").write_bytes(proc.stderr)
    if proc.returncode != expected_exit:
        raise AssertionError(
            f"{label}: expected exit {expected_exit}, got {proc.returncode}\n"
            f"stdout={proc.stdout.decode(errors='replace')}\n"
            f"stderr={proc.stderr.decode(errors='replace')}"
        )
    return proc.stdout, proc.stderr, proc.returncode, dur_ms


def verify_bisect_receipt(raw: bytes) -> dict:
    report = json.loads(raw)
    prefix, tail = raw.strip().rsplit(b',"receipt_sha256":"', 1)
    recomputed = hashlib.sha256(prefix + b"}").hexdigest()
    assert tail == recomputed.encode() + b'"}', "receipt_sha256 framing mismatch"
    assert report["receipt_sha256"] == recomputed, "receipt_sha256 digest mismatch"
    assert report["profile"] == PROFILE
    assert report["authorization"] == "trusted_local_whole_repository"
    assert len(report["probes"]) == report["steps_taken"]
    return report


def write_loose_object(source: pathlib.Path, fmt: str, kind: str, body: bytes) -> str:
    framed = kind.encode() + b" " + str(len(body)).encode() + b"\0" + body
    oid = hashlib.new(fmt, framed).hexdigest()
    path = source / "objects" / oid[:2] / oid[2:]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zlib.compress(framed))
    return oid


def parse_at_policy_epoch(at_summary_stdout: bytes) -> int:
    text = at_summary_stdout.decode()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Policy Epoch:"):
            return int(line.split(":", 1)[1].strip())
    raise AssertionError(f"missing Policy Epoch line in fg at output: {text}")


def parse_at_refs(at_refs_stdout: bytes) -> dict[str, str]:
    refs: dict[str, str] = {}
    for line in at_refs_stdout.decode().splitlines():
        line = line.strip()
        if " -> " in line:
            name, oid = line.split(" -> ", 1)
            refs[name.strip()] = oid.strip()
    return refs


def record_bisect_check(
    *,
    fmt: str,
    label: str,
    capsule_id: str,
    args: list[str],
    expected_exit: int,
    expected_transition,
    predicate_desc: str,
    range_desc: str,
    expect_strategy: str | None = None,
    expect_error_code: str | None = None,
    expect_log_bound: bool = False,
) -> tuple[dict | None, bytes]:
    global passed, failed
    raw_out, raw_err, rc, dur_ms = run_fg(f"{fmt}-{label}", args, expected_exit=expected_exit)
    rep = verify_bisect_receipt(raw_out) if raw_out.strip().startswith(b"{") else None
    actual_transition = None if rep is None else (
        None if rep["first_match"] is None else int(rep["first_match"])
    )
    ok = True
    try:
        if rep is not None:
            if expect_strategy is not None:
                assert rep["strategy"] == expect_strategy, (rep["strategy"], expect_strategy)
            if expect_error_code is not None:
                assert not rep["complete"] and rep["first_match"] is None
                assert rep["error"]["code"] == expect_error_code, rep["error"]
            else:
                assert rep["complete"], rep
                assert actual_transition == expected_transition, (
                    label,
                    actual_transition,
                    expected_transition,
                )
            if expect_log_bound:
                bound = (max(rep["published_positions"], 1) - 1).bit_length() + 2
                assert rep["steps_taken"] <= bound, (rep["steps_taken"], bound)
    except AssertionError:
        ok = False
        failed += 1
        raise
    else:
        passed += 1
    log_step(
        {
            "event": "bisect_step",
            "format": fmt,
            "step": label,
            "ok": ok,
            "source": source_sha,
            "toolchain": toolchain,
            "capsule": capsule_id,
            "head": None if rep is None else rep["source_head"],
            "range": range_desc,
            "predicate": predicate_desc,
            "profile": PROFILE,
            "command": [fg, *map(str, args)],
            "exit": rc,
            "duration_ms": dur_ms,
            "expected_transition": expected_transition,
            "actual_transition": actual_transition,
            "probes": [] if rep is None else rep["probes"],
            "authorization": "trusted_local_whole_repository",
            "seed": SEED,
            "digests": {
                "binary_sha256": binary_sha,
                "receipt_sha256": None if rep is None else rep["receipt_sha256"],
                "positions_sha256": None if rep is None else rep["positions_sha256"],
            },
        }
    )
    return rep, raw_out


try:
    for fmt in ("sha1", "sha256"):
        node = work / f"{fmt}-node"
        scope = [str(node), TENANT, REPOSITORY]
        search = ["bisect", *scope, "--trusted-local"]

        # Refusal without --trusted-local must not create storage.
        absent_node = work / f"{fmt}-no-auth-node"
        run_fg(
            f"{fmt}-refuse-no-auth",
            ["bisect", str(absent_node), TENANT, REPOSITORY, "--issue", "1", "--state", "closed"],
            expected_exit=2,
        )
        assert not absent_node.exists()
        passed += 1

        run_fg(f"{fmt}-init", ["init", *scope, fmt])

        # Build native commits/refs without invoking external git.
        source = work / f"{fmt}-source"
        blob1 = write_loose_object(source, fmt, "blob", b"alpha\n")
        blob2 = write_loose_object(source, fmt, "blob", b"beta\n")
        tree1 = write_loose_object(source, fmt, "tree", b"100644 file\0" + bytes.fromhex(blob1))
        tree2 = write_loose_object(source, fmt, "tree", b"100644 file\0" + bytes.fromhex(blob2))
        main_tip = write_loose_object(
            source,
            fmt,
            "commit",
            f"tree {tree1}\nauthor FG038C <fg038c@example.invalid> 1 +0000\ncommitter FG038C <fg038c@example.invalid> 1 +0000\n\ninitial\n".encode(),
        )
        topic_tip = write_loose_object(
            source,
            fmt,
            "commit",
            f"tree {tree2}\nparent {main_tip}\nauthor FG038C <fg038c@example.invalid> 2 +0000\ncommitter FG038C <fg038c@example.invalid> 2 +0000\n\nfeature\n".encode(),
        )
        (source / "refs/heads").mkdir(parents=True, exist_ok=True)
        (source / "refs/heads/main").write_text(main_tip + "\n")
        (source / "refs/heads/topic").write_text(topic_tip + "\n")
        (source / "HEAD").write_text("ref: refs/heads/main\n")

        # 1. Pre-checkpoint decisions: issue open/close/reopen/close, import, PR open/close/reopen/ff, policy bump 1->2.
        issue_seqs = []
        for ver, action in enumerate(("open", "close", "reopen", "close")):
            args = [
                "issue", action, *scope, "1", "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-iss-{ver}",
                "--expected-version", str(ver), "--object-format", fmt,
            ]
            if action == "open":
                args += ["--title", "Flapping issue", "--body", "non-monotone witness"]
            out, _, _, _ = run_fg(f"{fmt}-issue-{ver}-{action}", args)
            issue_seqs.append(int(json.loads(out)["decision_sequence"]))

        imp_out, _, _, _ = run_fg(
            f"{fmt}-import", ["import", *scope, PRINCIPAL, f"{fmt}-imp", str(source), "--json"]
        )
        import_seq = int(json.loads(imp_out)["decision_sequence"])

        pr_seqs = []
        for ver, action in enumerate(("open", "close", "reopen")):
            out, _, _, _ = run_fg(
                f"{fmt}-pr-{ver}-{action}",
                [
                    "pr", action, *scope, "1", "--trusted-local",
                    "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-pr-{ver}",
                    "--expected-version", str(ver),
                    "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
                    "--target-ref", "refs/heads/main", "--expected-target", main_tip,
                    "--title", "Native PR", "--body", "", "--object-format", fmt,
                ],
            )
            pr_seqs.append(int(json.loads(out)["decision_sequence"]))

        ff_out, _, _, _ = run_fg(
            f"{fmt}-pr-ff",
            [
                "pr", "fast-forward", *scope, "1", "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-pr-ff",
                "--expected-version", "3",
                "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
                "--target-ref", "refs/heads/main", "--expected-target", main_tip,
                "--object-format", fmt,
            ],
        )
        pr_merge_seq = int(json.loads(ff_out)["decision_sequence"])

        prot1_out, _, _, _ = run_fg(
            f"{fmt}-policy-1-to-2",
            [
                "protection", "set", *scope, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-prot-1",
                "--expected-version", "0", "--expected-epoch", "1",
                "--admin", PRINCIPAL, "--clear", "--object-format", fmt,
            ],
        )
        policy2_seq = int(json.loads(prot1_out)["decision_sequence"])

        # Mid-history FullClosure checkpoint!
        cp_out, _, _, _ = run_fg(f"{fmt}-checkpoint", ["checkpoint", "repository", *scope, "--trusted-local"])
        cp_json = json.loads(cp_out)
        assert cp_json["published"] is True
        capsule_id = cp_json["capsule_id"]

        # 2. Post-checkpoint suffix mutations: branch create/delete, issue reopen/close, policy bump 2->3.
        br_create_out, _, _, _ = run_fg(
            f"{fmt}-branch-create",
            [
                "branch", "create", *scope, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-br-create",
                "--ref", "refs/heads/ephemeral", "--target", main_tip, "--object-format", fmt,
            ],
        )
        br_create_seq = int(json.loads(br_create_out)["decision_sequence"])

        br_del_out, _, _, _ = run_fg(
            f"{fmt}-branch-delete",
            [
                "branch", "delete", *scope, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-br-del",
                "--ref", "refs/heads/ephemeral", "--expected-tip", main_tip, "--object-format", fmt,
            ],
        )
        br_del_seq = int(json.loads(br_del_out)["decision_sequence"])

        for ver, action in ((4, "reopen"), (5, "close")):
            out, _, _, _ = run_fg(
                f"{fmt}-issue-{ver}-{action}",
                [
                    "issue", action, *scope, "1", "--trusted-local",
                    "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-iss-{ver}",
                    "--expected-version", str(ver), "--object-format", fmt,
                ],
            )
            issue_seqs.append(int(json.loads(out)["decision_sequence"]))

        prot2_out, _, _, _ = run_fg(
            f"{fmt}-policy-2-to-3",
            [
                "protection", "set", *scope, "--trusted-local",
                "--principal", PRINCIPAL, "--idempotency-key", f"{fmt}-prot-2",
                "--expected-version", "1", "--expected-epoch", "2",
                "--admin", PRINCIPAL, "--clear", "--object-format", fmt,
            ],
        )
        policy3_seq = int(json.loads(prot2_out)["decision_sequence"])
        latest_seq = policy3_seq

        # 3. Independent linear oracle via `fg at decision:<k>` across the full decision range!
        oracle_epochs: dict[int, int] = {}
        oracle_refs: dict[int, dict[str, str]] = {}
        for seq in range(1, latest_seq + 1):
            at_sum, _, _, _ = run_fg(f"{fmt}-oracle-at-{seq}", ["at", *scope, f"decision:{seq}"])
            oracle_epochs[seq] = parse_at_policy_epoch(at_sum)
            at_ref, _, _, _ = run_fg(f"{fmt}-oracle-refs-{seq}", ["at", *scope, f"decision:{seq}", "refs"])
            oracle_refs[seq] = parse_at_refs(at_ref)

        oracle_policy2 = next(s for s in range(1, latest_seq + 1) if oracle_epochs[s] >= 2)
        oracle_policy3 = next(s for s in range(1, latest_seq + 1) if oracle_epochs[s] >= 3)
        oracle_main_init = next(s for s in range(1, latest_seq + 1) if oracle_refs[s].get("refs/heads/main") == main_tip)
        oracle_main_merged = next(s for s in range(1, latest_seq + 1) if oracle_refs[s].get("refs/heads/main") == topic_tip)
        oracle_ephemeral_absent_after_create = next(
            s for s in range(br_create_seq, latest_seq + 1) if "refs/heads/ephemeral" not in oracle_refs[s]
        )
        assert oracle_policy2 == policy2_seq
        assert oracle_policy3 == policy3_seq
        assert oracle_main_init == import_seq
        assert oracle_main_merged == pr_merge_seq
        assert oracle_ephemeral_absent_after_create == br_del_seq

        # 4. Monotone logarithmic policy-epoch searches (cross-checked against linear oracle).
        rep_p2, raw_p2 = record_bisect_check(
            fmt=fmt, label="policy-at-least-2", capsule_id=capsule_id,
            args=[*search, "--policy-at-least", "2"],
            expected_exit=0, expected_transition=oracle_policy2,
            predicate_desc="policy_at_least:2", range_desc=f"[1..={latest_seq}]",
            expect_strategy="verified_non_decreasing_policy_epoch", expect_log_bound=True,
        )
        rep_p3, _ = record_bisect_check(
            fmt=fmt, label="policy-at-least-3", capsule_id=capsule_id,
            args=[*search, "--policy-at-least", "3"],
            expected_exit=0, expected_transition=oracle_policy3,
            predicate_desc="policy_at_least:3", range_desc=f"[1..={latest_seq}]",
            expect_strategy="verified_non_decreasing_policy_epoch", expect_log_bound=True,
        )
        # Cold-process deterministic replay must be byte-for-byte identical.
        replay_p2, _, _, _ = run_fg(f"{fmt}-policy-2-cold-replay", [*search, "--policy-at-least", "2"])
        assert replay_p2 == raw_p2, "cold replay diverged"
        passed += 1

        # 5. Non-monotone multi-flip issue predicates (first close, second close, post-checkpoint third close).
        record_bisect_check(
            fmt=fmt, label="issue-first-close", capsule_id=capsule_id,
            args=[*search, "--issue", "1", "--state", "closed"],
            expected_exit=0, expected_transition=issue_seqs[1],
            predicate_desc="issue:1:closed", range_desc=f"[1..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )
        record_bisect_check(
            fmt=fmt, label="issue-second-close", capsule_id=capsule_id,
            args=[*search, "--start", str(issue_seqs[2]), "--issue", "1", "--state", "closed"],
            expected_exit=0, expected_transition=issue_seqs[3],
            predicate_desc="issue:1:closed", range_desc=f"[{issue_seqs[2]}..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )
        record_bisect_check(
            fmt=fmt, label="issue-third-close-post-checkpoint", capsule_id=capsule_id,
            args=[*search, "--start", str(issue_seqs[4]), "--issue", "1", "--state", "closed"],
            expected_exit=0, expected_transition=issue_seqs[5],
            predicate_desc="issue:1:closed", range_desc=f"[{issue_seqs[4]}..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )

        # 6. Native PR & ref predicates cross-checked against linear oracle.
        record_bisect_check(
            fmt=fmt, label="pr-first-closed", capsule_id=capsule_id,
            args=[*search, "--pull", "1", "--state", "closed"],
            expected_exit=0, expected_transition=pr_seqs[1],
            predicate_desc="pull:1:closed", range_desc=f"[1..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )
        record_bisect_check(
            fmt=fmt, label="pr-first-merged", capsule_id=capsule_id,
            args=[*search, "--pull", "1", "--state", "merged"],
            expected_exit=0, expected_transition=pr_merge_seq,
            predicate_desc="pull:1:merged", range_desc=f"[1..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )
        record_bisect_check(
            fmt=fmt, label="ref-main-initial", capsule_id=capsule_id,
            args=[*search, "--ref", "refs/heads/main", "--equals", main_tip],
            expected_exit=0, expected_transition=oracle_main_init,
            predicate_desc=f"ref_equals:refs/heads/main:{main_tip}", range_desc=f"[1..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )
        record_bisect_check(
            fmt=fmt, label="ref-main-merged", capsule_id=capsule_id,
            args=[*search, "--ref", "refs/heads/main", "--equals", topic_tip],
            expected_exit=0, expected_transition=oracle_main_merged,
            predicate_desc=f"ref_equals:refs/heads/main:{topic_tip}", range_desc=f"[1..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )
        record_bisect_check(
            fmt=fmt, label="ref-ephemeral-deleted", capsule_id=capsule_id,
            args=[*search, "--start", str(br_create_seq), "--ref", "refs/heads/ephemeral", "--absent"],
            expected_exit=0, expected_transition=oracle_ephemeral_absent_after_create,
            predicate_desc="ref_absent:refs/heads/ephemeral", range_desc=f"[{br_create_seq}..={latest_seq}]",
            expect_strategy="exhaustive_published_states",
        )

        # 7. Boundary non-match predicates (exit 1, complete=true, status=not_found).
        record_bisect_check(
            fmt=fmt, label="boundary-no-match-issue", capsule_id=capsule_id,
            args=[*search, "--issue", "99", "--state", "closed"],
            expected_exit=1, expected_transition=None,
            predicate_desc="issue:99:closed", range_desc=f"[1..={latest_seq}]",
        )
        record_bisect_check(
            fmt=fmt, label="boundary-no-match-policy", capsule_id=capsule_id,
            args=[*search, "--policy-at-least", "99"],
            expected_exit=1, expected_transition=None,
            predicate_desc="policy_at_least:99", range_desc=f"[1..={latest_seq}]",
            expect_strategy="verified_non_decreasing_policy_epoch", expect_log_bound=True,
        )

        # 8. Over-budget loop refusal (--max-probes 1 -> exit 2, probe_budget_exhausted).
        record_bisect_check(
            fmt=fmt, label="refuse-over-budget", capsule_id=capsule_id,
            args=[*search, "--max-probes", "1", "--issue", "1", "--state", "closed"],
            expected_exit=2, expected_transition=None,
            predicate_desc="issue:1:closed", range_desc=f"[1..={latest_seq}]",
            expect_error_code="probe_budget_exhausted",
        )

        # 9. Exact head/incarnation pin (permitted twin) vs stale head & wrong incarnation refusals!
        assert rep_p2 is not None
        record_bisect_check(
            fmt=fmt, label="pinned-head-and-incarnation", capsule_id=capsule_id,
            args=[
                *search, "--issue", "1", "--state", "closed",
                "--expected-head", rep_p2["source_head"],
                "--expected-incarnation", rep_p2["repository_incarnation_id"],
            ],
            expected_exit=0, expected_transition=issue_seqs[1],
            predicate_desc="issue:1:closed", range_desc=f"[1..={latest_seq}]",
        )
        stale_head = rep_p2["source_head"][:-1] + ("0" if rep_p2["source_head"][-1] != "0" else "1")
        run_fg(
            f"{fmt}-refuse-stale-head",
            [*search, "--issue", "1", "--state", "closed", "--expected-head", stale_head],
            expected_exit=2,
        )
        run_fg(
            f"{fmt}-refuse-wrong-incarnation",
            [*search, "--issue", "1", "--state", "closed", "--expected-incarnation", "7" * 32],
            expected_exit=2,
        )
        passed += 2

except Exception as exc:
    if failed == 0:
        failed += 1
    log_step(
        {
            "event": "suite_failure",
            "suite": "fg038c-forge-bisect",
            "error": str(exc),
            "replay": str(work / "replay.sh"),
        }
    )
    raise
finally:
    summary = {
        "event": "suite_summary",
        "suite": "fg038c-forge-bisect",
        "source": source_sha,
        "toolchain": toolchain,
        "profile": PROFILE,
        "seed": SEED,
        "pass": passed,
        "fail": failed,
        "unsupported": unsupported,
        "replay": str(work / "replay.sh"),
        "digests": {"binary_sha256": binary_sha},
    }
    log_step(summary)
    print(json.dumps(summary), flush=True)
PY

fge_phase assert
fge_artifact "$EVIDENCE_NDJSON" bisect-evidence-ndjson
fge_artifact "$REPLAY_SCRIPT" replay-command
fge_artifact "$DRIVER_OUT" driver-stdout
fge_artifact "$DRIVER_ERR" driver-stderr

fge_assert_exit FG038C-BISECT-003 0 "$DRIVER_RC" 'SHA-1 and SHA-256 forge bisection campaign matches independent fg-at linear oracle, checkpoint+suffix history, boundary cases, cold replay, and refusals'
fge_assert_cmd FG038C-BISECT-004 'NDJSON evidence log exists and is non-empty' test -s "$EVIDENCE_NDJSON"
SUMMARY_LINE="$(tail -n 1 "$EVIDENCE_NDJSON")"
fge_assert_contains FG038C-BISECT-005 "$SUMMARY_LINE" '"fail": 0' 'NDJSON final summary reports zero failures'
fge_assert_contains FG038C-BISECT-006 "$SUMMARY_LINE" '"unsupported": 0' 'NDJSON final summary reports zero unsupported checks'

fge_phase teardown
