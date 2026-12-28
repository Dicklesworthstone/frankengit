#!/usr/bin/env bash
# e2e: FG-038c clean-environment offline capsule snapshot & bisection campaign
# Owner bead: frankengit-fg038c-bisection-evidence-mtpu
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init fg038c-forge-snapshot-offline
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg038c-bisection-evidence-mtpu
fge_context evidence_class e2e_binary_offline_capsule_evidence
fge_context non_claim 'Proves clean-environment offline fg at and fg bisect over an exported & restored capsule archive with mid-history checkpoint+suffix, repeated deterministic rebuilds, and current-authorization revocation blocking historical disclosure while preserving historical policy as data; does not claim hosted multi-region transport.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd FG038C-OFFLINE-001 'FG_BIN is set to a prebuilt fg executable' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd FG038C-OFFLINE-002 'python3 is available for offline capsule verification and NDJSON emission' command -v python3

FG_SHA256="$(fge_digest_file "$FG_BIN")"
SOURCE_SHA="$(fge__git_revision "$REPO_ROOT")"
TOOLCHAIN="$(fge__toolchain "$REPO_ROOT")"
WORK="$(fge_tempdir fg038c-forge-snapshot-offline)"
EVIDENCE_NDJSON="$WORK/offline-snapshot-evidence.ndjson"
REPLAY_SCRIPT="$WORK/replay.sh"

cat >"$REPLAY_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export FG_BIN="$FG_BIN"
exec bash "$REPO_ROOT/scripts/e2e/forge_snapshot_offline.sh"
EOF
chmod +x "$REPLAY_SCRIPT"

fge_phase action
DRIVER_OUT="$WORK/driver.out"
DRIVER_ERR="$WORK/driver.err"
DRIVER_RC=0
python3 -I -B - "$FG_BIN" "$WORK" "$EVIDENCE_NDJSON" "$SOURCE_SHA" "$TOOLCHAIN" "$FG_SHA256" >"$DRIVER_OUT" 2>"$DRIVER_ERR" <<'PY' || DRIVER_RC=$?
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
import zlib

if not __debug__:
    raise SystemExit("offline snapshot checks require enabled assertions")

fg, work_str, ndjson_str, source_sha, toolchain, binary_sha = sys.argv[1:7]
work = pathlib.Path(work_str)
ndjson_path = pathlib.Path(ndjson_str)
receipts_dir = work / "receipts"
receipts_dir.mkdir(parents=True, exist_ok=True)
clean_home = work / "clean-home"
clean_tmp = work / "clean-tmp"
clean_home.mkdir(parents=True, exist_ok=True)
clean_tmp.mkdir(parents=True, exist_ok=True)

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
OWNER = "33333333333333333333333333333333"
COLLAB = "44444444444444444444444444444444"
DEPROV = "55555555555555555555555555555555"
SEED = "0xF6038C0020261214"
PROFILE = "forge-snapshot-offline-capsule-v1"

passed = 0
failed = 0
unsupported = 0
step_seq = 0


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def log_step(record: dict) -> None:
    line = json.dumps(record, sort_keys=True)
    with ndjson_path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


def clean_offline_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(clean_home),
        "TMPDIR": str(clean_tmp),
        "LC_ALL": "C",
    }


def run_fg(
    label: str,
    args: list[str],
    *,
    expected_exit: int = 0,
    offline_env: bool = False,
) -> tuple[bytes, bytes, int, int]:
    global step_seq
    step_seq += 1
    cmd = [fg, "--timeout-secs", "120", *map(str, args)]
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=180,
        env=clean_offline_env() if offline_env else None,
    )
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


def write_loose_object(source: pathlib.Path, fmt: str, kind: str, body: bytes) -> str:
    framed = kind.encode() + b" " + str(len(body)).encode() + b"\0" + body
    oid = hashlib.new(fmt, framed).hexdigest()
    path = source / "objects" / oid[:2] / oid[2:]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zlib.compress(framed))
    return oid


def extract_head_token_from_at_summary(raw: bytes) -> str:
    for line in raw.decode().splitlines():
        if line.startswith("snapshot at ") and "(head " in line:
            part = line.split("(head ", 1)[1]
            return part.split(",", 1)[0].strip()
    raise AssertionError(f"cannot find head token in fg at output: {raw.decode(errors='replace')}")


def verify_bisect_receipt(raw: bytes) -> dict:
    report = json.loads(raw)
    prefix, tail = raw.strip().rsplit(b',"receipt_sha256":"', 1)
    recomputed = hashlib.sha256(prefix + b"}").hexdigest()
    assert tail == recomputed.encode() + b'"}'
    assert report["receipt_sha256"] == recomputed
    return report


try:
    for fmt in ("sha1", "sha256"):
        live_node = work / f"{fmt}-live-node"
        source = work / f"{fmt}-source-git"
        archive = work / f"{fmt}-capsule.fgsrc"
        verify_scratch = work / f"{fmt}-verify-scratch"
        restored_node = work / f"{fmt}-restored-offline"
        live_scope = [str(live_node), TENANT, REPOSITORY]
        off_scope = [str(restored_node), TENANT, REPOSITORY]

        run_fg(f"{fmt}-init", ["init", *live_scope, fmt])

        # Build native commits/refs without external git.
        blob1 = write_loose_object(source, fmt, "blob", b"offline-v1\n")
        blob2 = write_loose_object(source, fmt, "blob", b"offline-v2\n")
        tree1 = write_loose_object(source, fmt, "tree", b"100644 README\0" + bytes.fromhex(blob1))
        tree2 = write_loose_object(source, fmt, "tree", b"100644 README\0" + bytes.fromhex(blob2))
        main_tip = write_loose_object(
            source,
            fmt,
            "commit",
            f"tree {tree1}\nauthor Offline <offline@example.invalid> 1 +0000\ncommitter Offline <offline@example.invalid> 1 +0000\n\nbase\n".encode(),
        )
        topic_tip = write_loose_object(
            source,
            fmt,
            "commit",
            f"tree {tree2}\nparent {main_tip}\nauthor Offline <offline@example.invalid> 2 +0000\ncommitter Offline <offline@example.invalid> 2 +0000\n\ntopic\n".encode(),
        )
        (source / "refs/heads").mkdir(parents=True, exist_ok=True)
        (source / "refs/heads/main").write_text(main_tip + "\n")
        (source / "refs/heads/topic").write_text(topic_tip + "\n")
        (source / "HEAD").write_text("ref: refs/heads/main\n")

        # 1. Pre-checkpoint history: import, issue open/close, PR open.
        imp_out, _, _, _ = run_fg(
            f"{fmt}-import", ["import", *live_scope, OWNER, f"{fmt}-imp", str(source), "--json"]
        )
        import_seq = int(json.loads(imp_out)["decision_sequence"])

        run_fg(
            f"{fmt}-iss-open",
            [
                "issue", "open", *live_scope, "1", "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-iss-0",
                "--expected-version", "0", "--title", "Offline check", "--body", "seed",
                "--object-format", fmt,
            ],
        )
        iss_close_1_out, _, _, _ = run_fg(
            f"{fmt}-iss-close-1",
            [
                "issue", "close", *live_scope, "1", "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-iss-1",
                "--expected-version", "1", "--object-format", fmt,
            ],
        )
        iss_close_1_seq = int(json.loads(iss_close_1_out)["decision_sequence"])

        pr_open_out, _, _, _ = run_fg(
            f"{fmt}-pr-open",
            [
                "pr", "open", *live_scope, "1", "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-pr-0",
                "--expected-version", "0",
                "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
                "--target-ref", "refs/heads/main", "--expected-target", main_tip,
                "--title", "Offline capsule PR", "--body", "", "--object-format", fmt,
            ],
        )
        pr_open_seq = int(json.loads(pr_open_out)["decision_sequence"])

        # Pin a real candidate approval, then withdraw it after publication.
        bundle = work / f"{fmt}-review.bundle"
        prep_out, _, _, _ = run_fg(f"{fmt}-prepare", [
            "merge", "prepare", *live_scope, "refs/heads/main", str(bundle),
            "--trusted-local", "--source-ref", "refs/heads/topic", "--profile", "path-v1",
            "--author", "Offline <offline@example.invalid>", "--timestamp", "3",
            "--message", "Review offline candidate", "--object-format", fmt,
        ])
        prep = json.loads(prep_out)
        assert prep["outcome"] == "prepared"
        vote = [
            "pr", "review", *live_scope, "1", "--trusted-local", "--principal", COLLAB,
            "--expected-version", "1", "--source-ref", "refs/heads/topic",
            "--target-ref", "refs/heads/main", "--source-tip", topic_tip, "--target-tip", main_tip,
            "--merge-base", prep["merge_base"], "--candidate", prep["candidate_commit"],
            "--policy-epoch", "1",
        ]
        approved, _, _, _ = run_fg(f"{fmt}-approve", [
            *vote, "--idempotency-key", f"{fmt}-approve", "--review-version", "0",
            "--decision", "approve", "--bundle", str(bundle), "--reason", "Reviewed exact candidate",
        ])
        approved_seq = int(json.loads(approved)["decision_sequence"])

        # Mid-history FullClosure checkpoint!
        cp_out, _, _, _ = run_fg(
            f"{fmt}-checkpoint", ["checkpoint", "repository", *live_scope, "--trusted-local"]
        )
        cp_json = json.loads(cp_out)
        assert cp_json["published"] is True
        capsule_id = cp_json["capsule_id"]
        covered = cp_json["source_head"]
        activated = cp_json["published_head"]
        assert covered != activated
        capsule_position = f"capsule:{capsule_id}"
        algorithm, digest = capsule_id.split("/")[-2:]
        compact_position = f"capsule:{algorithm}:{digest}"
        missing_position = compact_position[:-1] + ("1" if digest.endswith("0") else "0")

        withdrawn, _, _, _ = run_fg(f"{fmt}-withdraw", [
            *vote, "--idempotency-key", f"{fmt}-withdraw", "--review-version", "1",
            "--decision", "withdraw", "--reason", "Needs changes",
        ])
        assert int(json.loads(withdrawn)["decision_sequence"]) > approved_seq

        # 2. Post-checkpoint suffix: policy epoch 1->2, issue reopen/close, PR close,
        #    private repo + collaborator grant & revoke + principal deprovision!
        prot_out, _, _, _ = run_fg(
            f"{fmt}-policy-bump",
            [
                "protection", "set", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-prot-1",
                "--expected-version", "0", "--expected-epoch", "1",
                "--admin", OWNER, "--clear", "--object-format", fmt,
            ],
        )
        policy2_seq = int(json.loads(prot_out)["decision_sequence"])

        reopen_out, _, _, _ = run_fg(
            f"{fmt}-iss-reopen",
            [
                "issue", "reopen", *live_scope, "1", "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-iss-2",
                "--expected-version", "2", "--object-format", fmt,
            ],
        )
        reopened = json.loads(reopen_out)
        reopen_seq = int(reopened["decision_sequence"])
        reopen_rcr = reopened["repository_commit_id"]
        assert reopen_rcr and policy2_seq < reopen_seq
        run_fg(
            f"{fmt}-iss-close-2",
            [
                "issue", "close", *live_scope, "1", "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-iss-3",
                "--expected-version", "3", "--object-format", fmt,
            ],
        )
        pr_close_out, _, _, _ = run_fg(
            f"{fmt}-pr-close",
            [
                "pr", "close", *live_scope, "1", "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-pr-1",
                "--expected-version", "1",
                "--source-ref", "refs/heads/topic", "--expected-source", topic_tip,
                "--target-ref", "refs/heads/main", "--expected-target", main_tip,
                "--title", "Offline capsule PR", "--body", "", "--object-format", fmt,
            ],
        )
        pr_close_seq = int(json.loads(pr_close_out)["decision_sequence"])

        # Accounts, private visibility, collaborator grant -> revoke, and principal deprovision!
        run_fg(
            f"{fmt}-acct-owner",
            [
                "account", "create", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-acct-1",
                "--number", "1", "--account-principal", OWNER, "--handle", "owner",
                "--object-format", fmt,
            ],
        )
        run_fg(
            f"{fmt}-acct-collab",
            [
                "account", "create", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-acct-2",
                "--number", "2", "--account-principal", COLLAB, "--handle", "collab",
                "--object-format", fmt,
            ],
        )
        run_fg(
            f"{fmt}-repo-assign",
            [
                "account", "repo", "assign", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-assign",
                "--account", "1", "--repo-id", REPOSITORY, "--route", "/owner/repo.git",
                "--object-format", fmt,
            ],
        )
        run_fg(
            f"{fmt}-repo-private",
            [
                "account", "repo", "set-visibility", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-priv",
                "--repo-id", REPOSITORY, "--visibility", "private",
                "--object-format", fmt,
            ],
        )
        run_fg(
            f"{fmt}-collab-grant",
            [
                "account", "repo", "grant-collaborator", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-grant",
                "--repo-id", REPOSITORY, "--account", "2", "--permission", "read",
                "--object-format", fmt,
            ],
        )
        run_fg(
            f"{fmt}-collab-revoke",
            [
                "account", "repo", "revoke-collaborator", *live_scope, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-revoke",
                "--repo-id", REPOSITORY, "--account", "2",
                "--object-format", fmt,
            ],
        )
        run_fg(
            f"{fmt}-principal-deprov",
            [
                "principal", "deprovision", *live_scope, DEPROV, "--trusted-local",
                "--principal", OWNER, "--idempotency-key", f"{fmt}-deprov",
                "--reason", "offboarded", "--object-format", fmt,
            ],
        )

        # 3. Capture LIVE baseline `fg at` (across checkpoint & policy epoch!) and `fg bisect`.
        live_at_d1, _, _, _ = run_fg(f"{fmt}-live-at-d1", ["at", *live_scope, f"decision:{import_seq}"])
        d1_head_token = extract_head_token_from_at_summary(live_at_d1)
        live_at_head_refs, _, _, _ = run_fg(
            f"{fmt}-live-at-head-refs", ["at", *live_scope, f"head:{d1_head_token}", "refs"]
        )
        live_at_pr_open, _, _, _ = run_fg(
            f"{fmt}-live-at-pr-open", ["at", *live_scope, f"decision:{pr_open_seq}", "prs"]
        )
        live_at_diff, _, _, _ = run_fg(
            f"{fmt}-live-at-diff", ["at", *live_scope, f"decision:{pr_open_seq}", "diff", "latest"]
        )
        live_at_owner, _, _, _ = run_fg(
            f"{fmt}-live-at-owner", ["at", *live_scope, f"decision:{import_seq}", "--actor", OWNER]
        )
        assert b"Policy Epoch: 1" in live_at_owner, "historical policy epoch must remain visible as data"
        assert b"open" in live_at_pr_open
        live_latest, _, _, _ = run_fg(f"{fmt}-live-latest", ["at", *live_scope, "latest"])
        latest_head = extract_head_token_from_at_summary(live_latest)
        latest_seq = int(live_latest.split(b"Decision Sequence: ", 1)[1].splitlines()[0])
        assert latest_seq > pr_close_seq
        live_open, _, _, _ = run_fg(f"{fmt}-live-open", ["at", *live_scope, f"decision:{pr_open_seq}"])
        open_head = extract_head_token_from_at_summary(live_open)
        live_covered, _, _, _ = run_fg(f"{fmt}-live-covered", ["at", *live_scope, f"head:{covered}"])
        assert extract_head_token_from_at_summary(live_covered) == covered
        assert f"Decision Sequence: {approved_seq}\n".encode() in live_covered
        assert len({open_head, covered, activated, latest_head}) == 4

        # The issued RCR and decision name the intervening open version.
        # The issue is closed on both sides of that interval.
        issue_args = ["issues", "--actor", OWNER, "--pin"]
        live_reopen, _, _, _ = run_fg(
            f"{fmt}-live-reopen", ["at", *live_scope, f"decision:{reopen_seq}"]
        )
        reopen_head = extract_head_token_from_at_summary(live_reopen)
        live_reopened, _, _, _ = run_fg(
            f"{fmt}-live-reopened", ["at", *live_scope, f"decision:{reopen_seq}", *issue_args]
        )
        assert b'#1 [open] v3 "Offline check"' in live_reopened
        assert live_reopened.startswith(b"issues at head:")
        for name, position in [("rcr", f"commit:{reopen_rcr}"), ("head", f"head:{reopen_head}")]:
            same, _, _, _ = run_fg(
                f"{fmt}-live-reopened-{name}", ["at", *live_scope, position, *issue_args]
            )
            assert same == live_reopened
        live_closed, _, _, _ = run_fg(
            f"{fmt}-live-closed", ["at", *live_scope, "latest", *issue_args]
        )
        assert b'#1 [closed] v4 "Offline check"' in live_closed

        # The actual receipt names two different heads at one decision.
        # A later policy and PR change must not retarget either selector.
        live_capsule, _, _, _ = run_fg(
            f"{fmt}-live-capsule", ["at", *live_scope, capsule_position]
        )
        assert extract_head_token_from_at_summary(live_capsule) == covered
        assert f"Decision Sequence: {approved_seq}\n".encode() in live_capsule
        assert b"Policy Epoch: 1\n" in live_capsule
        live_activation, _, _, _ = run_fg(
            f"{fmt}-live-activation", ["at", *live_scope, f"head:{activated}"]
        )
        assert extract_head_token_from_at_summary(live_activation) == activated
        assert f"Decision Sequence: {approved_seq}\n".encode() in live_activation
        retention = live_covered.split(b"Retention Root: ", 1)[1].splitlines()[0]
        assert retention.startswith(b"alg:") and len(bytes.fromhex(retention.rsplit(b":", 1)[1].decode())) > 0
        for summary in [live_capsule, live_activation]:
            assert summary.split(b"Retention Root: ", 1)[1].splitlines()[0] == retention
        live_issues, _, _, _ = run_fg(
            f"{fmt}-live-issues", ["at", *live_scope, capsule_position, *issue_args]
        )
        assert b'#1 [closed] v2 "Offline check"' in live_issues
        live_capsule_prs, _, _, _ = run_fg(
            f"{fmt}-live-capsule-prs", ["at", *live_scope, capsule_position, "prs", "--actor", OWNER]
        )
        assert live_capsule_prs.splitlines()[1:] == live_at_pr_open.splitlines()[1:]
        assert b"#1 [open] Offline capsule PR" in live_capsule_prs
        review_args = ["reviews", "1", "--actor", OWNER]
        live_reviews, _, _, _ = run_fg(
            f"{fmt}-live-reviews", ["at", *live_scope, capsule_position, *review_args]
        )
        assert b"PR version 1, policy epoch 1, reviewers 1)" in live_reviews
        assert f"{COLLAB} [Approve, Current] review v1".encode() in live_reviews
        assert f"candidate {prep['candidate_commit']}".encode() in live_reviews
        live_withdrawn, _, _, _ = run_fg(
            f"{fmt}-live-withdrawn", ["at", *live_scope, "latest", *review_args]
        )
        assert f"{COLLAB} [Withdraw, Withdrawn] review v2".encode() in live_withdrawn
        assert b"Reviewed exact candidate" not in live_withdrawn
        live_reverse, _, _, _ = run_fg(
            f"{fmt}-live-reverse", ["at", *live_scope, "latest", "diff", capsule_position]
        )
        assert b"0 ref changes, 1 pull request changes" in live_reverse
        live_pinned, _, _, _ = run_fg(
            f"{fmt}-live-pinned", ["at", *live_scope, "latest", "diff", capsule_position, "--pin"]
        )
        live_exact, _, _, _ = run_fg(
            f"{fmt}-live-exact", ["at", *live_scope, f"head:{latest_head}", "diff", f"head:{covered}"]
        )
        assert live_pinned == live_exact and live_pinned != live_reverse
        live_pair, _, _, _ = run_fg(
            f"{fmt}-live-pair", ["at", *live_scope, capsule_position, "diff", f"head:{activated}"]
        )
        assert b"0 ref changes, 0 pull request changes" in live_pair

        # Current authorization on live node: revoked collaborator & deprovisioned principal refused!
        _, live_rev_err, _, _ = run_fg(
            f"{fmt}-live-at-revoked",
            ["at", *live_scope, f"decision:{import_seq}", "--actor", COLLAB],
            expected_exit=2,
        )
        assert b"access denied" in live_rev_err.lower(), live_rev_err.decode(errors="replace")
        _, live_dep_err, _, _ = run_fg(
            f"{fmt}-live-at-deprov",
            ["at", *live_scope, f"decision:{import_seq}", "--actor", DEPROV],
            expected_exit=2,
        )
        assert b"access denied" in live_dep_err.lower(), live_dep_err.decode(errors="replace")

        bisect_queries = [
            ("policy-2", ["--policy-at-least", "2"], policy2_seq),
            ("issue-closed", ["--issue", "1", "--state", "closed"], iss_close_1_seq),
            ("pr-closed", ["--pull", "1", "--state", "closed"], pr_close_seq),
            ("ref-main", ["--ref", "refs/heads/main", "--equals", main_tip], import_seq),
        ]
        live_bisect: dict[str, bytes] = {}
        for q_label, q_flags, expected_seq in bisect_queries:
            raw, _, _, _ = run_fg(f"{fmt}-live-bis-{q_label}", ["bisect", *live_scope, "--trusted-local", *q_flags])
            rep = verify_bisect_receipt(raw)
            assert int(rep["end"]) == latest_seq
            assert int(rep["first_match"]) == expected_seq
            live_bisect[q_label] = raw

        # 4. Export immutable capsule archive via `fg backup export`.
        exp_out, _, _, exp_ms = run_fg(
            f"{fmt}-backup-export",
            ["backup", "export", str(live_node), str(archive), TENANT, REPOSITORY, "--trusted-local", "--object-format", fmt],
        )
        exp_json = json.loads(exp_out.strip().splitlines()[-1])
        archive_sha = exp_json["sha256"]
        assert sha256_file(archive) == archive_sha
        passed += 1

        # 5. Isolate clean offline environment: rename original node & source Git aside (no live node, no source Git).
        live_node.rename(work / f"{fmt}-live-node.isolated")
        source.rename(work / f"{fmt}-source-git.isolated")
        assert not live_node.exists() and not source.exists()

        # 6. Verify archive with wrong pin (refused) and right pin (verified) in clean offline env.
        bad_sha = ("0" if archive_sha[0] != "0" else "1") + archive_sha[1:]
        run_fg(
            f"{fmt}-verify-bad-pin",
            ["backup", "verify", str(archive), str(verify_scratch), "--trusted-local", "--expected-sha256", bad_sha, "--verification-instance", "801"],
            expected_exit=2,
            offline_env=True,
        )
        assert not verify_scratch.exists()
        ver_out, _, _, _ = run_fg(
            f"{fmt}-verify-ok",
            ["backup", "verify", str(archive), str(verify_scratch), "--trusted-local", "--expected-sha256", archive_sha, "--verification-instance", "801"],
            expected_exit=0,
            offline_env=True,
        )
        ver_json = json.loads(ver_out.strip().splitlines()[-1])
        assert ver_json["object_graph_verified"] is True
        assert not verify_scratch.exists()
        passed += 2

        # 7. Restore archive into clean offline directory (wrong pin refused, right pin restored).
        run_fg(
            f"{fmt}-restore-bad-pin",
            ["backup", "restore", str(archive), str(restored_node), "--trusted-local", "--expected-sha256", bad_sha, "--destination-instance", "802"],
            expected_exit=2,
            offline_env=True,
        )
        assert not restored_node.exists()
        res_out, _, _, res_ms = run_fg(
            f"{fmt}-restore-ok",
            ["backup", "restore", str(archive), str(restored_node), "--trusted-local", "--expected-sha256", archive_sha, "--destination-instance", "802"],
            expected_exit=0,
            offline_env=True,
        )
        res_json = json.loads(res_out.strip().splitlines()[-1])
        assert res_json["reopened_and_verified"] is True
        passed += 2

        # 8. Repeated OFFLINE `fg at` on restored clean node: byte-identical to live baseline!
        at_checks = [
            ("at-d1", [f"decision:{import_seq}"], live_at_d1, d1_head_token),
            ("at-head-refs", [f"head:{d1_head_token}", "refs"], live_at_head_refs, d1_head_token),
            ("at-latest", ["latest"], live_latest, latest_head),
            ("at-covered", [f"head:{covered}"], live_covered, covered),
            ("at-pr-open", [f"decision:{pr_open_seq}", "prs"], live_at_pr_open, open_head),
            ("at-diff", [f"decision:{pr_open_seq}", "diff", "latest"], live_at_diff, open_head),
            ("at-owner", [f"decision:{import_seq}", "--actor", OWNER], live_at_owner, d1_head_token),
            ("at-capsule", [capsule_position], live_capsule, covered),
            ("at-compact", [compact_position], live_capsule, covered),
            ("at-activation", [f"head:{activated}"], live_activation, activated),
            ("at-issues", [capsule_position, *issue_args], live_issues, covered),
            ("at-issues-reopened", [f"decision:{reopen_seq}", *issue_args], live_reopened, reopen_head),
            ("at-issues-rcr", [f"commit:{reopen_rcr}", *issue_args], live_reopened, reopen_head),
            ("at-issues-latest", ["latest", *issue_args], live_closed, latest_head),
            ("at-pinned", ["latest", "diff", capsule_position, "--pin"], live_pinned, latest_head),
            ("at-capsule-prs", [capsule_position, "prs", "--actor", OWNER], live_capsule_prs, covered),
            ("at-reviews", [capsule_position, *review_args], live_reviews, covered),
            ("at-withdrawn", ["latest", *review_args], live_withdrawn, latest_head),
            ("at-reverse", ["latest", "diff", capsule_position], live_reverse, latest_head),
            ("at-pair", [capsule_position, "diff", f"head:{activated}"], live_pair, covered),
        ]
        decisions = {d1_head_token: import_seq, open_head: pr_open_seq, covered: approved_seq,
                     activated: approved_seq, latest_head: latest_seq, reopen_head: reopen_seq}
        diff_heads = {"at-diff": latest_head, "at-reverse": covered, "at-pair": activated, "at-pinned": covered}
        for label, tail_args, live_expected, selected_head in at_checks:
            off_1, _, rc1, dur1 = run_fg(
                f"{fmt}-offline-{label}-run1", ["at", *off_scope, *tail_args], offline_env=True
            )
            off_2, _, _, _ = run_fg(
                f"{fmt}-offline-{label}-run2", ["at", *off_scope, *tail_args], offline_env=True
            )
            assert off_1 == live_expected, f"{fmt}/{label}: offline fg at differed from live"
            assert off_1 == off_2, f"{fmt}/{label}: repeated offline fg at was nondeterministic"
            passed += 1
            log_step(
                {
                    "event": "offline_snapshot_step",
                    "format": fmt,
                    "step": label,
                    "ok": True,
                    "source": source_sha,
                    "toolchain": toolchain,
                    "capsule": {"capsule_id": capsule_id, "archive_sha256": archive_sha},
                    "head": selected_head,
                    "other_head": diff_heads.get(label),
                    "range": f"[1..={max(decisions[selected_head], decisions[diff_heads.get(label, selected_head)])}]",
                    "predicate": "snapshot_projection",
                    "profile": PROFILE,
                    "command": [fg, "at", *off_scope, *tail_args],
                    "exit": rc1,
                    "duration_ms": dur1,
                    "expected_transition": None,
                    "actual_transition": None,
                    "probes": [],
                    "authorization": "owner_permitted" if "--actor" in tail_args else "trusted_local",
                    "seed": SEED,
                    "digests": {
                        "binary_sha256": binary_sha,
                        "archive_sha256": archive_sha,
                        "output_sha256": hashlib.sha256(off_1).hexdigest(),
                    },
                }
            )

        # Unknown IDs, including the right endpoint of a diff, never fall back
        # to the live image. The actor check must precede historical disclosure.
        for label, args, reason in [
            ("absent", [missing_position], b"not found in repository history"),
            ("absent-right", ["latest", "diff", missing_position], b"not found in repository history"),
            ("wrong-domain", [f"head:{capsule_id}"], b"invalid snapshot position"),
            ("revoked-capsule", [capsule_position, "prs", "--actor", COLLAB], b"access denied"),
            ("revoked-issues", [capsule_position, "issues", "--pin", "--actor", COLLAB], b"access denied"),
            ("revoked-reviewer", [capsule_position, "reviews", "1", "--actor", COLLAB], b"access denied"),
            ("deprovisioned-capsule", [capsule_position, "--actor", DEPROV], b"access denied"),
        ]:
            refused_out, refused_err, _, _ = run_fg(
                f"{fmt}-offline-{label}", ["at", *off_scope, *args], expected_exit=2, offline_env=True
            )
            assert not refused_out and reason in refused_err.lower(), (label, refused_out, refused_err)
            passed += 1

        # 9. Offline current authorization: revoked collaborator & deprovisioned principal STILL refused!
        for auth_label, principal_hex in (("revoked-collab", COLLAB), ("deprovisioned", DEPROV)):
            _, err_bytes, rc_auth, dur_auth = run_fg(
                f"{fmt}-offline-at-{auth_label}",
                ["at", *off_scope, f"decision:{import_seq}", "--actor", principal_hex],
                expected_exit=2,
                offline_env=True,
            )
            assert b"access denied" in err_bytes.lower(), err_bytes.decode(errors="replace")
            passed += 1
            log_step(
                {
                    "event": "offline_authorization_refusal",
                    "format": fmt,
                    "step": auth_label,
                    "ok": True,
                    "source": source_sha,
                    "toolchain": toolchain,
                    "capsule": {"capsule_id": capsule_id, "archive_sha256": archive_sha},
                    "head": d1_head_token,
                    "range": f"[{import_seq}..={import_seq}]",
                    "predicate": "current_authorization_disclosure",
                    "profile": PROFILE,
                    "command": [fg, "at", *off_scope, f"decision:{import_seq}", "--actor", principal_hex],
                    "exit": rc_auth,
                    "duration_ms": dur_auth,
                    "expected_transition": None,
                    "actual_transition": None,
                    "probes": [],
                    "authorization": f"denied:{auth_label}",
                    "seed": SEED,
                    "digests": {"binary_sha256": binary_sha, "archive_sha256": archive_sha},
                }
            )

        # 10. Repeated OFFLINE `fg bisect` on restored clean node: byte-identical receipts & digests!
        for q_label, q_flags, expected_seq in bisect_queries:
            off_raw_1, _, rc_b, dur_b = run_fg(
                f"{fmt}-offline-bis-{q_label}-run1",
                ["bisect", *off_scope, "--trusted-local", *q_flags],
                offline_env=True,
            )
            off_raw_2, _, _, _ = run_fg(
                f"{fmt}-offline-bis-{q_label}-run2",
                ["bisect", *off_scope, "--trusted-local", *q_flags],
                offline_env=True,
            )
            assert off_raw_1 == live_bisect[q_label], f"{fmt}/{q_label}: offline bisect differed from live"
            assert off_raw_1 == off_raw_2, f"{fmt}/{q_label}: repeated offline bisect nondeterministic"
            rep = verify_bisect_receipt(off_raw_1)
            assert int(rep["first_match"]) == expected_seq
            passed += 1
            log_step(
                {
                    "event": "offline_bisect_step",
                    "format": fmt,
                    "step": q_label,
                    "ok": True,
                    "source": source_sha,
                    "toolchain": toolchain,
                    "capsule": {"capsule_id": capsule_id, "archive_sha256": archive_sha},
                    "head": rep["source_head"],
                    "range": f"[{rep['requested_start']}..={rep['end']}]",
                    "predicate": q_label,
                    "profile": rep["profile"],
                    "command": [fg, "bisect", *off_scope, "--trusted-local", *q_flags],
                    "exit": rc_b,
                    "duration_ms": dur_b,
                    "expected_transition": expected_seq,
                    "actual_transition": int(rep["first_match"]),
                    "probes": rep["probes"],
                    "authorization": rep["authorization"],
                    "seed": SEED,
                    "digests": {
                        "binary_sha256": binary_sha,
                        "archive_sha256": archive_sha,
                        "receipt_sha256": rep["receipt_sha256"],
                        "positions_sha256": rep["positions_sha256"],
                    },
                }
            )

        # Verify exported archive remained completely immutable across all offline operations.
        assert sha256_file(archive) == archive_sha
        passed += 1

except Exception as exc:
    if failed == 0:
        failed += 1
    log_step(
        {
            "event": "suite_failure",
            "suite": "fg038c-forge-snapshot-offline",
            "error": str(exc),
            "replay": str(work / "replay.sh"),
        }
    )
    raise
finally:
    summary = {
        "event": "suite_summary",
        "suite": "fg038c-forge-snapshot-offline",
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
fge_artifact "$EVIDENCE_NDJSON" offline-snapshot-evidence-ndjson
fge_artifact "$REPLAY_SCRIPT" replay-command
fge_artifact "$DRIVER_OUT" driver-stdout
fge_artifact "$DRIVER_ERR" driver-stderr
for cap in "$WORK/sha1-capsule.fgsrc" "$WORK/sha256-capsule.fgsrc"; do
  if [[ -f "$cap" ]]; then
    fge_artifact "$cap" "$(basename "$cap")"
  fi
done

fge_assert_exit FG038C-OFFLINE-003 0 "$DRIVER_RC" 'SHA-1 and SHA-256 clean-environment offline capsule fg at and fg bisect match live node byte-for-byte with current-authorization revocation enforced'
fge_assert_cmd FG038C-OFFLINE-004 'NDJSON evidence log exists and is non-empty' test -s "$EVIDENCE_NDJSON"
SUMMARY_LINE="$(tail -n 1 "$EVIDENCE_NDJSON")"
fge_assert_contains FG038C-OFFLINE-005 "$SUMMARY_LINE" '"fail": 0' 'NDJSON final summary reports zero failures'
fge_assert_contains FG038C-OFFLINE-006 "$SUMMARY_LINE" '"unsupported": 0' 'NDJSON final summary reports zero unsupported checks'

fge_phase teardown
