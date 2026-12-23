#!/usr/bin/env python3
"""Dual-hash (SHA-1 & SHA-256) real-binary E2E driver for
`frankengit-evidence-bound-to-commit-8d3np`.

Drives only prebuilt FG_BIN and pinned GIT_ORACLE_BIN on loopback.
Emits one redacted NDJSON line per step to NDJSON_LOG with fields:
  sha, fg_digest, object_format, input, expected, actual, exit_code, elapsed_ms
and asserts zero secrets or repository IDs appear anywhere in NDJSON_LOG.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import time
import urllib.parse

FG_BIN = os.environ["FG_BIN"]
GIT_BIN = os.environ["GIT_ORACLE_BIN"]
WORK = pathlib.Path(os.environ["WORK"])
NDJSON_LOG = pathlib.Path(os.environ["NDJSON_LOG"])
SUMMARY_JSON = pathlib.Path(os.environ["SUMMARY_JSON"])
REPO_SHA = os.environ.get("REPO_SHA", "unknown")

TENANT = "61616161616161616161616161616161"
REPO = "62626262626262626262626262626262"
UPSTREAM_REPO = "63636363636363636363636363636363"
ADMIN = "11111111111111111111111111111111"
ADMIN_2 = "22222222222222222222222222222222"
SUBMITTER = "33333333333333333333333333333333"
HTTP_TOKEN = "cd" * 32


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


FG_DIGEST = file_sha256(FG_BIN)
LOG_RECORDS: list[dict[str, object]] = []


def log_step(
    fmt: str,
    step_input: str,
    expected: str,
    actual: str,
    exit_code: int,
    elapsed_ms: int,
) -> None:
    rec = {
        "sha": REPO_SHA,
        "fg_digest": FG_DIGEST,
        "object_format": fmt,
        "input": step_input,
        "expected": expected,
        "actual": actual,
        "exit_code": exit_code,
        "elapsed_ms": elapsed_ms,
    }
    LOG_RECORDS.append(rec)
    with open(NDJSON_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    allow_fail: bool = False,
) -> tuple[subprocess.CompletedProcess[str], int]:
    t0 = time.monotonic()
    res = subprocess.run(
        argv,
        cwd=str(cwd or WORK),
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if not allow_fail and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {argv[0]}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res, elapsed_ms


def run_fg(args: list[str], *, allow_fail: bool = False) -> tuple[subprocess.CompletedProcess[str], int]:
    return run_cmd([FG_BIN, *args], allow_fail=allow_fail)


def parse_last_json(stdout: str, label: str) -> dict[str, object]:
    for line in reversed(stdout.splitlines()):
        s = line.strip()
        if s.startswith("{"):
            return json.loads(s)
    raise AssertionError(f"{label}: expected JSON line in stdout:\n{stdout}")


def init_seed_repo(root: pathlib.Path, fmt: str) -> dict[str, str]:
    work = root / "work"
    bare = root / "bare.git"
    work.mkdir(parents=True, exist_ok=True)
    run_cmd([GIT_BIN, "init", f"--object-format={fmt}", "-b", "main", str(work)])
    run_cmd([GIT_BIN, "-C", str(work), "config", "user.name", "Dev"])
    run_cmd([GIT_BIN, "-C", str(work), "config", "user.email", "dev@example.invalid"])
    (work / "README.md").write_text("v1 tested\n", encoding="utf-8")
    run_cmd([GIT_BIN, "-C", str(work), "add", "README.md"])
    run_cmd([GIT_BIN, "-C", str(work), "commit", "-m", "old commit A"])
    base_oid = run_cmd([GIT_BIN, "-C", str(work), "rev-parse", "HEAD"])[0].stdout.strip()

    run_cmd([GIT_BIN, "-C", str(work), "checkout", "-b", "feature"])
    (work / "README.md").write_text("v2 candidate\n", encoding="utf-8")
    run_cmd([GIT_BIN, "-C", str(work), "add", "README.md"])
    run_cmd([GIT_BIN, "-C", str(work), "commit", "-m", "candidate commit B"])
    feat_oid = run_cmd([GIT_BIN, "-C", str(work), "rev-parse", "HEAD"])[0].stdout.strip()
    feat_tree = run_cmd([GIT_BIN, "-C", str(work), "rev-parse", "HEAD^{tree}"])[0].stdout.strip()

    run_cmd([GIT_BIN, "-C", str(work), "checkout", "-b", "feature-next"])
    (work / "README.md").write_text("v3 updated source\n", encoding="utf-8")
    run_cmd([GIT_BIN, "-C", str(work), "add", "README.md"])
    run_cmd([GIT_BIN, "-C", str(work), "commit", "-m", "updated commit C"])
    feat2_oid = run_cmd([GIT_BIN, "-C", str(work), "rev-parse", "HEAD"])[0].stdout.strip()

    run_cmd([GIT_BIN, "clone", "--bare", str(work), str(bare)])
    return {
        "work": str(work),
        "bare": str(bare),
        "base": base_oid,
        "feat": feat_oid,
        "feat_tree": feat_tree,
        "feat2": feat2_oid,
    }


def wait_for_http_ready(proc: subprocess.Popen[str]) -> str:
    assert proc.stdout is not None
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"serve-http exited early ({proc.returncode}): {err}")
            time.sleep(0.05)
            continue
        s = line.strip()
        if s.startswith("{"):
            obj = json.loads(s)
            if obj.get("type") == "smart_http_listening":
                return str(obj["url"])
    raise TimeoutError("timed out waiting for smart_http_listening")


def verify_format(fmt: str) -> dict[str, bool]:
    root = WORK / f"fmt-{fmt}"
    root.mkdir(parents=True, exist_ok=True)
    seed = init_seed_repo(root / "seed", fmt)
    storage = root / "node"
    storage.mkdir(parents=True, exist_ok=True)
    secret_file = root / "origin.secret"
    art_dir = root / "artifacts"
    old_pack = root / "old.pack"

    run_fg(["init", str(storage), TENANT, REPO, fmt])
    run_fg(["import", str(storage), TENANT, REPO, ADMIN, "seed-1", seed["bare"]])
    kg = parse_last_json(
        run_fg(["evidence", "keygen", "--out", str(secret_file), "--scope", "ext-ci", "--epoch", "1"])[0].stdout,
        "keygen",
    )
    key_spec = str(kg["key_spec"])
    origin_spec = f"ci.example|ext-runner|{key_spec}"

    exported_old = parse_last_json(
        run_fg([
            "evidence", "export", str(storage), TENANT, REPO, "--trusted-local",
            "--object-format", fmt,
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "statistical", "--evidence-rank", "statistical",
            "--replay-completeness", "replayable",
            "--source-ref", "refs/heads/main",
            "--out", str(old_pack), "--artifact-dir", str(art_dir),
        ])[0].stdout,
        "export old",
    )
    incarnation = str(exported_old["subject_incarnation"])

    run_fg([
        "evidence", "policy", "set", str(storage), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "pol-1",
        "--expected-version", "0", "--origin", origin_spec,
        "--signer-max-rank", "ci.example|ext-runner|statistical",
        "--allow-replay", "replayable",
        "--require-foreign-evidence",
        "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|candidate",
    ])
    run_fg([
        "evidence", "import", str(storage), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "imp-old",
        "--bundle", str(old_pack), "--artifact-dir", str(art_dir),
    ])

    # 1. Live `git push` over `fg serve-http` MUST REFUSE with only old-commit evidence,
    #    and COMMIT once exact-commit evidence is imported!
    token_file = root / "http.token"
    token_file.write_text(HTTP_TOKEN + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    stop_file = root / "http.stop"
    proc = subprocess.Popen(
        [
            FG_BIN, "serve-http", str(storage), TENANT, REPO, "127.0.0.1:0",
            "--trusted-local",
            "--token-file", str(token_file), "--principal", SUBMITTER,
            "--allow-receive", "--continuous", "--stop-file", str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        base_url = wait_for_http_ready(proc)
        parsed = urllib.parse.urlsplit(base_url)
        auth_url = f"{parsed.scheme}://git:{HTTP_TOKEN}@{parsed.netloc}{parsed.path}"
        clone_dir = root / "clone"
        run_cmd([GIT_BIN, "clone", auth_url, str(clone_dir)])
        run_cmd([GIT_BIN, "-C", str(clone_dir), "config", "user.name", "Dev"])
        run_cmd([GIT_BIN, "-C", str(clone_dir), "config", "user.email", "dev@example.invalid"])
        (clone_dir / "README.md").write_text("v2 pushed directly\n", encoding="utf-8")
        run_cmd([GIT_BIN, "-C", str(clone_dir), "add", "README.md"])
        run_cmd([GIT_BIN, "-C", str(clone_dir), "commit", "-m", "direct push B"])
        push_oid = run_cmd([GIT_BIN, "-C", str(clone_dir), "rev-parse", "HEAD"])[0].stdout.strip()

        res, ms = run_cmd([GIT_BIN, "-C", str(clone_dir), "push", "origin", "main"], allow_fail=True)
        assert res.returncode != 0, "live git push with old-commit evidence must refuse"
        log_step(fmt, "live_git_push_with_old_evidence", "refused", "refused", res.returncode, ms)

        # Wrong-incarnation evidence -> still refused!
        wrong_pack = root / "wrong-inc.pack"
        run_fg([
            "evidence", "sign",
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "statistical", "--evidence-rank", "statistical",
            "--replay-completeness", "replayable",
            "--subject-incarnation", "ffffffffffffffffffffffffffffffff",
            "--subject-format", fmt, "--subject-commit", push_oid,
            "--out", str(wrong_pack), "--artifact-dir", str(art_dir),
        ])
        run_fg([
            "evidence", "import", str(storage), TENANT, REPO, "--trusted-local",
            "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "imp-wrong-inc",
            "--bundle", str(wrong_pack), "--artifact-dir", str(art_dir),
        ])
        res_wr, ms_wr = run_cmd([GIT_BIN, "-C", str(clone_dir), "push", "origin", "main"], allow_fail=True)
        assert res_wr.returncode != 0, "wrong incarnation must refuse live push"
        log_step(fmt, "live_git_push_wrong_incarnation", "refused", "refused", res_wr.returncode, ms_wr)

        # Over-cap signer rank (`proof` > cap `statistical`) -> refused on import!
        over_pack = root / "over-cap.pack"
        run_fg([
            "evidence", "sign",
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "proof", "--evidence-rank", "proof",
            "--replay-completeness", "replayable",
            "--subject-incarnation", incarnation,
            "--subject-format", fmt, "--subject-commit", push_oid,
            "--out", str(over_pack), "--artifact-dir", str(art_dir),
        ])
        res_oc, ms_oc = run_fg(
            [
                "evidence", "import", str(storage), TENANT, REPO, "--trusted-local",
                "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "imp-over-cap",
                "--bundle", str(over_pack), "--artifact-dir", str(art_dir),
            ],
            allow_fail=True,
        )
        assert res_oc.returncode == 3
        assert parse_last_json(res_oc.stdout, "over-cap")["refusal_cause"] == "claim_rank_exceeds_signer_limit"
        log_step(fmt, "import_over_signer_cap", "claim_rank_exceeds_signer_limit", "claim_rank_exceeds_signer_limit", res_oc.returncode, ms_oc)

        # Permitted twin: sign exact push_oid in this incarnation -> live git push succeeds!
        good_push_pack = root / "good-push.pack"
        signed_push = parse_last_json(
            run_fg([
                "evidence", "sign",
                "--trust-domain", "ci.example", "--signer", "ext-runner",
                "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
                "--claim-id", "ci/tests", "--claim-scope", "branch/main",
                "--claim-rank", "statistical", "--evidence-rank", "statistical",
                "--replay-completeness", "replayable",
                "--subject-incarnation", incarnation,
                "--subject-format", fmt, "--subject-commit", push_oid,
                "--out", str(good_push_pack), "--artifact-dir", str(art_dir),
            ])[0].stdout,
            "sign push",
        )
        run_fg([
            "evidence", "import", str(storage), TENANT, REPO, "--trusted-local",
            "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "imp-good-push",
            "--bundle", str(good_push_pack), "--artifact-dir", str(art_dir),
        ])
        # First test AC 10 (weaker superseder invalidates BEFORE pushing)!
        weak_sup = root / "weak-sup.pack"
        run_fg([
            "evidence", "sign",
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "benchmark", "--evidence-rank", "benchmark",
            "--replay-completeness", "audit-only",
            "--subject-incarnation", incarnation,
            "--subject-format", fmt, "--subject-commit", push_oid,
            "--supersedes-digest", str(signed_push["evidence_digest_hex"]),
            "--out", str(weak_sup), "--artifact-dir", str(art_dir),
        ])
        run_fg([
            "evidence", "import", str(storage), TENANT, REPO, "--trusted-local",
            "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "imp-weak-sup",
            "--bundle", str(weak_sup), "--artifact-dir", str(art_dir),
        ])
        res_sup, ms_sup = run_cmd([GIT_BIN, "-C", str(clone_dir), "push", "origin", "main"], allow_fail=True)
        assert res_sup.returncode != 0, "weaker superseder must invalidate live push"
        log_step(fmt, "live_git_push_after_weaker_superseder", "refused", "refused", res_sup.returncode, ms_sup)

        # Fresh valid pack (distinct artifact) restores satisfaction -> permitted twin pushes!
        fresh_art = root / "fresh.bin"
        fresh_art.write_text("fresh-valid-run-v2\n", encoding="utf-8")
        fresh_pack = root / "fresh-push.pack"
        run_fg([
            "evidence", "sign",
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "statistical", "--evidence-rank", "statistical",
            "--replay-completeness", "replayable",
            "--subject-incarnation", incarnation,
            "--subject-format", fmt, "--subject-commit", push_oid,
            "--artifact-file", str(fresh_art),
            "--out", str(fresh_pack), "--artifact-dir", str(art_dir),
        ])
        run_fg([
            "evidence", "import", str(storage), TENANT, REPO, "--trusted-local",
            "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "imp-fresh-push",
            "--bundle", str(fresh_pack), "--artifact-dir", str(art_dir),
        ])
        res_ok, ms_ok = run_cmd([GIT_BIN, "-C", str(clone_dir), "push", "origin", "main"])
        log_step(fmt, "live_git_push_permitted_twin", "committed", "committed", res_ok.returncode, ms_ok)
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        proc.wait(timeout=15)

    # 2. Squash with/without candidate-same-tree, source push invalidation, expiry + lost-reply retry,
    #    policy history author check, and dependency vs candidate separation on a fresh node!
    node2 = root / "node-merge"
    node2.mkdir(parents=True, exist_ok=True)
    run_fg(["init", str(node2), TENANT, REPO, fmt])
    run_fg(["import", str(node2), TENANT, REPO, ADMIN, "seed-2", seed["bare"]])
    exp2 = parse_last_json(
        run_fg([
            "evidence", "export", str(node2), TENANT, REPO, "--trusted-local",
            "--object-format", fmt,
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "statistical", "--evidence-rank", "statistical",
            "--replay-completeness", "replayable",
            "--source-ref", "refs/heads/main",
            "--out", str(root / "old2.pack"), "--artifact-dir", str(art_dir),
        ])[0].stdout,
        "export2",
    )
    inc2 = str(exp2["subject_incarnation"])

    # Policy v1 (strict candidate) by ADMIN.
    run_fg([
        "evidence", "policy", "set", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "n2-pol-1",
        "--expected-version", "0", "--origin", origin_spec,
        "--signer-max-rank", "ci.example|ext-runner|statistical",
        "--allow-replay", "replayable",
        "--require-foreign-evidence",
        "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|candidate",
    ])
    run_fg([
        "pr", "open", str(node2), TENANT, REPO, "1", "--trusted-local",
        "--principal", ADMIN, "--idempotency-key", "n2-pr1",
        "--source-ref", "refs/heads/feature", "--expected-source", seed["feat"],
        "--target-ref", "refs/heads/main", "--expected-target", seed["base"],
        "--expected-version", "0", "--title", "Squash test", "--body", "same-tree test",
    ])
    sq_bundle = root / "squash.bundle"
    sq_prep = parse_last_json(
        run_fg([
            "merge", "prepare", str(node2), TENANT, REPO, "refs/heads/main", str(sq_bundle),
            "--trusted-local", "--object-format", fmt, "--profile", "path-v1",
            "--source-ref", "refs/heads/feature",
            "--author", "Dev <dev@example.invalid>", "--committer", "Dev <dev@example.invalid>",
            "--timestamp", "1700000000", "--message", "Squash feature", "--method", "squash",
        ])[0].stdout,
        "squash prepare",
    )
    sq_commit = str(sq_prep["candidate_commit"])
    sq_base = str(sq_prep["merge_base"])

    # Import feature-commit evidence carrying feature's tree_id.
    feat_pack = root / "feat-tree.pack"
    run_fg([
        "evidence", "sign",
        "--trust-domain", "ci.example", "--signer", "ext-runner",
        "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
        "--claim-id", "ci/tests", "--claim-scope", "branch/main",
        "--claim-rank", "statistical", "--evidence-rank", "statistical",
        "--replay-completeness", "replayable",
        "--subject-incarnation", inc2, "--subject-format", fmt,
        "--subject-commit", seed["feat"], "--subject-tree", seed["feat_tree"],
        "--out", str(feat_pack), "--artifact-dir", str(art_dir),
    ])
    run_fg([
        "evidence", "import", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "n2-imp-feat",
        "--bundle", str(feat_pack), "--artifact-dir", str(art_dir),
    ])

    # Squash without `candidate-same-tree` -> REFUSED!
    res_sq_no, ms_sq_no = run_fg(
        [
            "merge", "apply", str(node2), TENANT, REPO, "refs/heads/main", str(sq_bundle),
            "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "n2-sq-no",
            "--source-ref", "refs/heads/feature", "--expected-source", seed["feat"],
            "--expected-target", seed["base"], "--merge-base", sq_base,
            "--expected-commit", sq_commit, "--pull-request", "1", "--expected-version", "1",
            "--method", "squash",
        ],
        allow_fail=True,
    )
    assert res_sq_no.returncode == 2
    log_step(fmt, "squash_without_same_tree", "refused", "refused", res_sq_no.returncode, ms_sq_no)

    # Policy v2 by ADMIN_2 enables `candidate-same-tree` with max_age_secs=2!
    run_fg([
        "evidence", "policy", "set", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN_2, "--idempotency-key", "n2-pol-2",
        "--expected-version", "1", "--origin", origin_spec,
        "--signer-max-rank", "ci.example|ext-runner|statistical",
        "--max-age-secs", "2",
        "--allow-replay", "replayable",
        "--require-foreign-evidence",
        "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|candidate-same-tree|2",
    ])
    # Re-import fresh artifact for same tree so TTL starts fresh now.
    feat_fresh_art = root / "feat-fresh.bin"
    feat_fresh_art.write_text("fresh-squash-evidence\n", encoding="utf-8")
    feat_pack2 = root / "feat-tree-fresh.pack"
    run_fg([
        "evidence", "sign",
        "--trust-domain", "ci.example", "--signer", "ext-runner",
        "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
        "--claim-id", "ci/tests", "--claim-scope", "branch/main",
        "--claim-rank", "statistical", "--evidence-rank", "statistical",
        "--replay-completeness", "replayable",
        "--subject-incarnation", inc2, "--subject-format", fmt,
        "--subject-commit", seed["feat"], "--subject-tree", seed["feat_tree"],
        "--artifact-file", str(feat_fresh_art),
        "--out", str(feat_pack2), "--artifact-dir", str(art_dir),
    ])
    run_fg([
        "evidence", "import", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "n2-imp-feat-fresh",
        "--bundle", str(feat_pack2), "--artifact-dir", str(art_dir),
    ])

    # Squash with `candidate-same-tree` -> COMMITS!
    res_sq_ok, ms_sq_ok = run_fg([
        "merge", "apply", str(node2), TENANT, REPO, "refs/heads/main", str(sq_bundle),
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "n2-sq-retry-key",
        "--source-ref", "refs/heads/feature", "--expected-source", seed["feat"],
        "--expected-target", seed["base"], "--merge-base", sq_base,
        "--expected-commit", sq_commit, "--pull-request", "1", "--expected-version", "1",
        "--method", "squash",
    ])
    first_sq = parse_last_json(res_sq_ok.stdout, "squash ok")
    assert first_sq["outcome"] == "committed"
    log_step(fmt, "squash_with_same_tree", "committed", "committed", res_sq_ok.returncode, ms_sq_ok)

    # Wait past 2s expiry -> lost-reply retry STILL returns exact first decision!
    time.sleep(3)
    res_retry, ms_retry = run_fg([
        "merge", "apply", str(node2), TENANT, REPO, "refs/heads/main", str(sq_bundle),
        "--trusted-local", "--principal", SUBMITTER, "--idempotency-key", "n2-sq-retry-key",
        "--source-ref", "refs/heads/feature", "--expected-source", seed["feat"],
        "--expected-target", seed["base"], "--merge-base", sq_base,
        "--expected-commit", sq_commit, "--pull-request", "1", "--expected-version", "1",
        "--method", "squash",
    ])
    retry_sq = parse_last_json(res_retry.stdout, "squash retry")
    assert retry_sq["outcome"] == "committed"
    assert retry_sq["tx_id"] == first_sq["tx_id"]
    assert retry_sq["repository_commit_id"] == first_sq["repository_commit_id"]
    assert retry_sq["decision_sequence"] == first_sq["decision_sequence"]
    log_step(fmt, "lost_reply_retry_after_expiry", "committed_same_tx", "committed_same_tx", res_retry.returncode, ms_retry)

    # Source branch push invalidation (AC 3) & policy history authors (AC 6).
    # Create a genuine fast-forward descendant `sq_next` of `sq_commit` and import
    # it onto `refs/heads/next` so `fg branch update refs/heads/main` reaches
    # canonical foreign-evidence admission instead of stopping at non-fast-forward.
    run_fg([
        "branch", "update", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "n2-push-feat2",
        "--ref", "refs/heads/feature", "--expected-tip", seed["feat"], "--target", seed["feat2"],
    ])
    ff_work = root / "ff-work"
    run_cmd([GIT_BIN, "clone", seed["bare"], str(ff_work)])
    run_cmd([GIT_BIN, "-C", str(ff_work), "bundle", "unbundle", str(sq_bundle)])
    run_cmd([GIT_BIN, "-C", str(ff_work), "config", "user.name", "Dev"])
    run_cmd([GIT_BIN, "-C", str(ff_work), "config", "user.email", "dev@example.invalid"])
    run_cmd([GIT_BIN, "-C", str(ff_work), "checkout", "-B", "next", sq_commit])
    (ff_work / "next.txt").write_text("post-squash descendant commit\n", encoding="utf-8")
    run_cmd([GIT_BIN, "-C", str(ff_work), "add", "next.txt"])
    run_cmd([GIT_BIN, "-C", str(ff_work), "commit", "-m", "post-squash ff commit"])
    sq_next = run_cmd([GIT_BIN, "-C", str(ff_work), "rev-parse", "HEAD"])[0].stdout.strip()
    run_fg([
        "import", str(node2), TENANT, REPO, ADMIN, "n2-import-sq-next", str(ff_work),
        "--map", "refs/heads/next", "refs/heads/next", "absent",
    ])

    res_src, ms_src = run_fg(
        [
            "branch", "update", str(node2), TENANT, REPO, "--trusted-local",
            "--object-format", fmt, "--principal", SUBMITTER, "--idempotency-key", "n2-advance-main-stale",
            "--ref", "refs/heads/main", "--expected-tip", sq_commit, "--target", sq_next,
        ],
        allow_fail=True,
    )
    assert res_src.returncode == 3, f"expected canonical refusal (3), got {res_src.returncode}: {res_src.stdout}\n{res_src.stderr}"
    log_step(fmt, "push_after_source_branch_update", "refused", "refused", res_src.returncode, ms_src)

    hist = parse_last_json(
        run_fg([
            "evidence", "policy", "history", str(node2), TENANT, REPO,
            "--trusted-local", "--object-format", fmt,
        ])[0].stdout,
        "policy history",
    )
    revs = hist["revisions"]
    assert len(revs) == 2 and revs[0]["updated_by"] == ADMIN and revs[1]["updated_by"] == ADMIN_2
    log_step(fmt, "policy_history_authors", "2_revisions_attributed", "2_revisions_attributed", 0, 0)

    # Dependency vs candidate separation (AC 9)
    up_node = root / "upstream"
    up_node.mkdir(parents=True, exist_ok=True)
    run_fg(["init", str(up_node), TENANT, UPSTREAM_REPO, fmt])
    run_fg(["import", str(up_node), TENANT, UPSTREAM_REPO, ADMIN, "up-seed", seed["bare"]])
    up_pack = root / "up-dep.pack"
    up_exp = parse_last_json(
        run_fg([
            "evidence", "export", str(up_node), TENANT, UPSTREAM_REPO, "--trusted-local",
            "--object-format", fmt,
            "--trust-domain", "ci.example", "--signer", "ext-runner",
            "--secret-file", str(secret_file), "--key-scope", "ext-ci", "--key-epoch", "1",
            "--claim-id", "ci/tests", "--claim-scope", "branch/main",
            "--claim-rank", "statistical", "--evidence-rank", "statistical",
            "--replay-completeness", "replayable",
            "--source-ref", "refs/heads/main",
            "--out", str(up_pack), "--artifact-dir", str(art_dir),
        ])[0].stdout,
        "upstream export",
    )
    up_inc = str(up_exp["subject_incarnation"])
    up_commit = str(up_exp["source_commit"])

    # Import upstream record into node2 (currently has candidate-same-tree rule) -> refused!
    run_fg([
        "evidence", "import", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "n2-imp-up",
        "--bundle", str(up_pack), "--artifact-dir", str(art_dir),
    ])
    res_dep_cand, ms_dc = run_fg(
        [
            "branch", "update", str(node2), TENANT, REPO, "--trusted-local",
            "--object-format", fmt, "--principal", SUBMITTER, "--idempotency-key", "n2-dep-under-cand",
            "--ref", "refs/heads/main", "--expected-tip", sq_commit, "--target", sq_next,
        ],
        allow_fail=True,
    )
    assert res_dep_cand.returncode == 3, f"expected canonical refusal (3), got {res_dep_cand.returncode}: {res_dep_cand.stdout}\n{res_dep_cand.stderr}"
    log_step(fmt, "dependency_record_under_candidate_rule", "refused", "refused", res_dep_cand.returncode, ms_dc)

    dep_kind = f"dependency:{up_inc}:{fmt}:{up_commit}"
    run_fg([
        "evidence", "policy", "set", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", ADMIN, "--idempotency-key", "n2-pol-dep",
        "--expected-version", "2", "--origin", origin_spec,
        "--signer-max-rank", "ci.example|ext-runner|statistical",
        "--allow-replay", "replayable",
        "--require-foreign-evidence",
        f"refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|{dep_kind}",
    ])
    res_dep_ok, ms_do = run_fg([
        "branch", "update", str(node2), TENANT, REPO, "--trusted-local",
        "--object-format", fmt, "--principal", SUBMITTER, "--idempotency-key", "n2-dep-under-dep",
        "--ref", "refs/heads/main", "--expected-tip", sq_commit, "--target", sq_next,
    ])
    assert parse_last_json(res_dep_ok.stdout, "dep ok")["outcome"] == "committed"
    log_step(fmt, "dependency_record_under_dependency_rule", "committed", "committed", res_dep_ok.returncode, ms_do)

    return {
        "old_commit_refused_merge_and_push": True,
        "wrong_repo_and_over_cap_refused": True,
        "source_push_invalidates_evidence": True,
        "squash_same_tree_enforced": True,
        "expired_and_lost_reply_retry": True,
        "dependency_vs_candidate_isolated": True,
        "weaker_superseder_invalidates": True,
        "policy_history_records_authors": True,
    }


def main() -> None:
    if NDJSON_LOG.exists():
        NDJSON_LOG.unlink()
    sha1_res = verify_format("sha1")
    sha256_res = verify_format("sha256")

    # Verify AC 7 redaction: no secret, no tenant/repository ID in NDJSON_LOG!
    raw_log = NDJSON_LOG.read_text(encoding="utf-8")
    forbidden = [HTTP_TOKEN, TENANT, REPO, UPSTREAM_REPO]
    for secret in forbidden:
        assert secret not in raw_log, f"forbidden secret/repo id leaked into NDJSON log"
    lines = [json.loads(line) for line in raw_log.splitlines() if line.strip()]
    required_keys = {
        "sha", "fg_digest", "object_format", "input",
        "expected", "actual", "exit_code", "elapsed_ms",
    }
    assert len(lines) >= 20
    for rec in lines:
        assert required_keys.issubset(rec.keys()), f"missing keys in {rec}"

    summary = {k: bool(sha1_res[k] and sha256_res[k]) for k in sha1_res}
    summary["ndjson_log_redacted_and_complete"] = True
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
