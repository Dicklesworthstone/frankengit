#!/usr/bin/env python3
"""Dual-hash (SHA-1 & SHA-256) E2E driver for frankengit-agent-verifier-trust-root-iwv2p (AC 6).

Drives ONLY the real prebuilt `fg` and `fg-mcp` binaries and logs one redacted
NDJSON record per step capturing sha, fg_digest, object_format, deciding_key,
deciding_rule, input, expected, actual, exit_code, and elapsed_ms.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
from typing import Any
import zlib

TENANT = "b1" * 16
OWNER = "b3" * 16
REVIEWER = "b4" * 16
VERIFIER_PRINCIPAL = "b5" * 16
PRODUCER_SEED = "11" * 32
SPONSOR_SEED = "22" * 32
VERIFIER_SEED = "33" * 32
UNDECLARED_SEED = "99" * 32
APPROVAL_ROOT = "55" * 32
ISSUER_KEY = "77" * 32
INVENTED_REPORT = "ab" * 32


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_private(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)


class StepLogger:
    def __init__(self, ndjson_path: pathlib.Path, repo_sha: str, fg_digest: str) -> None:
        self.ndjson_path = ndjson_path
        self.repo_sha = repo_sha
        self.fg_digest = fg_digest
        self.records: list[dict[str, Any]] = []

    def record(
        self,
        *,
        step: str,
        obj_fmt: str,
        deciding_key: str,
        deciding_rule: str,
        inp: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "step": step,
            "sha": self.repo_sha,
            "fg_digest": self.fg_digest,
            "object_format": obj_fmt,
            "deciding_key": deciding_key,
            "deciding_rule": deciding_rule,
            "input": inp,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        self.records.append(rec)
        with self.ndjson_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")


def run_cmd(argv: list[str]) -> tuple[int, str, str, int]:
    t0 = time.monotonic()
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def run_mcp(
    fg_mcp: str,
    storage: pathlib.Path,
    repo_id: str,
    incarnation: str,
    obj_fmt: str,
    arguments: dict[str, Any],
) -> tuple[int, dict[str, Any], int]:
    t0 = time.monotonic()
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "iwv2p-e2e", "version": "1"},
        },
    }
    initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    call_req = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "frankengit_agent_execute_ecc", "arguments": arguments},
    }
    payload = "\n".join(json.dumps(x) for x in (init_req, initialized, call_req)) + "\n"
    proc = subprocess.run(
        [
            fg_mcp,
            str(storage),
            TENANT,
            repo_id,
            "--trusted-local",
            "--principal",
            OWNER,
            "--expected-incarnation",
            incarnation,
            "--object-format",
            obj_fmt,
            "--allow-agent-context",
            "--allow-source",
            "--allow-source-writes",
            "--allow-outcomes",
        ],
        input=payload,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if proc.returncode != 0 or len(lines) < 2:
        raise RuntimeError(f"fg-mcp failed rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}")
    return proc.returncode, json.loads(lines[1]), elapsed_ms


def run_format(
    fg_bin: str,
    fg_mcp: str,
    work: pathlib.Path,
    obj_fmt: str,
    repo_id: str,
    logger: StepLogger,
) -> dict[str, bool]:
    area = work / obj_fmt
    area.mkdir(parents=True, exist_ok=True)
    node_dir = area / "node"
    task_dir = area / "task"
    task_dir.mkdir(mode=0o700, exist_ok=True)

    # Init repo with agent revocations enabled.
    rc, out, err, _ = run_cmd(
        [fg_bin, "init", str(node_dir), TENANT, repo_id, obj_fmt, "--with-agent-revocations"]
    )
    assert rc == 0, f"init failed: {out} {err}"

    # Seed initial commit with src/lib.rs, fail.yml (exit 1), and pass.yml via pure-stdlib bare Git seed + `fg import`.
    fail_wf = (
        "name: always-fail\non: push\njobs:\n  fail_check:\n    runs-on: fgit-trusted-local\n"
        "    steps:\n      - run: exit 1\n"
    )
    pass_wf = (
        "name: pass-check\non: push\njobs:\n  verify:\n    runs-on: fgit-trusted-local\n"
        "    steps:\n      - run: grep -q 'verified_change' src/lib.rs\n"
    )
    seed_git = area / "seed.git"
    (seed_git / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (seed_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if obj_fmt == "sha1":
        (seed_git / "config").write_text(
            "[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="utf-8"
        )
    else:
        (seed_git / "config").write_text(
            "[core]\nrepositoryformatversion = 1\nbare = true\n"
            "[extensions]\nobjectformat = sha256\n",
            encoding="utf-8",
        )

    def write_loose(kind: str, payload: bytes) -> bytes:
        raw = f"{kind} {len(payload)}\0".encode("ascii") + payload
        oid = (hashlib.sha1 if obj_fmt == "sha1" else hashlib.sha256)(raw).digest()
        hx = oid.hex()
        p = seed_git / "objects" / hx[:2] / hx[2:]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(zlib.compress(raw))
        return oid

    lib_oid = write_loose("blob", b'pub fn status() -> &\'static str { "before" }\n')
    fail_oid = write_loose("blob", fail_wf.encode("utf-8"))
    pass_oid = write_loose("blob", pass_wf.encode("utf-8"))
    src_tree = write_loose("tree", b"100644 lib.rs\0" + lib_oid)
    root_entries = sorted(
        [
            (b"fail.yml", b"100644 fail.yml\0" + fail_oid),
            (b"pass.yml", b"100644 pass.yml\0" + pass_oid),
            (b"src/", b"40000 src\0" + src_tree),
        ],
        key=lambda x: x[0],
    )
    root_tree = write_loose("tree", b"".join(entry for _, entry in root_entries))
    commit_oid = write_loose(
        "commit",
        (
            f"tree {root_tree.hex()}\n"
            "author Seed <seed@example.invalid> 1700000000 +0000\n"
            "committer Seed <seed@example.invalid> 1700000000 +0000\n\n"
            "seed repo\n"
        ).encode("utf-8"),
    )
    (seed_git / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    base_commit = commit_oid.hex()

    rc, out, err, _ = run_cmd(
        [
            fg_bin,
            "import",
            str(node_dir),
            TENANT,
            repo_id,
            OWNER,
            f"seed-{obj_fmt}",
            str(seed_git),
        ]
    )
    assert rc == 0, f"fg import failed: {out} {err}"
    rc, out, err, _ = run_cmd([fg_bin, "doctor", str(node_dir), TENANT, repo_id, "--json"])
    assert rc == 0, f"fg doctor failed: {out} {err}"
    inc = json.loads(out)["repository_incarnation"]

    # Create private Ed25519 key files (never logged!).
    prod_key = area / "producer.key"
    spon_key = area / "sponsor.key"
    verif_key = area / "verifier.key"
    undec_key = area / "undeclared.key"
    write_private(prod_key, PRODUCER_SEED)
    write_private(spon_key, SPONSOR_SEED)
    write_private(verif_key, VERIFIER_SEED)
    write_private(undec_key, UNDECLARED_SEED)

    def get_pubkey(key_file: pathlib.Path, tag: str) -> tuple[str, str]:
        probe = area / f"probe-{tag}.json"
        rc_p, out_p, err_p, _ = run_cmd(
            [
                fg_bin,
                "agent",
                "verify-ecc",
                "--verifier-key-file",
                str(key_file),
                "--output",
                str(probe),
                "--tenant",
                TENANT,
                "--repository",
                repo_id,
                "--object-format",
                obj_fmt,
                "--ecc-id",
                "aa" * 32,
                "--base-head-id",
                "bb" * 32,
                "--closure-root",
                "cc" * 32,
                "--check-receipt",
                "dd" * 32,
            ]
        )
        assert rc_p == 0, f"probe verify-ecc failed: {out_p} {err_p}"
        obj = json.loads(out_p)
        return obj["verifier_pubkey"], obj["verifier_key_id"]

    prod_pub, _ = get_pubkey(prod_key, "prod")
    spon_pub, _ = get_pubkey(spon_key, "spon")
    verif_pub, verif_kid = get_pubkey(verif_key, "verif")
    _, undec_kid = get_pubkey(undec_key, "undec")

    change_patch = area / "change.patch"
    write_private(
        change_patch,
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n"
        '-pub fn status() -> &\'static str { "before" }\n+pub fn status() -> &\'static str { "verified_change" }\n',
    )

    def make_spec(name: str, wf: str, idem: str, run_id: int, dest: str | None = None, base: str = base_commit) -> pathlib.Path:
        p = area / name
        doc: dict[str, Any] = {
            "reference": "refs/heads/main",
            "expected_commit": base,
            "read_paths": ["src", "fail.yml", "pass.yml"],
            "write_paths": ["src/lib.rs"],
            "workflow_path": wf,
            "author": "Agent <agent@example.invalid>",
            "committer": "Agent <agent@example.invalid>",
            "timestamp": 1700000100,
            "message": "agent ecc change\n",
            "idempotency_key": idem,
            "run_id": run_id,
            "approval_root": APPROVAL_ROOT,
            "issuer_key_hex": ISSUER_KEY,
        }
        if dest:
            doc["destination_reference"] = dest
        write_private(p, json.dumps(doc))
        return p

    # Enroll verifier key #1 canonically via `fg agent verifier enroll`.
    rc, out, err, ms = run_cmd(
        [
            fg_bin,
            "agent",
            "verifier",
            "enroll",
            str(node_dir),
            TENANT,
            repo_id,
            "--trusted-local",
            "--principal",
            OWNER,
            "--expected-incarnation",
            inc,
            "--idempotency-key",
            f"enroll-1-{obj_fmt}",
            "--number",
            "1",
            "--verifier-principal",
            VERIFIER_PRINCIPAL,
            "--public-key",
            verif_pub,
            "--label",
            "ci-verifier-1",
            "--scope",
            "all",
            "--ref-scope",
            "all",
            "--workspace-id",
            "8101",
            "--credentials-id",
            "8102",
            "--harness-id",
            "8103",
            "--context-id",
            "8104",
            "--oracle-id",
            "8105",
            "--sponsor-id",
            "8106",
            "--human-id",
            "8107",
            "--object-format",
            obj_fmt,
        ]
    )
    assert rc == 0, f"verifier enroll failed: {out} {err}"
    logger.record(
        step="enroll_verifier_1",
        obj_fmt=obj_fmt,
        deciding_key=f"verifier-key/1:{verif_kid}",
        deciding_rule="canonical_verifier_key_enrollment",
        inp="enroll verifier-key/1 all-7-dimensions",
        expected="committed",
        actual=json.loads(out)["outcome"],
        exit_code=rc,
        elapsed_ms=ms,
    )

    pass_spec = make_spec("pass.json", "pass.yml", f"ok-{obj_fmt}-1", 101)
    fail_spec = make_spec("fail.json", "fail.yml", f"fail-{obj_fmt}-1", 101)
    stage_j = area / "j-stage"
    stage_j.mkdir(mode=0o700)
    manifest = area / "staged.json"
    rc, out, err, _ = run_cmd(
        [
            fg_bin,
            "agent",
            "task",
            "native",
            "execute-ecc",
            str(node_dir),
            TENANT,
            repo_id,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            OWNER,
            "--expected-incarnation",
            inc,
            "--object-format",
            obj_fmt,
            "--execution-spec",
            str(pass_spec),
            "--patch-file",
            str(change_patch),
            "--journal-dir",
            str(stage_j),
            "--stage-candidate-only",
            "--candidate-manifest-out",
            str(manifest),
        ]
    )
    assert rc == 0, f"stage failed: {out} {err}"
    staged_obj = json.loads(manifest.read_text(encoding="utf-8"))

    # AC 1: forged passing manifest for fail.yml + undeclared key -> REFUSED!
    forged_obj = dict(staged_obj)
    forged_obj["check_command_label"] = "fail.yml"
    forged_obj["check_report_sha256"] = INVENTED_REPORT
    forged_manifest = area / "forged.json"
    write_private(forged_manifest, json.dumps(forged_obj))
    undec_forged_att = area / "undec-forged.json"
    rc, _, err, _ = run_cmd(
        [
            fg_bin,
            "agent",
            "verify-ecc",
            "--verifier-key-file",
            str(undec_key),
            "--candidate-manifest",
            str(forged_manifest),
            "--output",
            str(undec_forged_att),
        ]
    )
    assert rc == 0, err
    j_ac1 = area / "j-ac1"
    j_ac1.mkdir(mode=0o700)
    rc, out, _, ms = run_cmd(
        [
            fg_bin,
            "agent",
            "task",
            "native",
            "execute-ecc",
            str(node_dir),
            TENANT,
            repo_id,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            OWNER,
            "--expected-incarnation",
            inc,
            "--object-format",
            obj_fmt,
            "--execution-spec",
            str(fail_spec),
            "--patch-file",
            str(change_patch),
            "--journal-dir",
            str(j_ac1),
            "--candidate-manifest",
            str(forged_manifest),
            "--verifier-attestation",
            str(undec_forged_att),
        ]
    )
    ac1_ok = rc != 0 and ("OperatorAssertedCheckReceiptRefused" in out or "operator-asserted" in out)
    logger.record(
        step="ac1_forged_manifest_undeclared_key",
        obj_fmt=obj_fmt,
        deciding_key=f"unenrolled:{undec_kid}",
        deciding_rule="operator_asserted_check_receipt_refused",
        inp="forged passing manifest for fail.yml + undeclared key",
        expected="refused",
        actual="refused" if ac1_ok else "unexpected_accept",
        exit_code=rc,
        elapsed_ms=ms,
    )

    def sign(key_f: pathlib.Path, m_f: pathlib.Path, out_name: str, extra: list[str] | None = None) -> pathlib.Path:
        p = area / out_name
        argv = [
            fg_bin,
            "agent",
            "verify-ecc",
            "--verifier-key-file",
            str(key_f),
            "--candidate-manifest",
            str(m_f),
            "--output",
            str(p),
        ]
        if extra:
            argv.extend(extra)
        rc_s, out_s, err_s, _ = run_cmd(argv)
        assert rc_s == 0, f"sign {out_name} failed: {out_s} {err_s}"
        return p

    valid_att = sign(verif_key, manifest, "valid.json")
    undec_att = sign(undec_key, manifest, "undec.json")
    prod_att = sign(prod_key, manifest, "prod.json")
    spon_att = sign(spon_key, manifest, "spon.json")
    exp_att = sign(verif_key, manifest, "exp.json", ["--issued-at-epoch", "10", "--expires-at-epoch", "20"])
    altered_m = area / "altered.json"
    write_private(
        altered_m,
        manifest.read_text(encoding="utf-8").replace(
            "all_candidate_workspaces_closed_and_jobs_reaped", "tampered_note"
        ),
    )

    def run_cli_case(att_p: pathlib.Path, m_p: pathlib.Path, p_pk: str | None, s_pk: str | None, tag: str) -> tuple[int, str, int]:
        jd = area / f"j-{tag}"
        jd.mkdir(mode=0o700, exist_ok=True)
        argv = [
            fg_bin,
            "agent",
            "task",
            "native",
            "execute-ecc",
            str(node_dir),
            TENANT,
            repo_id,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            OWNER,
            "--expected-incarnation",
            inc,
            "--object-format",
            obj_fmt,
            "--execution-spec",
            str(pass_spec),
            "--patch-file",
            str(change_patch),
            "--journal-dir",
            str(jd),
            "--candidate-manifest",
            str(m_p),
            "--verifier-attestation",
            str(att_p),
        ]
        if p_pk:
            argv.extend(["--producer-pubkey", p_pk])
        if s_pk:
            argv.extend(["--sponsor-pubkey", s_pk])
        rc_c, out_c, _, ms_c = run_cmd(argv)
        return rc_c, out_c, ms_c

    def run_mcp_case(att_p: pathlib.Path, m_p: pathlib.Path, p_pk: str | None, s_pk: str | None, tag: str) -> tuple[bool, int]:
        jd = area / f"jm-{tag}"
        jd.mkdir(mode=0o700, exist_ok=True)
        args: dict[str, Any] = {
            "reference": "refs/heads/main",
            "expected_commit": base_commit,
            "patch": change_patch.read_text(encoding="utf-8"),
            "read_paths": ["src", "fail.yml", "pass.yml"],
            "write_paths": ["src/lib.rs"],
            "workflow_path": "pass.yml",
            "author": "Agent <agent@example.invalid>",
            "committer": "Agent <agent@example.invalid>",
            "timestamp": 1700000100,
            "message": "agent ecc change\n",
            "idempotency_key": f"ok-{obj_fmt}-1",
            "run_id": 101,
            "approval_root": APPROVAL_ROOT,
            "issuer_key_hex": ISSUER_KEY,
            "journal_dir": str(jd),
            "candidate_manifest_json": m_p.read_text(encoding="utf-8"),
            "verifier_attestations_json": [att_p.read_text(encoding="utf-8")],
        }
        if p_pk:
            args["producer_pubkey_hex"] = p_pk
        if s_pk:
            args["sponsor_pubkey_hex"] = s_pk
        _, resp, ms_m = run_mcp(fg_mcp, node_dir, repo_id, inc, obj_fmt, args)
        return bool(resp.get("result", {}).get("isError", False)), ms_m

    ac3_ok = True
    ac5_ok = True
    for tag, att_p, m_p, p_pk, s_pk, key_lbl, rule_lbl, expected_substr in [
        ("unenrolled", undec_att, manifest, prod_pub, spon_pub, f"unenrolled:{undec_kid}", "verifier_key_not_enrolled", "VerifierKeyNotEnrolled"),
        ("producer", prod_att, manifest, prod_pub, spon_pub, "producer_key", "self_signed_by_producer", "SelfSignedByProducer"),
        ("sponsor", spon_att, manifest, prod_pub, spon_pub, "sponsor_key", "signed_by_sponsor", "SignedBySponsor"),
        ("no_prod", valid_att, manifest, None, spon_pub, f"verifier-key/1:{verif_kid}", "missing_producer_pubkey", "MissingProducerPubkey"),
        ("no_spon", valid_att, manifest, prod_pub, None, f"verifier-key/1:{verif_kid}", "missing_sponsor_pubkey", "MissingSponsorPubkey"),
        ("expired", exp_att, manifest, prod_pub, spon_pub, f"verifier-key/1:{verif_kid}", "verifier_attestation_expired", "Expired"),
        ("altered", valid_att, altered_m, prod_pub, spon_pub, f"verifier-key/1:{verif_kid}", "altered_candidate_manifest", "AlteredCandidateManifest"),
    ]:
        rc_c, out_c, ms_c = run_cli_case(att_p, m_p, p_pk, s_pk, tag)
        cli_refused = rc_c != 0 and expected_substr in out_c
        mcp_refused, ms_m = run_mcp_case(att_p, m_p, p_pk, s_pk, tag)
        ac3_ok = ac3_ok and cli_refused
        ac5_ok = ac5_ok and (cli_refused == mcp_refused)
        logger.record(
            step=f"ac3_ac5_{tag}",
            obj_fmt=obj_fmt,
            deciding_key=key_lbl,
            deciding_rule=rule_lbl,
            inp=f"cli+mcp refusal {tag}",
            expected="cli_refused=True,mcp_refused=True",
            actual=f"cli_refused={cli_refused},mcp_refused={mcp_refused}",
            exit_code=rc_c,
            elapsed_ms=ms_c + ms_m,
        )

    # AC 2: Permitted twin publishes on CLI!
    rc_ok, out_ok, ms_ok = run_cli_case(valid_att, manifest, prod_pub, spon_pub, "permitted")
    ok_doc = json.loads(out_ok)
    ac2_cli = rc_ok == 0 and ok_doc.get("outcome") == "committed" and ok_doc.get("check_receipt_provenance") == "node_produced"
    committed_oid = ok_doc.get("candidate_commit", "")
    logger.record(
        step="ac2_permitted_cli",
        obj_fmt=obj_fmt,
        deciding_key=f"verifier-key/1:{verif_kid}",
        deciding_rule="canonical_verifier_key_enrollment+node_produced_check_receipt",
        inp="enrolled verifier-key/1 + node-produced manifest",
        expected="committed",
        actual=str(ok_doc.get("outcome")),
        exit_code=rc_ok,
        elapsed_ms=ms_ok,
    )

    # AC 2 & AC 5 permitted twin on MCP (creating refs/heads/mcp-verified).
    jm_stage = area / "jm-stage"
    jm_stage.mkdir(mode=0o700)
    mcp_patch = (
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n"
        '-pub fn status() -> &\'static str { "verified_change" }\n+pub fn status() -> &\'static str { "verified_change_mcp" }\n'
    )
    _, st_resp, _ = run_mcp(
        fg_mcp,
        node_dir,
        repo_id,
        inc,
        obj_fmt,
        {
            "reference": "refs/heads/main",
            "destination_reference": "refs/heads/mcp-verified",
            "expected_commit": committed_oid,
            "patch": mcp_patch,
            "read_paths": ["src", "fail.yml", "pass.yml"],
            "write_paths": ["src/lib.rs"],
            "workflow_path": "pass.yml",
            "author": "Agent <agent@example.invalid>",
            "committer": "Agent <agent@example.invalid>",
            "timestamp": 1700000200,
            "message": "mcp verified\n",
            "idempotency_key": f"mcp-ok-{obj_fmt}",
            "run_id": 102,
            "approval_root": APPROVAL_ROOT,
            "issuer_key_hex": ISSUER_KEY,
            "journal_dir": str(jm_stage),
            "stage_candidate_only": True,
        },
    )
    mcp_m_str = st_resp["result"]["structuredContent"]["staged_manifest_json"]
    mcp_m_path = area / "mcp-manifest.json"
    write_private(mcp_m_path, mcp_m_str)
    mcp_att = sign(verif_key, mcp_m_path, "mcp-valid.json")
    jm_ok = area / "jm-ok"
    jm_ok.mkdir(mode=0o700)
    _, ok_mcp_resp, ms_mcp_ok = run_mcp(
        fg_mcp,
        node_dir,
        repo_id,
        inc,
        obj_fmt,
        {
            "reference": "refs/heads/main",
            "destination_reference": "refs/heads/mcp-verified",
            "expected_commit": committed_oid,
            "patch": mcp_patch,
            "read_paths": ["src", "fail.yml", "pass.yml"],
            "write_paths": ["src/lib.rs"],
            "workflow_path": "pass.yml",
            "author": "Agent <agent@example.invalid>",
            "committer": "Agent <agent@example.invalid>",
            "timestamp": 1700000200,
            "message": "mcp verified\n",
            "idempotency_key": f"mcp-ok-{obj_fmt}",
            "run_id": 102,
            "approval_root": APPROVAL_ROOT,
            "issuer_key_hex": ISSUER_KEY,
            "producer_pubkey_hex": prod_pub,
            "sponsor_pubkey_hex": spon_pub,
            "journal_dir": str(jm_ok),
            "candidate_manifest_json": mcp_m_str,
            "verifier_attestations_json": [mcp_att.read_text(encoding="utf-8")],
        },
    )
    ac2_mcp = ok_mcp_resp.get("result", {}).get("structuredContent", {}).get("published") is True
    logger.record(
        step="ac2_ac5_permitted_mcp",
        obj_fmt=obj_fmt,
        deciding_key=f"verifier-key/1:{verif_kid}",
        deciding_rule="canonical_verifier_key_enrollment+node_produced_check_receipt",
        inp="mcp enrolled verifier-key/1 + node-produced manifest",
        expected="published=True",
        actual=f"published={ac2_mcp}",
        exit_code=0 if ac2_mcp else 1,
        elapsed_ms=ms_mcp_ok,
    )

    # AC 4: Stage + sign, THEN revoke verifier key #1 via `fg agent verifier revoke`,
    # THEN attempt publication -> REFUSED!
    spec_ac4 = make_spec("ac4.json", "pass.yml", f"ac4-{obj_fmt}", 103, dest="refs/heads/ac4-revoked", base=committed_oid)
    patch_ac4 = area / "ac4.patch"
    write_private(patch_ac4, mcp_patch)
    j_ac4_s = area / "j-ac4-stage"
    j_ac4_s.mkdir(mode=0o700)
    m_ac4 = area / "m-ac4.json"
    rc_s4, out_s4, err_s4, _ = run_cmd(
        [
            fg_bin,
            "agent",
            "task",
            "native",
            "execute-ecc",
            str(node_dir),
            TENANT,
            repo_id,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            OWNER,
            "--expected-incarnation",
            inc,
            "--object-format",
            obj_fmt,
            "--execution-spec",
            str(spec_ac4),
            "--patch-file",
            str(patch_ac4),
            "--journal-dir",
            str(j_ac4_s),
            "--stage-candidate-only",
            "--candidate-manifest-out",
            str(m_ac4),
        ]
    )
    assert rc_s4 == 0, f"ac4 stage failed: {out_s4} {err_s4}"
    att_ac4 = sign(verif_key, m_ac4, "ac4-att.json")
    rc_rev, out_rev, err_rev, _ = run_cmd(
        [
            fg_bin,
            "agent",
            "verifier",
            "revoke",
            str(node_dir),
            TENANT,
            repo_id,
            "--trusted-local",
            "--principal",
            OWNER,
            "--expected-incarnation",
            inc,
            "--idempotency-key",
            f"revoke-1-{obj_fmt}",
            "--number",
            "1",
            "--expected-version",
            "1",
            "--reason",
            "revoked between sign and publish",
            "--object-format",
            obj_fmt,
        ]
    )
    assert rc_rev == 0, f"revoke failed: {out_rev} {err_rev}"
    j_ac4_e = area / "j-ac4-exec"
    j_ac4_e.mkdir(mode=0o700)
    rc_ac4, out_ac4, _, ms_ac4 = run_cmd(
        [
            fg_bin,
            "agent",
            "task",
            "native",
            "execute-ecc",
            str(node_dir),
            TENANT,
            repo_id,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            OWNER,
            "--expected-incarnation",
            inc,
            "--object-format",
            obj_fmt,
            "--execution-spec",
            str(spec_ac4),
            "--patch-file",
            str(patch_ac4),
            "--journal-dir",
            str(j_ac4_e),
            "--candidate-manifest",
            str(m_ac4),
            "--verifier-attestation",
            str(att_ac4),
            "--producer-pubkey",
            prod_pub,
            "--sponsor-pubkey",
            spon_pub,
        ]
    )
    ac4_ok = rc_ac4 != 0 and "RevokedVerifierKey" in out_ac4
    logger.record(
        step="ac4_revoke_between_sign_and_publish",
        obj_fmt=obj_fmt,
        deciding_key=f"verifier-key/1:{verif_kid}",
        deciding_rule="canonical_verifier_key_revoked",
        inp="signed before revoke, executed after revoke",
        expected="RevokedVerifierKey",
        actual="RevokedVerifierKey" if ac4_ok else "unexpected",
        exit_code=rc_ac4,
        elapsed_ms=ms_ac4,
    )

    # AC 9: autonomous merge refuses --check-result, --policy-json, --producer-facts-seed
    fake_pol = area / "fake-policy.json"
    fake_pol.write_text('{"enabled":true}', encoding="utf-8")
    ac9_ok = True
    for flag, val, code in [
        ("--check-result", f"ci={committed_oid}:success", "caller_check_result_refused"),
        ("--policy-json", str(fake_pol), "caller_policy_override_refused"),
        ("--producer-facts-seed", "1000", "caller_producer_facts_seed_refused"),
    ]:
        rc_a, out_a, _, ms_a = run_cmd(
            [
                fg_bin,
                "queue",
                "land-autonomous",
                str(node_dir),
                TENANT,
                repo_id,
                "1",
                "--trusted-local",
                "--principal",
                OWNER,
                "--sponsor",
                REVIEWER,
                "--producer-pubkey",
                prod_pub,
                "--sponsor-pubkey",
                spon_pub,
                "--expected-incarnation",
                inc,
                "--idempotency-key",
                f"auto-ref-{flag}-{obj_fmt}",
                "--expected-version",
                "1",
                "--expected-policy-epoch",
                "1",
                "--pull-request",
                "1",
                "--expected-pull-version",
                "1",
                "--source-ref",
                "refs/heads/mcp-verified",
                "--target-ref",
                "refs/heads/main",
                "--expected-source-tip",
                committed_oid,
                "--expected-target-tip",
                committed_oid,
                "--verifier-attestation",
                str(valid_att),
                "--object-format",
                obj_fmt,
                flag,
                val,
            ]
        )
        ok_flag = rc_a == 3 and json.loads(out_a).get("refusal_code") == code
        ac9_ok = ac9_ok and ok_flag
        logger.record(
            step=f"ac9_autonomous_{code}",
            obj_fmt=obj_fmt,
            deciding_key="autonomous_merge_cli_boundary",
            deciding_rule=code,
            inp=f"land-autonomous with {flag}",
            expected=f"exit=3,{code}",
            actual=f"exit={rc_a}",
            exit_code=rc_a,
            elapsed_ms=ms_a,
        )

    return {
        "ac1": ac1_ok,
        "ac2": ac2_cli and ac2_mcp,
        "ac3": ac3_ok,
        "ac4": ac4_ok,
        "ac5": ac5_ok and ac2_mcp,
        "ac9": ac9_ok,
    }


def main() -> int:
    fg_bin = os.environ["FG_BIN"]
    fg_mcp = os.environ["FG_MCP_BIN"]
    work = pathlib.Path(os.environ["WORK"])
    ndjson_log = pathlib.Path(os.environ["NDJSON_LOG"])
    summary_json = pathlib.Path(os.environ["SUMMARY_JSON"])
    repo_sha = os.environ.get("REPO_SHA", "unknown")

    fg_digest = file_sha256(fg_bin)
    logger = StepLogger(ndjson_log, repo_sha, fg_digest)

    repo_sha1 = "c1" * 16
    repo_sha256 = "c2" * 16
    res_sha1 = run_format(fg_bin, fg_mcp, work, "sha1", repo_sha1, logger)
    res_sha256 = run_format(fg_bin, fg_mcp, work, "sha256", repo_sha256, logger)

    raw_log = ndjson_log.read_text(encoding="utf-8")
    forbidden_leaks = [
        TENANT,
        repo_sha1,
        repo_sha256,
        PRODUCER_SEED,
        SPONSOR_SEED,
        VERIFIER_SEED,
        UNDECLARED_SEED,
        ISSUER_KEY,
    ]
    ndjson_clean = len(logger.records) >= 20 and all(secret not in raw_log for secret in forbidden_leaks)

    summary = {
        "ac1_attack_refused": res_sha1["ac1"] and res_sha256["ac1"],
        "ac2_enrolled_twin_publishes": res_sha1["ac2"] and res_sha256["ac2"],
        "ac3_individual_refusals": res_sha1["ac3"] and res_sha256["ac3"],
        "ac4_revoke_between_sign_and_publish": res_sha1["ac4"] and res_sha256["ac4"],
        "ac5_cli_mcp_parity": res_sha1["ac5"] and res_sha256["ac5"],
        "ac9_autonomous_and_protection_exit": res_sha1["ac9"] and res_sha256["ac9"],
        "ndjson_log_redacted_and_complete": ndjson_clean,
    }
    summary_json.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if all(summary.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
