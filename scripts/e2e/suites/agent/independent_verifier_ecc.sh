#!/usr/bin/env bash
# e2e-binary: Independent external Ed25519 verifier ECC verification,
# CLI monotonic verifier-key revocation, and GRAPH-007 agent coordination
# across BOTH SHA-1 and SHA-256 object formats via the real prebuilt `fg` binary.
# Bead: frankengit-harden-agent-ecc-verifier-graph007-ig0k (B7).
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init agent-independent-verifier-ecc
fge_kind e2e-binary
fge_context bead frankengit-harden-agent-ecc-verifier-graph007-ig0k
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_independent_verifier_ecc
fge_context non_claim 'Drives two separate OS processes (producer fg execute-ecc + independent verifier fg agent verify-ecc) plus fg agent revoke-capability and fg graph view graph-007 in both SHA-1 and SHA-256 on one local host; does not replace multi-host HSM custody.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd B7-PREBUILT 'FG_BIN names a prebuilt executable fg binary' test -x "$FG_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir agent-independent-verifier-ecc)"
SUMMARY_REL="b7_independent_verifier_summary.json"
SUMMARY="$FGE_ARTIFACT_DIR/$SUMMARY_REL"

fge_phase action
fge_run_timeout 300 b7-independent-verifier-campaign python3 -IB - "$FG_BIN" "$WORK" "$SUMMARY" <<'PY' || true
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
import zlib

fg_bin = sys.argv[1]
work = Path(sys.argv[2]).resolve()
summary_path = Path(sys.argv[3]).resolve()

TENANT = "a1" * 16
OWNER = "b1" * 16
NON_OWNER = "c2" * 16

def hash_obj(fmt: str, kind: str, payload: bytes) -> bytes:
    raw = f"{kind} {len(payload)}\0".encode("ascii") + payload
    return hashlib.sha1(raw).digest() if fmt == "sha1" else hashlib.sha256(raw).digest()

def write_loose(git_dir: Path, fmt: str, kind: str, payload: bytes) -> bytes:
    oid = hash_obj(fmt, kind, payload)
    hx = oid.hex()
    raw = f"{kind} {len(payload)}\0".encode("ascii") + payload
    p = git_dir / "objects" / hx[:2] / hx[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(zlib.compress(raw))
    return oid

def build_seed_repo(git_dir: Path, fmt: str) -> str:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        (git_dir / "config").write_text("[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="utf-8")
    else:
        (git_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
            encoding="utf-8",
        )
    lib_oid = write_loose(
        git_dir, fmt, "blob",
        b'pub fn status() -> &\'static str {\n    "initial"\n}\n',
    )
    wf_oid = write_loose(
        git_dir, fmt, "blob",
        b"name: agent-check\non: push\njobs:\n  verify:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: test -f src/lib.rs\n",
    )
    src_tree = write_loose(git_dir, fmt, "tree", b"100644 lib.rs\0" + lib_oid)
    root_entries = sorted(
        [(b"src", b"40000 src\0" + src_tree), (b"workflow.yml", b"100644 workflow.yml\0" + wf_oid)],
        key=lambda x: x[0],
    )
    root_tree = write_loose(git_dir, fmt, "tree", b"".join(e for _, e in root_entries))
    commit_body = (
        f"tree {root_tree.hex()}\n"
        f"author Seed <seed@example.invalid> 1700000000 +0000\n"
        f"committer Seed <seed@example.invalid> 1700000000 +0000\n\n"
        f"initial seed\n"
    ).encode("utf-8")
    commit_oid = write_loose(git_dir, fmt, "commit", commit_body)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return commit_oid.hex()

def run_fg(args: list[str], expect_ok: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run([fg_bin, *args], capture_output=True, text=True, check=False)
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(f"fg {' '.join(args[:5])} failed ({proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc

# Staging, signing and publishing are done by different parties. They never fall
# into the same second, so the campaign must not let them (frankengit-vr0gu).
PAUSE_SECONDS = 3

def pause() -> None:
    time.sleep(PAUSE_SECONDS)

def refused(args: list[str], reason: str) -> None:
    """The command must fail, and for this reason and not for an earlier one."""
    proc = run_fg(args, expect_ok=False)
    said = proc.stdout + proc.stderr
    assert proc.returncode != 0, f"not refused, expected {reason}: {said}"
    assert reason in said, f"refused, but not with {reason}: {said}"

def write_private(path: Path, text_data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text_data)

summary = {}
for idx, fmt in enumerate(("sha1", "sha256")):
    area = work / f"fmt-{fmt}"
    area.mkdir(parents=True, exist_ok=True)
    repo_id = f"{'d2' * 15}{idx:02x}"
    node_dir = area / "node"
    bare_dir = area / "bare.git"
    task_dir = area / "task"
    task_dir.mkdir(mode=0o700, exist_ok=True)
    seed_commit = build_seed_repo(bare_dir, fmt)

    init_out = run_fg(["init", str(node_dir), TENANT, repo_id, fmt, "--with-agent-revocations"]).stdout
    run_fg(["import", str(node_dir), TENANT, repo_id, OWNER, f"b7-seed-{fmt}", str(bare_dir)])

    # Extract repository incarnation from `fg doctor`.
    doc_out = run_fg(["doctor", str(node_dir), TENANT, repo_id, "--json"]).stdout
    doc_json = json.loads(doc_out)
    incarnation = doc_json["repository_incarnation"]

    # Verify zero-principal revocation is refused before any mutation.
    zero_rev = run_fg([
        "agent", "revoke-capability", str(node_dir), TENANT, repo_id,
        "--trusted-local", "--principal", "00" * 16,
        "--expected-incarnation", incarnation,
        "--object-format", fmt,
        "--capability-id", "1",
    ], expect_ok=False)
    assert zero_rev.returncode != 0, "zero principal revocation must be refused"

    # Create 3 distinct 0600 Ed25519 private key seeds (producer, sponsor, independent verifier).
    prod_key = area / "producer.key"
    spon_key = area / "sponsor.key"
    verif_key = area / "verifier.key"
    write_private(prod_key, ("11" * 32) + "\n")
    write_private(spon_key, ("22" * 32) + "\n")
    write_private(verif_key, ("33" * 32) + "\n")

    # Derive public keys via independent verify-ecc invocation on dummy manifest or helper call.
    def get_pubkey(key_path: Path, tag: str) -> str:
        tmp_att = area / f"probe-{tag}.json"
        res = run_fg([
            "agent", "verify-ecc",
            "--verifier-key-file", str(key_path),
            "--output", str(tmp_att),
            "--tenant", TENANT,
            "--repository", repo_id,
            "--object-format", fmt,
            "--ecc-id", "aa" * 32,
            "--base-head-id", "bb" * 32,
            "--closure-root", "cc" * 32,
            "--check-receipt", "dd" * 32,
        ])
        return json.loads(res.stdout)["verifier_pubkey"]

    prod_pub = get_pubkey(prod_key, "prod")
    spon_pub = get_pubkey(spon_key, "spon")
    verif_pub = get_pubkey(verif_key, "verif")
    assert len({prod_pub, spon_pub, verif_pub}) == 3

    # Enroll verifier key canonically via `fg agent verifier enroll` with established
    # 7-dimension independence facts (required by canonical verifier trust root).
    run_fg([
        "agent", "verifier", "enroll", str(node_dir), TENANT, repo_id,
        "--trusted-local", "--principal", OWNER,
        "--expected-incarnation", incarnation,
        "--idempotency-key", f"b7-enroll-verif-{fmt}",
        "--number", "1",
        "--verifier-principal", "55" * 16,
        "--public-key", verif_pub,
        "--label", f"independent-verifier-{fmt}",
        "--scope", "all",
        "--ref-scope", "all",
        "--workspace-id", "5001",
        "--credentials-id", "5002",
        "--harness-id", "5003",
        "--context-id", "5004",
        "--oracle-id", "5005",
        "--sponsor-id", "5006",
        "--human-id", "5007",
        "--object-format", fmt,
    ])

    patch_path = area / "change.patch"
    patch_path.write_text(
        'diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn status() -> &\'static str {\n-    "initial"\n+    "verified-external"\n }\n',
        encoding="utf-8",
    )
    spec_path = area / "exec_spec.json"
    spec_obj = {
        "reference": "refs/heads/main",
        "expected_commit": seed_commit,
        "read_paths": ["src", "workflow.yml"],
        "write_paths": ["src/lib.rs"],
        "workflow_path": "workflow.yml",
        "author": "Agent <agent@example.invalid>",
        "committer": "Agent <agent@example.invalid>",
        "timestamp": 1700000100,
        "message": "external verified change\n",
        "idempotency_key": f"b7-e2e-{fmt}-1",
        "run_id": 5001 + idx,
        "approval_root": "42" * 32,
        "issuer_key_hex": "99" * 32,
        "producer_facts_seed": 1000,
        "producer_pubkey_hex": prod_pub,
        "sponsor_pubkey_hex": spon_pub,
    }
    write_private(spec_path, json.dumps(spec_obj))

    def native_base(jdir: Path) -> list[str]:
        jdir.mkdir(mode=0o700, exist_ok=True)
        return [
            "agent", "task", "native", "execute-ecc",
            str(node_dir), TENANT, repo_id, str(task_dir),
            "--trusted-local", "--sponsor", OWNER,
            "--expected-incarnation", incarnation,
            "--object-format", fmt,
            "--execution-spec", str(spec_path),
            "--patch-file", str(patch_path),
            "--journal-dir", str(jdir),
        ]

    # 1. Producer Stage 1: stage candidate without publishing.
    manifest_path = area / "candidate_manifest.json"
    stage_res = run_fg(native_base(area / "j-stage") + [
        "--stage-candidate-only",
        "--candidate-manifest-out", str(manifest_path),
    ])
    stage_json = json.loads(stage_res.stdout)
    assert stage_json["published"] is False, stage_json
    assert manifest_path.exists()
    pause()

    # 2. Negative: execute-ecc WITHOUT --verifier-attestation MUST fail (no self-minting).
    refused(native_base(area / "j-noatt"), "requires >= 1 external Ed25519-signed --verifier-attestation")

    # 3. Negative: self-signed by producer key MUST fail.
    self_att = area / "self_att.json"
    run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(prod_key),
        "--candidate-manifest", str(manifest_path),
        "--verifier-facts-seed", "5000",
        "--output", str(self_att),
    ])
    refused(native_base(area / "j-self") + [
        "--candidate-manifest", str(manifest_path),
        "--verifier-attestation", str(self_att),
    ], "SelfSignedByProducer")

    # 4. Negative: signed by sponsor key MUST fail.
    spon_att = area / "spon_att.json"
    run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(spon_key),
        "--candidate-manifest", str(manifest_path),
        "--verifier-facts-seed", "6000",
        "--output", str(spon_att),
    ])
    refused(native_base(area / "j-spon") + [
        "--candidate-manifest", str(manifest_path),
        "--verifier-attestation", str(spon_att),
    ], "SignedBySponsor")

    # 5. Negative: verdict=rejected MUST fail.
    rej_att = area / "rej_att.json"
    run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(verif_key),
        "--candidate-manifest", str(manifest_path),
        "--verifier-facts-seed", "7000",
        "--verdict", "rejected",
        "--output", str(rej_att),
    ])
    refused(native_base(area / "j-rej") + [
        "--candidate-manifest", str(manifest_path),
        "--verifier-attestation", str(rej_att),
    ], "VerdictNotUpheld")

    # 6. Negative: an attestation that was valid when it was signed and expired
    # before publication MUST fail.
    exp_att = area / "exp_att.json"
    run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(verif_key),
        "--candidate-manifest", str(manifest_path),
        "--verifier-facts-seed", "7000",
        "--issued-at-epoch", str(int(time.time()) - 1),
        "--expires-at-epoch", str(int(time.time()) + 2),
        "--output", str(exp_att),
    ])
    pause()
    refused(native_base(area / "j-exp") + [
        "--candidate-manifest", str(manifest_path),
        "--verifier-attestation", str(exp_att),
    ], "VerifierAttestation(Expired")

    # 7. Permitted twin: independent external verifier signs & producer publishes!
    valid_att = area / "valid_att.json"
    verif_receipt = json.loads(run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(verif_key),
        "--candidate-manifest", str(manifest_path),
        "--verifier-facts-seed", "7000",
        "--output", str(valid_att),
    ]).stdout)
    pause()
    publish = ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(valid_att)]

    # 7a. Negative: a manifest whose times or `ecc_id` were edited.
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for field, value, reason in (
        ("staged_at_unix", manifest["staged_at_unix"] + 1, "AlteredCandidateManifest"),
        ("run_expires_at_unix", manifest["run_expires_at_unix"] + 86_400, "AlteredCandidateManifest"),
        ("ecc_id", "ab" * 32, "OperatorAssertedCheckReceiptRefused"),
    ):
        edited = area / f"edited-{field}.json"
        write_private(edited, json.dumps({**manifest, field: value}))
        refused(native_base(area / f"j-edited-{field}") + [
            "--candidate-manifest", str(edited),
            "--verifier-attestation", str(valid_att),
        ], reason)

    # 7b. Negative: the node's record of another candidate in the place of this one.
    def stage(name: str, **changes: object) -> tuple[Path, Path, Path]:
        spec = area / f"{name}-spec.json"
        write_private(spec, json.dumps({**spec_obj, **changes}))
        out = area / f"{name}-manifest.json"
        base = native_base(area / f"j-{name}-stage")
        base[base.index("--execution-spec") + 1] = str(spec)
        before = set((node_dir / "agent-check-receipts").rglob("*.json"))
        run_fg(base + ["--stage-candidate-only", "--candidate-manifest-out", str(out)])
        (record,) = set((node_dir / "agent-check-receipts").rglob("*.json")) - before
        return spec, out, record

    def publish_other(name: str, spec: Path, manifest_file: Path) -> list[str]:
        att = area / f"{name}-att.json"
        if not att.exists():
            run_fg([
                "agent", "verify-ecc",
                "--verifier-key-file", str(verif_key),
                "--candidate-manifest", str(manifest_file),
                "--output", str(att),
            ])
        base = native_base(area / f"j-{name}-{time.monotonic_ns()}")
        base[base.index("--execution-spec") + 1] = str(spec)
        return base + ["--candidate-manifest", str(manifest_file), "--verifier-attestation", str(att)]

    other_spec, other_manifest, other_record = stage(
        "other", run_id=5101 + idx, idempotency_key=f"b7-e2e-{fmt}-other", message="another change\n",
    )
    own_record = next(
        path for path in (node_dir / "agent-check-receipts").rglob("*.json")
        if json.loads(path.read_text(encoding="utf-8"))["ecc_id"] == manifest["ecc_id"]
    )
    kept = own_record.read_bytes()
    own_record.write_bytes(other_record.read_bytes())
    refused(native_base(area / "j-foreign-record") + publish, "belongs to another candidate")
    own_record.write_bytes(kept)

    # 7c. Negative: a lease that ends while the verifier is at work. The caller
    # asks for a new one of the same length; the one of the staged run counts.
    lease_spec, lease_manifest, _ = stage(
        "lease", run_id=5201 + idx, idempotency_key=f"b7-e2e-{fmt}-lease", lease_secs=2,
    )
    pause()
    refused(publish_other("lease", lease_spec, lease_manifest), "LeaseExpired")

    # 7d. Negative: the patch is not the one that was staged and signed.
    signed_patch = patch_path.read_text(encoding="utf-8")
    patch_path.write_text(signed_patch.replace("verified-external", "something-else"), encoding="utf-8")
    refused(native_base(area / "j-other-patch") + publish, "StagedCandidateChanged: the patch")
    patch_path.write_text(signed_patch, encoding="utf-8")

    # The permitted twin of all of them.
    j_ok = area / "j-ok"
    ok_res = run_fg(native_base(j_ok) + publish)
    ok_json = json.loads(ok_res.stdout)
    assert ok_json["outcome"] == "committed", ok_json
    new_commit = ok_json["candidate_commit"]

    # 7e. The reply was lost and the same command runs again: the first decision.
    again = json.loads(run_fg(native_base(area / "j-again") + publish).stdout)
    assert (again["outcome"], again["tx_id"], again["candidate_commit"]) == (
        "committed", ok_json["tx_id"], new_commit,
    ), again

    # 7f. Negative: the branch moved while the other candidate was being signed.
    refused(
        publish_other("other", other_spec, other_manifest),
        "StagedCandidateChanged: the branch it is based on has moved",
    )

    # 8. GRAPH-007 projects real IntentRun & EffectJournal for OWNER and hides from NON_OWNER!
    g_owner = json.loads(run_fg([
        "graph", "view", str(node_dir), TENANT, repo_id,
        "--trusted-local", "--view", "graph-007",
        "--object-format", fmt,
        "--principal", OWNER,
        "--agent-journal-dir", str(j_ok),
    ]).stdout)
    assert g_owner["analysis"]["intent_runs"] == 1, g_owner["analysis"]
    assert g_owner["analysis"]["effect_records"] >= 1, g_owner["analysis"]

    g_other = json.loads(run_fg([
        "graph", "view", str(node_dir), TENANT, repo_id,
        "--trusted-local", "--view", "graph-007",
        "--object-format", fmt,
        "--principal", NON_OWNER,
        "--agent-journal-dir", str(j_ok),
    ]).stdout)
    assert g_other["analysis"]["intent_runs"] == 0, g_other["analysis"]
    assert g_other["analysis"]["effect_records"] == 0, g_other["analysis"]

    # The next candidate, on the new commit.
    patch2 = area / "change2.patch"
    patch2.write_text(
        'diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn status() -> &\'static str {\n-    "verified-external"\n+    "after-revocation"\n }\n',
        encoding="utf-8",
    )
    spec2 = dict(spec_obj)
    spec2["expected_commit"] = new_commit
    spec2["idempotency_key"] = f"b7-e2e-{fmt}-2"
    spec2["run_id"] = 6001 + idx
    spec2_path = area / "exec_spec2.json"
    write_private(spec2_path, json.dumps(spec2))

    def native_base2(jdir: Path) -> list[str]:
        jdir.mkdir(mode=0o700, exist_ok=True)
        return [
            "agent", "task", "native", "execute-ecc",
            str(node_dir), TENANT, repo_id, str(task_dir),
            "--trusted-local", "--sponsor", OWNER,
            "--expected-incarnation", incarnation,
            "--object-format", fmt,
            "--execution-spec", str(spec2_path),
            "--patch-file", str(patch2),
            "--journal-dir", str(jdir),
        ]

    # 9. Revoke verifier key via `fg agent revoke-capability` with explicit OWNER principal,
    # after it has signed the next candidate and before that is published.
    late_manifest = area / "candidate_manifest_late.json"
    run_fg(native_base2(area / "j-late-stage") + [
        "--stage-candidate-only",
        "--candidate-manifest-out", str(late_manifest),
    ])
    late_att = area / "late_att.json"
    run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(verif_key),
        "--candidate-manifest", str(late_manifest),
        "--output", str(late_att),
    ])
    rev_out = json.loads(run_fg([
        "agent", "revoke-capability", str(node_dir), TENANT, repo_id,
        "--trusted-local", "--principal", OWNER,
        "--expected-incarnation", incarnation,
        "--object-format", fmt,
        "--verifier-pubkey", verif_pub,
    ]).stdout)
    assert rev_out["complete"] is True
    assert rev_out["revoker_principal"].lower() == OWNER, rev_out
    refused(native_base2(area / "j-late") + [
        "--candidate-manifest", str(late_manifest),
        "--verifier-attestation", str(late_att),
    ], "RevokedVerifierKey")

    # 10. Re-stage on new commit, sign with revoked verifier key -> MUST REFUSE!
    manifest2 = area / "candidate_manifest2.json"
    run_fg(native_base2(area / "j-stage2") + [
        "--stage-candidate-only",
        "--candidate-manifest-out", str(manifest2),
    ])
    revoked_att = area / "revoked_att.json"
    run_fg([
        "agent", "verify-ecc",
        "--verifier-key-file", str(verif_key),
        "--candidate-manifest", str(manifest2),
        "--verifier-facts-seed", "7000",
        "--output", str(revoked_att),
    ])
    refused(native_base2(area / "j-rev") + [
        "--candidate-manifest", str(manifest2),
        "--verifier-attestation", str(revoked_att),
    ], "RevokedVerifierKey")

    summary[fmt] = {
        "permitted_committed": True,
        "verifier_pubkey": verif_pub,
        "attestation_sha256": verif_receipt["attestation_sha256"],
        "missing_att_refused": True,
        "self_signed_refused": True,
        "sponsor_signed_refused": True,
        "rejected_verdict_refused": True,
        "expired_refused": True,
        "revoked_verifier_refused": True,
        "revoker_principal_matches_owner": True,
        "graph_007_owner_intent_runs": g_owner["analysis"]["intent_runs"],
        "graph_007_non_owner_intent_runs": g_other["analysis"]["intent_runs"],
    }

summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
fge_assert_exit B7-CAMPAIGN-EXIT 0 "$FGE_LAST_EXIT" \
  'SHA-1 and SHA-256 two-process external verifier ECC, revocation, and GRAPH-007 campaign exited 0'
if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY_REL" b7_independent_verifier_summary
fi

fge_phase assert
fge_assert_cmd B7-SUMMARY-VERIFY \
  'Both SHA-1 and SHA-256 proved external Ed25519 verification, all 6 negative refusals, real-principal revocation, and GRAPH-007 principal isolation' \
  python3 -IB -c '
import json, sys
d = json.load(open(sys.argv[1]))
for fmt in ("sha1", "sha256"):
    row = d[fmt]
    for k in (
        "permitted_committed",
        "missing_att_refused",
        "self_signed_refused",
        "sponsor_signed_refused",
        "rejected_verdict_refused",
        "expired_refused",
        "revoked_verifier_refused",
        "revoker_principal_matches_owner",
    ):
        assert row[k] is True, (fmt, k, row)
    assert row["graph_007_owner_intent_runs"] == 1, (fmt, row)
    assert row["graph_007_non_owner_intent_runs"] == 0, (fmt, row)
' "$SUMMARY"

fge_phase teardown
