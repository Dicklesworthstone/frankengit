#!/usr/bin/env python3
"""Stdlib-only security, KAT, offline-isolation, and adversarial refusal driver
for frankengit-o9j7 (Companion Security & KAT Test Bead for frankengit-8259).

Drives the real prebuilt `fg` binary end-to-end across BOTH SHA-1 and SHA-256:
  - Multi-hop offline attenuation (Sponsor -> Orchestrator -> Worker + Verifier)
  - Offline zero-shared-secret verifier isolation (zero private keys on disk/env)
  - Live canonical authority verification + O(log N) Sparse-Merkle proof export
  - Deterministic KAT reproducibility under fixed ephemeral seeds
  - Suffix-truncation attack, caveat stripping/bit-flip, reorder/corrupt,
    widening ref/bytes/attenuation, missing/colluding/wrong-ECC discharge,
    expired epoch, intermediate hop cascade revocation, stale-epoch anti-rollback,
    revoked verifier pubkey, cross-hash-domain & cross-tenant replay,
    MAX_CAVEAT_CHAIN_DEPTH (32 -> 33rd refused pre-allocation)
  - Concurrent mid-flight revocation race (atomic pre-revocation commit OR
    clean typed post-revocation refusal; never torn state)
  - Zero private-seed leakage audit across every captured stdout/stderr/artifact
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Sequence


TENANT_A = "11111111111111111111111111111111"
TENANT_B = "99999999999999999999999999999999"
REPO_A = "22222222222222222222222222222222"
PRINCIPAL_ADMIN = "44444444444444444444444444444444"
ROOT_TOKEN_ID = "01010101010101010101010101010101"
REQ_BINDING = "77" * 32
ECC_COMMIT = "88" * 32
ECC_WRONG = "99" * 32

SEEDS = {
    "issuer": "51" * 32,
    "verifier": "52" * 32,
    "producer": "53" * 32,
    "ek1": "a1" * 32,
    "ek2": "a2" * 32,
    "ek3": "a3" * 32,
    "ek_alt": "b4" * 32,
}

# Expected minimum adversarial refusal classes that MUST fail closed per format.
REQUIRED_REFUSAL_CLASSES = (
    "suffix_truncation_bare_root_with_ek2",
    "stripped_or_bitflipped_block",
    "corrupted_submission_reorder",
    "widened_target_ref",
    "widened_requested_bytes",
    "widened_offline_attenuation",
    "missing_third_party_discharge",
    "producer_colluding_discharge",
    "wrong_ecc_commitment_discharge",
    "expired_epoch",
    "cascade_revoked_intermediate_hop_live",
    "cascade_revoked_intermediate_hop_offline",
    "stale_revocation_epoch_anti_rollback",
    "revoked_verifier_pubkey",
    "cross_hash_domain_replay",
    "cross_tenant_replay",
    "depth_33_exceeds_max_caveat_chain_depth",
)


@dataclass
class CmdResult:
    rc: int
    stdout: str
    stderr: str


def write_private_seed(path: pathlib.Path, hex_seed: str) -> pathlib.Path:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (hex_seed + "\n").encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def run_fg(
    fg_bin: str,
    args: Sequence[str],
    *,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    transcript: list[str] | None = None,
) -> CmdResult:
    proc = subprocess.run(
        [fg_bin, *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd,
        timeout=60,
        check=False,
    )
    if transcript is not None:
        transcript.append(proc.stdout)
        transcript.append(proc.stderr)
    return CmdResult(rc=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def derive_pubkey(fg_bin: str, work: pathlib.Path, name: str, seed_path: pathlib.Path) -> str:
    """Derives the Ed25519 verifying key hex for a 0600 seed using fg itself."""
    tmp_tok = work / f"_pub_{name}.tok"
    tmp_ek = work / f"_pub_{name}.ek"
    res = run_fg(
        fg_bin,
        [
            "agent",
            "mint-capability",
            "--issuer-key-file",
            str(seed_path),
            "--ephemeral-key-out",
            str(tmp_ek),
            "--ephemeral-seed-file",
            str(seed_path),
            "--token-out",
            str(tmp_tok),
            "--root-token-id",
            ROOT_TOKEN_ID,
            "--tenant",
            TENANT_A,
            "--repository",
            REPO_A,
            "--object-format",
            "sha256",
            "--not-before-epoch",
            "1",
            "--expires-epoch",
            "10",
            "--max-bytes",
            "1024",
            "--ops",
            "0x1",
        ],
    )
    if res.rc != 0:
        raise RuntimeError(f"failed to derive pubkey for {name}: {res.stderr}")
    doc = json.loads(res.stdout)
    return str(doc["issuer_pubkey"])


def validate_security_report(report: dict, secret_hexes: Sequence[str]) -> list[str]:
    """Audits a completed security report fail-closed; returns list of violations."""
    errors: list[str] = []
    formats = report.get("formats", {})
    for fmt in ("sha1", "sha256"):
        if fmt not in formats:
            errors.append(f"missing format coverage: {fmt}")
            continue
        frep = formats[fmt]
        if not frep.get("positive_offline_verified"):
            errors.append(f"{fmt}: offline zero-secret positive verification did not pass")
        if not frep.get("positive_live_verified"):
            errors.append(f"{fmt}: live node positive verification did not pass")
        if not frep.get("kat_bit_identical"):
            errors.append(f"{fmt}: KAT determinism failed")
        if not frep.get("offline_env_secret_free"):
            errors.append(f"{fmt}: offline verifier directory was not secret-free")
        if not frep.get("revocation_race_clean"):
            errors.append(f"{fmt}: mid-flight revocation race failed")
        refusals = frep.get("refusals", {})
        for cls in REQUIRED_REFUSAL_CLASSES:
            entry = refusals.get(cls)
            if not entry:
                errors.append(f"{fmt}: missing adversarial refusal control {cls}")
            elif entry.get("exit_code", 0) == 0:
                errors.append(f"{fmt}: planted bypass — refusal {cls} unexpectedly succeeded (rc=0)")
    if report.get("secret_leaks_detected", 1) != 0:
        errors.append(f"secret leakage detected: {report.get('secret_leaks_detected')}")
    serialized = json.dumps(report)
    for sec in secret_hexes:
        if sec.lower() in serialized.lower():
            errors.append("raw private seed appeared in serialized report")
    return errors


def init_node_get_incarnation(fg_bin: str, node_dir: pathlib.Path, fmt: str, transcript: list[str]) -> str:
    res = run_fg(
        fg_bin,
        ["init", str(node_dir), TENANT_A, REPO_A, fmt, "--with-agent-revocations"],
        transcript=transcript,
    )
    if res.rc != 0:
        raise RuntimeError(f"fg init failed ({fmt}): {res.stderr}")
    doc_res = run_fg(
        fg_bin,
        ["doctor", str(node_dir), TENANT_A, REPO_A, "--json"],
        transcript=transcript,
    )
    if doc_res.rc != 0:
        raise RuntimeError(f"fg doctor --json failed ({fmt}): {doc_res.stderr}")
    doc = json.loads(doc_res.stdout)
    inc = doc.get("repository_incarnation") or doc.get("repository_incarnation_id") or doc.get("incarnation_id")
    if not inc:
        raise RuntimeError(f"missing incarnation id in fg doctor --json: {doc}")
    return str(inc)


def run_format_suite(fg_bin: str, work: pathlib.Path, fmt: str, transcript: list[str]) -> dict:
    other_fmt = "sha256" if fmt == "sha1" else "sha1"
    fdir = work / fmt
    fdir.mkdir(mode=0o700, parents=True, exist_ok=True)

    # Write 0600 private key seeds inside sponsor/verifier/holder private dirs
    keys_dir = fdir / "private_keys"
    keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    seed_files = {
        k: write_private_seed(keys_dir / f"{k}.key", v) for k, v in SEEDS.items()
    }

    issuer_pub = derive_pubkey(fg_bin, keys_dir, "issuer", seed_files["issuer"])
    verifier_pub = derive_pubkey(fg_bin, keys_dir, "verifier", seed_files["verifier"])
    producer_pub = derive_pubkey(fg_bin, keys_dir, "producer", seed_files["producer"])

    # 1. Initialize live canonical node & fetch incarnation
    node_dir = fdir / "node"
    inc = init_node_get_incarnation(fg_bin, node_dir, fmt, transcript)

    # 2. Positive multi-hop Sponsor -> Orchestrator -> Worker + Independent Verifier
    root_tok = fdir / "root.tok"
    ek1_live = fdir / "ek1.key"
    mint_res = run_fg(
        fg_bin,
        [
            "agent",
            "mint-capability",
            "--issuer-key-file",
            str(seed_files["issuer"]),
            "--ephemeral-key-out",
            str(ek1_live),
            "--ephemeral-seed-file",
            str(seed_files["ek1"]),
            "--token-out",
            str(root_tok),
            "--root-token-id",
            ROOT_TOKEN_ID,
            "--tenant",
            TENANT_A,
            "--repository",
            REPO_A,
            "--object-format",
            fmt,
            "--not-before-epoch",
            "10",
            "--expires-epoch",
            "1000",
            "--max-bytes",
            "1048576",
            "--ops",
            "0x7",
            "--ref-prefix",
            "refs/heads/agent/",
        ],
        transcript=transcript,
    )
    if mint_res.rc != 0:
        raise RuntimeError(f"mint-capability failed ({fmt}): {mint_res.stderr}")
    mint_doc = json.loads(mint_res.stdout)
    assert mint_doc["issuer_pubkey"] == issuer_pub

    # Keep a separate copy of ek1 ONLY for a negative widening test before attenuation consumes ek1_live
    ek1_copy = keys_dir / "ek1_copy.key"
    write_private_seed(ek1_copy, SEEDS["ek1"])

    orch_tok = fdir / "orch.tok"
    ek2_live = fdir / "ek2.key"
    att_res = run_fg(
        fg_bin,
        [
            "agent",
            "attenuate-capability",
            "--token-in",
            str(root_tok),
            "--holder-key-file",
            str(ek1_live),
            "--next-key-out",
            str(ek2_live),
            "--next-seed-file",
            str(seed_files["ek2"]),
            "--token-out",
            str(orch_tok),
            "--ref-prefix",
            "refs/heads/agent/task-1",
            "--max-bytes",
            "65536",
            "--expires-epoch",
            "500",
            "--ops",
            "0x6",
            "--require-verifier-pubkey",
            verifier_pub,
            "--expected-ecc",
            ECC_COMMIT,
            "--max-discharge-expires",
            "600",
        ],
        transcript=transcript,
    )
    if att_res.rc != 0:
        raise RuntimeError(f"attenuate-capability failed ({fmt}): {att_res.stderr}")
    att_doc = json.loads(att_res.stdout)
    hop1_id = str(att_doc["hop_capability_id"])

    discharge_path = fdir / "verifier.dis"
    dis_res = run_fg(
        fg_bin,
        [
            "agent",
            "issue-discharge",
            "--token-in",
            str(orch_tok),
            "--verifier-key-file",
            str(seed_files["verifier"]),
            "--discharge-out",
            str(discharge_path),
            "--ecc-commitment",
            ECC_COMMIT,
            "--tenant",
            TENANT_A,
            "--repository",
            REPO_A,
            "--object-format",
            fmt,
            "--issued-at-epoch",
            "100",
            "--expires-epoch",
            "550",
        ],
        transcript=transcript,
    )
    if dis_res.rc != 0:
        raise RuntimeError(f"issue-discharge failed ({fmt}): {dis_res.stderr}")
    dis_doc = json.loads(dis_res.stdout)
    assert dis_doc["verifier_pubkey"] == verifier_pub

    sub_path = fdir / "worker.sub"
    seal_res = run_fg(
        fg_bin,
        [
            "agent",
            "seal-capability",
            "--token-in",
            str(orch_tok),
            "--holder-key-file",
            str(ek2_live),
            "--request-binding",
            REQ_BINDING,
            "--discharge",
            str(discharge_path),
            "--submission-out",
            str(sub_path),
        ],
        transcript=transcript,
    )
    if seal_res.rc != 0:
        raise RuntimeError(f"seal-capability failed ({fmt}): {seal_res.stderr}")

    # 3. KAT bit-exact determinism check under identical fixed seeds
    kat_dir = fdir / "kat_repeat"
    kat_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    kat_root = kat_dir / "root.tok"
    kat_ek1 = kat_dir / "ek1.key"
    kat_orch = kat_dir / "orch.tok"
    kat_ek2 = kat_dir / "ek2.key"
    kat_dis = kat_dir / "verifier.dis"
    kat_sub = kat_dir / "worker.sub"
    assert run_fg(
        fg_bin,
        [
            "agent", "mint-capability",
            "--issuer-key-file", str(seed_files["issuer"]),
            "--ephemeral-key-out", str(kat_ek1),
            "--ephemeral-seed-file", str(seed_files["ek1"]),
            "--token-out", str(kat_root),
            "--root-token-id", ROOT_TOKEN_ID,
            "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
            "--not-before-epoch", "10", "--expires-epoch", "1000",
            "--max-bytes", "1048576", "--ops", "0x7",
            "--ref-prefix", "refs/heads/agent/",
        ],
        transcript=transcript,
    ).rc == 0
    assert run_fg(
        fg_bin,
        [
            "agent", "attenuate-capability",
            "--token-in", str(kat_root),
            "--holder-key-file", str(kat_ek1),
            "--next-key-out", str(kat_ek2),
            "--next-seed-file", str(seed_files["ek2"]),
            "--token-out", str(kat_orch),
            "--ref-prefix", "refs/heads/agent/task-1",
            "--max-bytes", "65536", "--expires-epoch", "500", "--ops", "0x6",
            "--require-verifier-pubkey", verifier_pub,
            "--expected-ecc", ECC_COMMIT, "--max-discharge-expires", "600",
        ],
        transcript=transcript,
    ).rc == 0
    assert run_fg(
        fg_bin,
        [
            "agent", "issue-discharge",
            "--token-in", str(kat_orch),
            "--verifier-key-file", str(seed_files["verifier"]),
            "--discharge-out", str(kat_dis),
            "--ecc-commitment", ECC_COMMIT,
            "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
            "--issued-at-epoch", "100", "--expires-epoch", "550",
        ],
        transcript=transcript,
    ).rc == 0
    assert run_fg(
        fg_bin,
        [
            "agent", "seal-capability",
            "--token-in", str(kat_orch),
            "--holder-key-file", str(kat_ek2),
            "--request-binding", REQ_BINDING,
            "--discharge", str(kat_dis),
            "--submission-out", str(kat_sub),
        ],
        transcript=transcript,
    ).rc == 0
    kat_bit_identical = (
        hashlib.sha256(root_tok.read_bytes()).hexdigest()
        == hashlib.sha256(kat_root.read_bytes()).hexdigest()
        and hashlib.sha256(orch_tok.read_bytes()).hexdigest()
        == hashlib.sha256(kat_orch.read_bytes()).hexdigest()
        and hashlib.sha256(sub_path.read_bytes()).hexdigest()
        == hashlib.sha256(kat_sub.read_bytes()).hexdigest()
    )

    # 4. Export canonical O(log N) Sparse-Merkle revocation root + proof (epoch 0)
    rev_root_v0 = fdir / "rev_root_v0.bin"
    rev_proof_v0 = fdir / "rev_proof_v0.bin"
    exp_res = run_fg(
        fg_bin,
        [
            "agent",
            "export-revocation-proof",
            str(node_dir),
            TENANT_A,
            REPO_A,
            "--trusted-local",
            "--expected-incarnation",
            inc,
            "--object-format",
            fmt,
            "--submission",
            str(sub_path),
            "--root-out",
            str(rev_root_v0),
            "--proof-out",
            str(rev_proof_v0),
        ],
        transcript=transcript,
    )
    if exp_res.rc != 0:
        raise RuntimeError(f"export-revocation-proof failed ({fmt}): {exp_res.stderr}")
    exp_v0_doc = json.loads(exp_res.stdout)
    rev_epoch_v0 = int(exp_v0_doc["revocation_root_epoch"])
    proof_bytes_len = rev_proof_v0.stat().st_size

    # 5. Isolated ZERO-SHARED-SECRET offline verifier check (no private keys in dir or env!)
    offline_dir = fdir / "offline_verifier_sandbox"
    offline_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    off_sub = offline_dir / "worker.sub"
    off_root = offline_dir / "rev_root_v0.bin"
    off_proof = offline_dir / "rev_proof_v0.bin"
    off_sub.write_bytes(sub_path.read_bytes())
    off_root.write_bytes(rev_root_v0.read_bytes())
    off_proof.write_bytes(rev_proof_v0.read_bytes())
    offline_files = sorted(p.name for p in offline_dir.iterdir())
    offline_env_secret_free = offline_files == [
        "rev_proof_v0.bin",
        "rev_root_v0.bin",
        "worker.sub",
    ]
    clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "TZ": "UTC"}

    off_ver = run_fg(
        fg_bin,
        [
            "agent",
            "verify-discharge",
            "--submission",
            str(off_sub),
            "--issuer-pubkey",
            issuer_pub,
            "--producer-pubkey",
            producer_pub,
            "--tenant",
            TENANT_A,
            "--repository",
            REPO_A,
            "--object-format",
            fmt,
            "--requested-bytes",
            "4096",
            "--ops",
            "0x6",
            "--current-epoch",
            "200",
            "--request-binding",
            REQ_BINDING,
            "--target-ref",
            "refs/heads/agent/task-1/branch",
            "--ecc-commitment",
            ECC_COMMIT,
            "--revocation-root",
            str(off_root),
            "--revocation-proof",
            str(off_proof),
            "--min-revocation-epoch",
            "0",
        ],
        env=clean_env,
        cwd=str(offline_dir),
        transcript=transcript,
    )
    positive_offline_verified = off_ver.rc == 0 and json.loads(off_ver.stdout).get("verified") is True

    # 6. Live node canonical verification
    live_ver = run_fg(
        fg_bin,
        [
            "agent",
            "verify-discharge",
            "--submission",
            str(sub_path),
            "--issuer-pubkey",
            issuer_pub,
            "--producer-pubkey",
            producer_pub,
            "--tenant",
            TENANT_A,
            "--repository",
            REPO_A,
            "--object-format",
            fmt,
            "--requested-bytes",
            "4096",
            "--ops",
            "0x6",
            "--current-epoch",
            "200",
            "--request-binding",
            REQ_BINDING,
            "--target-ref",
            "refs/heads/agent/task-1/branch",
            "--ecc-commitment",
            ECC_COMMIT,
            "--storage-root",
            str(node_dir),
            "--expected-incarnation",
            inc,
        ],
        transcript=transcript,
    )
    positive_live_verified = live_ver.rc == 0 and json.loads(live_ver.stdout).get("verified") is True

    # 7. Adversarial refusal matrix
    refusals: dict[str, dict] = {}

    def record_refusal(name: str, res: CmdResult) -> None:
        refusals[name] = {
            "exit_code": res.rc,
            "detail": (res.stderr or res.stdout).strip()[:240],
        }

    # (1a) Suffix-truncation attack: strip Block_1 and seal bare [Root] with worker's ek2!
    ek2_copy = keys_dir / "ek2_trunc.key"
    write_private_seed(ek2_copy, SEEDS["ek2"])
    trunc_sub = fdir / "trunc_bare_root.sub"
    seal_trunc = run_fg(
        fg_bin,
        [
            "agent", "seal-capability",
            "--token-in", str(root_tok),
            "--holder-key-file", str(ek2_copy),
            "--request-binding", REQ_BINDING,
            "--submission-out", str(trunc_sub),
        ],
        transcript=transcript,
    )
    if seal_trunc.rc != 0:
        record_refusal("suffix_truncation_bare_root_with_ek2", seal_trunc)
    else:
        record_refusal(
            "suffix_truncation_bare_root_with_ek2",
            run_fg(
                fg_bin,
                [
                    "agent", "verify-discharge",
                    "--submission", str(trunc_sub),
                    "--issuer-pubkey", issuer_pub,
                    "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                    "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                    "--request-binding", REQ_BINDING,
                    "--target-ref", "refs/heads/agent/task-1/branch",
                    "--revocation-root", str(rev_root_v0),
                    "--revocation-proof", str(rev_proof_v0),
                ],
                transcript=transcript,
            ),
        )

    # (1b) Stripped / bit-flipped intermediate block byte
    flipped_sub = fdir / "flipped.sub"
    raw_sub = bytearray(sub_path.read_bytes())
    raw_sub[len(raw_sub) // 2] ^= 0xFF
    flipped_sub.write_bytes(bytes(raw_sub))
    record_refusal(
        "stripped_or_bitflipped_block",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(flipped_sub),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (2) Reordered/corrupted submission tail bytes
    reordered_sub = fdir / "reordered.sub"
    raw_sub2 = bytearray(sub_path.read_bytes())
    raw_sub2[-16:], raw_sub2[-32:-16] = raw_sub2[-32:-16], raw_sub2[-16:]
    reordered_sub.write_bytes(bytes(raw_sub2))
    record_refusal(
        "corrupted_submission_reorder",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(reordered_sub),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (3a) Widened target ref (refs/heads/main outside refs/heads/agent/task-1)
    record_refusal(
        "widened_target_ref",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/main",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (3b) Widened requested bytes (131072 > attenuated 65536)
    record_refusal(
        "widened_requested_bytes",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "131072", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (3c) Offline attenuation trying to widen max_bytes beyond root cap
    record_refusal(
        "widened_offline_attenuation",
        run_fg(
            fg_bin,
            [
                "agent", "attenuate-capability",
                "--token-in", str(root_tok),
                "--holder-key-file", str(ek1_copy),
                "--next-key-out", str(fdir / "widened_ek.key"),
                "--token-out", str(fdir / "widened.tok"),
                "--max-bytes", "2097152",
            ],
            transcript=transcript,
        ),
    )

    # (4a) Missing third-party discharge block
    ek2_nodis = keys_dir / "ek2_nodis.key"
    write_private_seed(ek2_nodis, SEEDS["ek2"])
    nodis_sub = fdir / "nodis.sub"
    assert run_fg(
        fg_bin,
        [
            "agent", "seal-capability",
            "--token-in", str(orch_tok),
            "--holder-key-file", str(ek2_nodis),
            "--request-binding", REQ_BINDING,
            "--submission-out", str(nodis_sub),
        ],
        transcript=transcript,
    ).rc == 0
    record_refusal(
        "missing_third_party_discharge",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(nodis_sub),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (4b) Producer-colluding discharge: caveat names producer_pub as verifier, producer signs it,
    # and verifier passes --producer-pubkey <producer_pub> -> explicit independence refusal!
    col_tok = fdir / "collude.tok"
    col_ek1 = keys_dir / "col_ek1.key"
    write_private_seed(col_ek1, SEEDS["ek1"])
    col_ek2 = fdir / "col_ek2.key"
    assert run_fg(
        fg_bin,
        [
            "agent", "attenuate-capability",
            "--token-in", str(root_tok),
            "--holder-key-file", str(col_ek1),
            "--next-key-out", str(col_ek2),
            "--token-out", str(col_tok),
            "--ref-prefix", "refs/heads/agent/task-1",
            "--max-bytes", "65536", "--expires-epoch", "500", "--ops", "0x6",
            "--require-verifier-pubkey", producer_pub,
            "--expected-ecc", ECC_COMMIT, "--max-discharge-expires", "600",
        ],
        transcript=transcript,
    ).rc == 0
    collude_dis = fdir / "collude.dis"
    assert run_fg(
        fg_bin,
        [
            "agent", "issue-discharge",
            "--token-in", str(col_tok),
            "--verifier-key-file", str(seed_files["producer"]),
            "--discharge-out", str(collude_dis),
            "--ecc-commitment", ECC_COMMIT,
            "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
            "--issued-at-epoch", "100", "--expires-epoch", "550",
        ],
        transcript=transcript,
    ).rc == 0
    col_sub = fdir / "collude.sub"
    assert run_fg(
        fg_bin,
        [
            "agent", "seal-capability",
            "--token-in", str(col_tok),
            "--holder-key-file", str(col_ek2),
            "--request-binding", REQ_BINDING,
            "--discharge", str(collude_dis),
            "--submission-out", str(col_sub),
        ],
        transcript=transcript,
    ).rc == 0
    record_refusal(
        "producer_colluding_discharge",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(col_sub),
                "--issuer-pubkey", issuer_pub,
                "--producer-pubkey", producer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (4c) Wrong ECC commitment
    record_refusal(
        "wrong_ecc_commitment_discharge",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_WRONG,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (5) Expired epoch (501 > attenuated 500)
    record_refusal(
        "expired_epoch",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "501",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (7a) Cross-hash-domain replay (sha1 <-> sha256)
    record_refusal(
        "cross_hash_domain_replay",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", other_fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (7b) Cross-tenant replay
    record_refusal(
        "cross_tenant_replay",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_B, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
            ],
            transcript=transcript,
        ),
    )

    # (8) MAX_CAVEAT_CHAIN_DEPTH = 32 -> 33rd hop MUST fail closed pre-allocation!
    depth_dir = fdir / "depth33"
    depth_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cur_tok = depth_dir / "hop0.tok"
    cur_ek = depth_dir / "hop0.key"
    assert run_fg(
        fg_bin,
        [
            "agent", "mint-capability",
            "--issuer-key-file", str(seed_files["issuer"]),
            "--ephemeral-key-out", str(cur_ek),
            "--token-out", str(cur_tok),
            "--root-token-id", "02020202020202020202020202020202",
            "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
            "--not-before-epoch", "1", "--expires-epoch", "10000",
            "--max-bytes", "1048576", "--ops", "0x7",
        ],
        transcript=transcript,
    ).rc == 0
    depth_refusal: CmdResult | None = None
    for hop in range(1, 34):
        nxt_tok = depth_dir / f"hop{hop}.tok"
        nxt_ek = depth_dir / f"hop{hop}.key"
        r = run_fg(
            fg_bin,
            [
                "agent", "attenuate-capability",
                "--token-in", str(cur_tok),
                "--holder-key-file", str(cur_ek),
                "--next-key-out", str(nxt_ek),
                "--token-out", str(nxt_tok),
                "--max-bytes", str(1048576 - hop),
            ],
            transcript=transcript,
        )
        if r.rc != 0:
            depth_refusal = r
            break
        cur_tok, cur_ek = nxt_tok, nxt_ek
    record_refusal(
        "depth_33_exceeds_max_caveat_chain_depth",
        depth_refusal if depth_refusal is not None else CmdResult(0, "unexpectedly allowed 33 hops", ""),
    )

    # (6a + Mid-flight race) Race concurrent live worker verifications against intermediate hop1_id revocation!
    race_results: list[int] = []

    def worker_verify() -> int:
        r = run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--producer-pubkey", producer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--storage-root", str(node_dir),
                "--expected-incarnation", inc,
            ],
        )
        return r.rc

    def orchestrator_revoke() -> CmdResult:
        return run_fg(
            fg_bin,
            [
                "agent", "revoke-capability",
                str(node_dir), TENANT_A, REPO_A,
                "--trusted-local",
                "--principal", PRINCIPAL_ADMIN,
                "--expected-incarnation", inc,
                "--object-format", fmt,
                "--capability-id", hop1_id,
            ],
            transcript=transcript,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_workers = [pool.submit(worker_verify) for _ in range(3)]
        f_revoke = pool.submit(orchestrator_revoke)
        rev_res = f_revoke.result()
        race_results = [f.result() for f in f_workers]

    if rev_res.rc != 0:
        raise RuntimeError(f"revoke-capability hop1 failed ({fmt}): {rev_res.stderr}")
    revocation_race_clean = all(code in (0, 2) for code in race_results)

    # Post-revocation live verify MUST fail closed (cascade revocation of hop1_id!)
    record_refusal(
        "cascade_revoked_intermediate_hop_live",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--producer-pubkey", producer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--storage-root", str(node_dir),
                "--expected-incarnation", inc,
            ],
            transcript=transcript,
        ),
    )

    # Post-revocation freshly exported Sparse-Merkle proof + offline verify MUST fail closed
    rev_root_v1 = fdir / "rev_root_v1.bin"
    rev_proof_v1 = fdir / "rev_proof_v1.bin"
    exp_v1 = run_fg(
        fg_bin,
        [
            "agent", "export-revocation-proof",
            str(node_dir), TENANT_A, REPO_A,
            "--trusted-local", "--expected-incarnation", inc, "--object-format", fmt,
            "--submission", str(sub_path),
            "--root-out", str(rev_root_v1),
            "--proof-out", str(rev_proof_v1),
        ],
        transcript=transcript,
    )
    if exp_v1.rc != 0:
        record_refusal("cascade_revoked_intermediate_hop_offline", exp_v1)
    else:
        record_refusal(
            "cascade_revoked_intermediate_hop_offline",
            run_fg(
                fg_bin,
                [
                    "agent", "verify-discharge",
                    "--submission", str(sub_path),
                    "--issuer-pubkey", issuer_pub,
                    "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                    "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                    "--request-binding", REQ_BINDING,
                    "--target-ref", "refs/heads/agent/task-1/branch",
                    "--ecc-commitment", ECC_COMMIT,
                    "--revocation-root", str(rev_root_v1),
                    "--revocation-proof", str(rev_proof_v1),
                ],
                env=clean_env,
                transcript=transcript,
            ),
        )

    # (6b) Anti-rollback: replaying stale pre-revocation proof (epoch rev_epoch_v0)
    # with --min-revocation-epoch (rev_epoch_v0 + 1) MUST fail closed!
    record_refusal(
        "stale_revocation_epoch_anti_rollback",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--revocation-root", str(rev_root_v0),
                "--revocation-proof", str(rev_proof_v0),
                "--min-revocation-epoch", str(rev_epoch_v0 + 1),
            ],
            env=clean_env,
            transcript=transcript,
        ),
    )

    # (6c) Revoked independent verifier pubkey on a clean twin node MUST fail closed!
    node_ver = fdir / "node_verifier_revoke"
    inc_ver = init_node_get_incarnation(fg_bin, node_ver, fmt, transcript)
    rev_vk = run_fg(
        fg_bin,
        [
            "agent", "revoke-capability",
            str(node_ver), TENANT_A, REPO_A,
            "--trusted-local",
            "--principal", PRINCIPAL_ADMIN,
            "--expected-incarnation", inc_ver,
            "--object-format", fmt,
            "--verifier-pubkey", verifier_pub,
        ],
        transcript=transcript,
    )
    if rev_vk.rc != 0:
        raise RuntimeError(f"revoke verifier pubkey failed ({fmt}): {rev_vk.stderr}")
    record_refusal(
        "revoked_verifier_pubkey",
        run_fg(
            fg_bin,
            [
                "agent", "verify-discharge",
                "--submission", str(sub_path),
                "--issuer-pubkey", issuer_pub,
                "--producer-pubkey", producer_pub,
                "--tenant", TENANT_A, "--repository", REPO_A, "--object-format", fmt,
                "--requested-bytes", "4096", "--ops", "0x6", "--current-epoch", "200",
                "--request-binding", REQ_BINDING,
                "--target-ref", "refs/heads/agent/task-1/branch",
                "--ecc-commitment", ECC_COMMIT,
                "--storage-root", str(node_ver),
                "--expected-incarnation", inc_ver,
            ],
            transcript=transcript,
        ),
    )

    return {
        "format": fmt,
        "positive_offline_verified": positive_offline_verified,
        "positive_live_verified": positive_live_verified,
        "kat_bit_identical": kat_bit_identical,
        "offline_env_secret_free": offline_env_secret_free,
        "revocation_proof_bytes": proof_bytes_len,
        "revocation_race_exit_codes": race_results,
        "revocation_race_clean": revocation_race_clean,
        "refusals": refusals,
    }


def main(argv: Sequence[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write("usage: capability_chain_e2e.py <fg-bin> <work-dir> [report-out]\n")
        return 2
    fg_bin = argv[1]
    work = pathlib.Path(argv[2])
    report_out = pathlib.Path(argv[3]) if len(argv) >= 4 else None

    transcript: list[str] = []
    formats_report = {}
    for fmt in ("sha1", "sha256"):
        formats_report[fmt] = run_format_suite(fg_bin, work, fmt, transcript)

    # Zero-secret leakage scan across every captured CLI stdout/stderr
    joined = "\n".join(transcript).lower()
    leaks = sum(1 for v in SEEDS.values() if v.lower() in joined)

    report = {
        "schema": "frankengit.capability_chain_e2e.v1",
        "fg_sha256": hashlib.sha256(pathlib.Path(fg_bin).read_bytes()).hexdigest(),
        "formats": formats_report,
        "secret_leaks_detected": leaks,
    }
    violations = validate_security_report(report, list(SEEDS.values()))
    report["violations"] = violations
    report["status"] = "pass" if not violations else "fail"

    rendered = json.dumps(report, indent=2, sort_keys=True)
    if report_out is not None:
        report_out.write_text(rendered + "\n", encoding="utf-8")
    sys.stdout.write(rendered + "\n")
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
