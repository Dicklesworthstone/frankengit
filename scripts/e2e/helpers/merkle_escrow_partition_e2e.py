#!/usr/bin/env python3
"""Stdlib-only Layer-1 E2E driver for frankengit-saguw (Companion E2E &
Partition-Conservation Test Bead for A14 Merkle-Interval Anti-Entropy & Escrow
Bounded-Counter Quotas).

Drives the real compiled `merkle_escrow_partition_e2e` binary (which executes
100k-key SHA-1 & SHA-256 Merkle-Interval bandwidth proofs, 3-cell partitioned
burst with real OS SIGKILL + durable FsqliteAuthorityStore recovery, fallback
mode parity, planted oversubscription mutant control, and real OS SIGTERM
containment) AND performs constitutional L0 / ADR-0003 / `#![forbid(unsafe_code)]`
verification + NDJSON Galaxy-Brain receipt validation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_constitutional_hygiene(repo_root: pathlib.Path) -> dict[str, bool]:
    res_cargo = (repo_root / "crates" / "fgit-resource" / "Cargo.toml").read_text(encoding="utf-8")
    deps_section = res_cargo.split("[dependencies]", 1)[-1]
    forbidden_l0_deps = ("fgit-authority", "fgit-evidence", "fsqlite", "blake3")
    strict_l0 = (
        "fgit-types.workspace = true" in deps_section
        and not any(dep in deps_section for dep in forbidden_l0_deps)
    )

    checked_files = [
        repo_root / "crates" / "fgit-resource" / "src" / "quota" / "escrow.rs",
        repo_root / "crates" / "fgit-authority" / "src" / "lib.rs",
        repo_root / "crates" / "fgit-node" / "src" / "lib.rs",
        repo_root / "crates" / "fgit-node" / "tests" / "merkle_escrow_partition_e2e.rs",
    ]
    forbid_unsafe_all = all(
        "#![forbid(unsafe_code)]" in p.read_text(encoding="utf-8")[:400] for p in checked_files
    )

    merkle_src = (repo_root / "crates" / "fgit-authority" / "src" / "merkle_interval.rs").read_text(
        encoding="utf-8"
    )
    escrow_sync_src = (repo_root / "crates" / "fgit-node" / "src" / "escrow_sync.rs").read_text(
        encoding="utf-8"
    )
    zero_new_blake3_dep = (
        "blake3" not in merkle_src
        and "blake3" not in escrow_sync_src
        and "fgit_crypto" in merkle_src
        and "sha256_digest" in escrow_sync_src
    )
    return {
        "fgit_resource_strict_l0": strict_l0,
        "forbid_unsafe_all": forbid_unsafe_all,
        "zero_new_blake3_dep": zero_new_blake3_dep,
    }


def validate_summary(summary: dict) -> None:
    if summary.get("schema_version") != 1:
        raise ValueError("invalid schema_version")
    if summary.get("bead") != "frankengit-saguw":
        raise ValueError("invalid bead")
    b_before = summary.get("test_bin_sha256_before")
    b_after = summary.get("test_bin_sha256_after")
    if not isinstance(b_before, str) or len(b_before) != 64 or b_before != b_after:
        raise ValueError("binary drift detected on merkle_escrow_partition_e2e test binary")
    if summary.get("orphans") != []:
        raise ValueError("non-empty orphans")
    if summary.get("obligations_outstanding") != 0:
        raise ValueError("outstanding lease obligations > 0")

    merkle = summary.get("merkle_100k")
    if not isinstance(merkle, dict):
        raise ValueError("missing merkle_100k results")
    for fmt in ("sha1", "sha256"):
        entry = merkle.get(fmt)
        if not isinstance(entry, dict):
            raise ValueError(f"missing merkle_100k format {fmt}")
        if entry.get("n_keys") != 100_000:
            raise ValueError(f"{fmt} n_keys != 100000")
        if entry.get("divergent_expected") != 10 or entry.get("divergent_found") != 10:
            raise ValueError(f"{fmt} failed to isolate 10/10 divergent keys")
        if int(entry.get("bandwidth_ratio_bps", 1000)) >= 100:
            raise ValueError(f"{fmt} bandwidth ratio >= 1% ({entry.get('bandwidth_ratio_bps')} bps)")
        if not entry.get("anti_rollback_refused"):
            raise ValueError(f"{fmt} anti-rollback guard not verified")
        if not entry.get("max_round_trips_refused"):
            raise ValueError(f"{fmt} MAX_ROUND_TRIPS refusal not verified")
        if not entry.get("galaxy_brain_card_verified"):
            raise ValueError(f"{fmt} Galaxy-Brain card verification failed")

    part = summary.get("partition_sigkill")
    if not isinstance(part, dict):
        raise ValueError("missing partition_sigkill results")
    if part.get("global_quota") != 100:
        raise ValueError("global_quota != 100")
    if part.get("recovered_local_used_after_sigkill") != 25 or part.get("recovered_remaining_after_sigkill") != 5:
        raise ValueError("SIGKILL recovery did not preserve local_used == 25 / remaining == 5")
    if int(part.get("partition_total_used", 101)) > 100 or int(part.get("post_heal_total_used", 101)) > 100:
        raise ValueError("global quota oversubscription detected (sum(used) > 100)")
    if not part.get("quota_exhausted_refused") or not part.get("escrow_ledger_card_verified"):
        raise ValueError("QuotaEscrowExhausted or escrow_ledger card check failed")
    if part.get("obligations_outstanding") != 0:
        raise ValueError("partition phase leaked reserve obligations")

    fb = summary.get("fallback_mutant")
    if not isinstance(fb, dict) or not fb.get("direct_fallback_parity"):
        raise ValueError("escrow_enabled=false direct fallback parity failed")
    if not fb.get("planted_sigkill_reset_mutant_caught"):
        raise ValueError("planted SIGKILL local_used reset mutant was not caught")

    cancel = summary.get("cancel_sigterm")
    if not isinstance(cancel, dict) or not (
        cancel.get("mid_sync_cancel_clean")
        and cancel.get("mid_lease_abort_conserved")
        and cancel.get("sigterm_reopen_clean")
    ):
        raise ValueError("cancellation / SIGTERM containment checks incomplete")

    const = summary.get("constitutional")
    if not isinstance(const, dict) or not all(const.values()):
        raise ValueError(f"constitutional L0/unsafe/ADR-0003 check failed: {const}")

    if int(summary.get("ndjson_receipts_count", 0)) < 2:
        raise ValueError("expected >= 2 frankengit.e2e.v1 NDJSON receipts (SHA-1 & SHA-256)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--test-bin", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    test_bin = pathlib.Path(args.test_bin).resolve()
    work_dir = pathlib.Path(args.work).resolve()
    out_dir = work_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    sha_before = sha256_file(test_bin)
    env = dict(os.environ)
    env["FGIT_SAGUW_OUT_DIR"] = str(out_dir)

    proc = subprocess.run(
        [str(test_bin), "--test-threads=1", "--nocapture"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"merkle_escrow_partition_e2e failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout[-4000:]}\nSTDERR:\n{proc.stderr[-4000:]}"
        )

    sha_after = sha256_file(test_bin)

    merkle_100k = json.loads((out_dir / "merkle_100k.json").read_text(encoding="utf-8"))
    partition_sigkill = json.loads((out_dir / "partition_sigkill.json").read_text(encoding="utf-8"))
    fallback_mutant = json.loads((out_dir / "fallback_mutant.json").read_text(encoding="utf-8"))
    cancel_sigterm = json.loads((out_dir / "cancel_sigterm.json").read_text(encoding="utf-8"))
    constitutional = check_constitutional_hygiene(repo_root)

    raw_ndjson = (out_dir / "merkle_escrow_receipts.ndjson").read_text(encoding="utf-8").splitlines()
    parsed_receipts = [json.loads(line) for line in raw_ndjson if line.strip()]
    for rec in parsed_receipts:
        if rec.get("schema") != "frankengit.e2e.v1" or rec.get("obligations_outstanding") != 0 or rec.get("orphans") != []:
            raise ValueError(f"invalid frankengit.e2e.v1 receipt: {rec}")

    summary = {
        "schema_version": 1,
        "bead": "frankengit-saguw",
        "test_bin": str(test_bin),
        "test_bin_sha256_before": sha_before,
        "test_bin_sha256_after": sha_after,
        "orphans": list(cancel_sigterm.get("orphans", [])),
        "obligations_outstanding": int(partition_sigkill.get("obligations_outstanding", 0))
        + int(cancel_sigterm.get("obligations_outstanding", 0)),
        "merkle_100k": merkle_100k,
        "partition_sigkill": partition_sigkill,
        "fallback_mutant": fallback_mutant,
        "cancel_sigterm": cancel_sigterm,
        "constitutional": constitutional,
        "ndjson_receipts_count": len(parsed_receipts),
    }
    validate_summary(summary)

    summary_path = pathlib.Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ndjson_path = pathlib.Path(args.ndjson)
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    ndjson_path.write_text("\n".join(json.dumps(r, sort_keys=True) for r in parsed_receipts) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
