#!/usr/bin/env bash
# frankengit-fg077-raptorq-permeation-2zav.1:
# Hardened production RaptorQ repair custody verification:
#   1. Separate failure-domain custody (--repair-store, PlacementBackend::ExternalFailureDomain),
#      distinct-path & distinct-device enforcement, and full primary objects/+manifests/ destruction recovery.
#   2. Secret fgit-crypto KeyLifecycle HMAC keying (keygen/rotate-key/revoke-key/erase-key, 0600 custody),
#      zero public-ID key derivation, forged-symbol refusal, retired-epoch verification, revoked/erased refusal.
#   3. Multi-tier DUR-002 + DUR-016 segment classes (<=8 KiB micro, <=68 KiB medium, <=4.125 MiB striped large)
#      achieving <1.5x amplification on mixed 100 B..2 MiB corpora across SHA-1 and SHA-256.
#   4. Deterministic sorted manifest pagination across >4,096 (4,097) external-store targets.
#
# When FG_BIN is set to a compiled `fg` executable, runs as `e2e-binary` directly
# against `$FG_BIN`, including a required sandboxed Git clone of the recovered bundle.
# When FG_BIN is unset, runs as `cargo-test-wrapper` via offloaded `cargo test --locked`
# (never sets RCH_CARGO_WRAPPER_BYPASS=1), executing the real compiled `fg` binary via
# `fgit-cli --test raptorq_hardening_cli` plus the full `fgit-node` hardening tests.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

readonly CLI_RECEIPT_PREFIX='RAPTORQ_HARDENING_CLI_RECEIPT: '
readonly AMP_BENCH_PREFIX='RAPTORQ_HARDENING_AMP_BENCH: '

capture_combined() {
  local out_file="${1:-}"
  local err_file="${2:-}"
  if [[ -n "${out_file}" && -f "${out_file}" ]]; then
    cat "${out_file}"
  fi
  if [[ -n "${err_file}" && -f "${err_file}" ]]; then
    cat "${err_file}"
  fi
}

run_direct_binary_mode() {
  local work summary driver
  fge_phase setup
  fge_assert_cmd 'FG-2ZAV1-E2E-001' 'FG_BIN names a prebuilt executable fg binary' test -x "${FG_BIN}"
  fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"

  work="$(fge_tempdir raptorq-hardening-e2e)"
  summary="${work}/summary.ndjson"
  driver="${work}/driver.py"

  cat >"${driver}" <<'PYEOF'
#!/usr/bin/env python3
"""Direct real-binary E2E driver for frankengit-fg077-raptorq-permeation-2zav.1."""

import argparse
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import time
import zlib
from pathlib import Path
from oracle.git_capture import GitOracle

TENANT = "11" * 16
REPOSITORY = "22" * 16
ACTOR = "33" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_fg(fg_bin: str, args: list[str], expected_code: int, label: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [fg_bin, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != expected_code:
        raise RuntimeError(
            f"{label}: expected exit {expected_code}, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def json_doc(proc: subprocess.CompletedProcess) -> dict:
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    require(len(lines) >= 1, f"expected JSON line, got empty stdout; stderr={proc.stderr}")
    return json.loads(lines[-1])


def write_loose_object(git_dir: Path, alg: str, kind: str, payload: bytes) -> bytes:
    header = f"{kind} {len(payload)}\0".encode("ascii")
    framed = header + payload
    digest = hashlib.sha1(framed).digest() if alg == "sha1" else hashlib.sha256(framed).digest()
    hex_oid = digest.hex()
    obj_path = git_dir / "objects" / hex_oid[:2] / hex_oid[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(zlib.compress(framed, level=1))
    return digest


def build_mixed_git_repo(git_dir: Path, alg: str) -> dict[str, bytes]:
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    if alg == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    (git_dir / "config").write_text(cfg, encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    entries: list[tuple[str, bytes]] = []
    for i in range(8):
        body = (f"direct-e2e-small-blob-{i}\n" * 12).encode("utf-8")
        entries.append((f"small_{i:02d}.txt", write_loose_object(git_dir, alg, "blob", body)))
    for name, length, mult in [
        ("med_32k.bin", 32 * 1024, 17),
        ("med_64k.bin", 64 * 1024, 29),
        ("large_256k.bin", 256 * 1024, 43),
        ("large_1m.bin", 1024 * 1024, 71),
    ]:
        body = bytes(((i * mult) ^ (i >> 7)) & 0xFF for i in range(length))
        entries.append((name, write_loose_object(git_dir, alg, "blob", body)))
    entries.sort(key=lambda item: item[0])

    tree = bytearray()
    for name, raw_oid in entries:
        tree.extend(f"100644 {name}\0".encode("ascii"))
        tree.extend(raw_oid)
    tree_oid = write_loose_object(git_dir, alg, "tree", bytes(tree))
    commit = (
        f"tree {tree_oid.hex()}\n"
        "author Hardening <hardening@example.invalid> 1700000000 +0000\n"
        "committer Hardening <hardening@example.invalid> 1700000000 +0000\n\n"
        "raptorq hardening direct e2e fixture\n"
    ).encode("utf-8")
    commit_oid = write_loose_object(git_dir, alg, "commit", commit)
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")
    return dict(entries)


def unlink_all_files(root: Path) -> int:
    count = 0
    if not root.exists():
        return 0
    for p in sorted(root.rglob("*")):
        if p.is_file():
            os.unlink(p)
            count += 1
    return count


def run_format(fg_bin: str, alg: str) -> dict:
    oracle = GitOracle(f"raptorq-{alg}")
    with tempfile.TemporaryDirectory(prefix=f"fg-2zav1-{alg}-") as td:
        root = Path(td)
        git_src = root / "src.git"
        storage = root / "primary"
        ext_store = root / "secondary-domain"
        key_file = root / "operator.key"
        before_bundle = root / "before.bundle"
        after_bundle = root / "after.bundle"

        expected_blobs = build_mixed_git_repo(git_src, alg)
        run_fg(fg_bin, ["init", str(storage), TENANT, REPOSITORY, alg], 0, "fg init")
        run_fg(
            fg_bin,
            ["import", str(storage), TENANT, REPOSITORY, ACTOR, "2zav1-seed", str(git_src)],
            0,
            "fg import",
        )

        # Keygen + 0600 mode + overwrite refusal
        kg = json_doc(run_fg(fg_bin, ["repair", "keygen", str(key_file)], 0, "keygen"))
        require(kg["active_epoch"] == 1, f"expected active_epoch 1: {kg}")
        require(stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600, "key file must be 0600")
        run_fg(fg_bin, ["repair", "keygen", str(key_file)], 2, "keygen overwrite refusal")

        common = [str(storage), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg]
        # Distinct failure-domain refusal twins
        run_fg(
            fg_bin,
            ["repair", "protect", *common, "--require-distinct-failure-domain", "--key-file", str(key_file)],
            2,
            "refuse in-tree store",
        )
        run_fg(
            fg_bin,
            [
                "repair", "protect", *common,
                "--repair-store", str(storage / "nested-rq"),
                "--require-distinct-failure-domain",
                "--key-file", str(key_file),
            ],
            2,
            "refuse nested store",
        )

        t0 = time.monotonic()
        prot = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair", "protect", *common,
                    "--repair-store", str(ext_store),
                    "--failure-domain", "az-secondary-e2e",
                    "--require-distinct-failure-domain",
                    "--key-file", str(key_file),
                    "--profile", "multi-tier",
                ],
                0,
                "protect external multi-tier",
            )
        )
        protect_ms = int((time.monotonic() - t0) * 1000)
        require(prot["distinct_failure_domain_path"] is True, f"not distinct path: {prot}")
        require(prot["objects_oversized_skipped"] == 0, f"skipped oversized: {prot}")
        require(prot["tier1_medium_segments_created"] >= 1, f"missing tier1: {prot}")
        require(prot["tier2_large_segments_created"] >= 1, f"missing tier2: {prot}")
        require(prot["coding_amplification_per_mille"] < 1500, f"amp >= 1.5x: {prot}")
        require(prot["coding_beats_triple_replica"] is True, f"did not beat 3x: {prot}")

        run_fg(fg_bin, ["bundle", "export", str(storage), TENANT, REPOSITORY, str(before_bundle), "--trusted-local", "--object-format", alg], 0, "baseline bundle export")
        before_bytes = before_bundle.read_bytes()

        # Rotate key (epoch 1 -> retired, epoch 2 -> active)
        rot = json_doc(run_fg(fg_bin, ["repair", "rotate-key", str(key_file)], 0, "rotate-key"))
        require(rot["active_epoch"] == 2, f"expected active_epoch 2: {rot}")

        # Destroy ALL primary objects and manifests!
        wiped_objs = unlink_all_files(storage / "objects")
        wiped_manifests = unlink_all_files(storage / "manifests")
        require(wiped_objs >= 14 and wiped_manifests >= 2, f"unexpected wipe counts {wiped_objs}/{wiped_manifests}")

        # Stale head refusal + dry-run refusal
        stale_token = "alg:1:" + hashlib.sha256(b"stale-head-e2e").hexdigest()
        run_fg(
            fg_bin,
            [
                "repair", "run", *common, "--apply",
                "--expected-head", stale_token,
                "--repair-store", str(ext_store),
                "--key-file", str(key_file),
            ],
            2,
            "stale head refusal",
        )
        dry = json_doc(
            run_fg(
                fg_bin,
                ["repair", "run", *common, "--repair-store", str(ext_store), "--key-file", str(key_file)],
                3,
                "dry-run repair",
            )
        )
        require(dry["objects_repaired"] == 0 and dry["dry_run_repairable_targets"] >= 1, f"bad dry-run: {dry}")

        t1 = time.monotonic()
        rep = json_doc(
            run_fg(
                fg_bin,
                [
                    "repair", "run", *common, "--apply",
                    "--expected-head", prot["snapshot_token"],
                    "--repair-store", str(ext_store),
                    "--failure-domain", "az-secondary-e2e",
                    "--require-distinct-failure-domain",
                    "--key-file", str(key_file),
                    "--drop-source-symbols", "2",
                ],
                0,
                "cross-domain apply repair",
            )
        )
        repair_ms = int((time.monotonic() - t1) * 1000)
        require(rep["objects_repaired"] == prot["objects_protected"], f"incomplete repair: {rep}")
        require(rep["repairs_refused"] == 0, f"unexpected refusal: {rep}")
        require(rep["key_epochs_verified"] == [1], f"expected epoch 1 verified: {rep}")

        run_fg(fg_bin, ["fsck", *common], 0, "post-recovery fsck")
        run_fg(fg_bin, ["scrub", *common], 0, "post-recovery scrub")
        run_fg(fg_bin, ["bundle", "export", str(storage), TENANT, REPOSITORY, str(after_bundle), "--trusted-local", "--object-format", alg], 0, "post-recovery bundle export")
        after_bytes = after_bundle.read_bytes()
        require(after_bytes == before_bytes, "post-recovery bundle diverged from baseline")

        # Only the recovered export crosses into the file-only oracle.
        (oracle.work / "after.bundle").write_bytes(after_bytes)
        oracle.git("clone", "--branch", "main", "after.bundle", "cloned")
        oracle.git("fsck", "--strict", "--full", cwd="cloned")
        tip = oracle.git("rev-parse", "HEAD", cwd="cloned")
        require(tip == (git_src / "refs/heads/main").read_bytes(), "recovered clone tip differs")
        clone_dir = oracle.work / "cloned"
        require((clone_dir / "large_1m.bin").stat().st_size == 1024 * 1024, "cloned 1 MiB blob size mismatch")
        for name, expected in expected_blobs.items():
            data = (clone_dir / name).read_bytes()
            actual = hashlib.new(alg, f"blob {len(data)}\0".encode("ascii") + data).digest()
            require(actual == expected, f"recovered clone blob differs: {name}")

        # Revoke epoch 1 -> subsequent repair MUST refuse; erase epoch 1 -> purges secret
        run_fg(fg_bin, ["repair", "revoke-key", str(key_file), "--epoch", "1"], 0, "revoke epoch 1")
        unlink_all_files(storage / "objects")
        rev_rep = json_doc(
            run_fg(
                fg_bin,
                ["repair", "run", *common, "--apply", "--repair-store", str(ext_store), "--key-file", str(key_file)],
                3,
                "revoked epoch 1 repair refusal",
            )
        )
        require(rev_rep["repairs_refused"] >= 1 and rev_rep["objects_repaired"] == 0, f"revoked repair did not refuse: {rev_rep}")
        run_fg(fg_bin, ["repair", "erase-key", str(key_file), "--epoch", "1"], 0, "erase epoch 1")
        require("epoch 1 erased -" in key_file.read_text(encoding="utf-8"), "erased key still holds material")

        return {
            "format": alg,
            "objects_protected": prot["objects_protected"],
            "raw_bytes": prot["raw_object_bytes"],
            "symbol_bytes": prot["raptorq_symbol_bytes"],
            "persisted_bytes": prot["persisted_bundle_bytes"],
            "amp_per_mille": prot["coding_amplification_per_mille"],
            "protect_ms": protect_ms,
            "repair_ms": repair_ms,
            "bundle_sha256": hashlib.sha256(after_bytes).hexdigest(),
            "bundle_identical": True,
            "git_pin": oracle.pin,
            "git_clone_verified": True,
            "git_clone_blobs": len(expected_blobs),
            "revoked_refused": True,
            "erased_purged": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()
    rows = [run_format(args.fg, alg) for alg in ("sha1", "sha256")]
    Path(args.summary).write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
PYEOF

  fge_phase action
  fge_run_timeout 300 direct-campaign env PYTHONPATH="${REPOSITORY_ROOT}/scripts/e2e" \
    python3 "${driver}" --fg "${FG_BIN}" --summary "${summary}" || true
  fge_assert_exit 'FG-2ZAV1-E2E-002' 0 "${FGE_LAST_EXIT}" \
    'direct real-binary RaptorQ hardening campaign passed across SHA-1 and SHA-256'
  [[ "$FGE_LAST_EXIT" == 0 ]] || exit "$FGE_LAST_EXIT"

  fge_phase assert
  fge_assert_file 'FG-2ZAV1-E2E-003' "${summary}" 'structured NDJSON receipt file exists'
  fge_assert_ndjson 'FG-2ZAV1-E2E-004' "${summary}" 'receipt file is valid NDJSON'
  if [[ -f "${summary}" ]]; then
    fge_artifact "${summary}" raptorq-hardening-receipt
    local body
    body="$(<"${summary}")"
    fge_assert_contains 'FG-2ZAV1-E2E-005' "${body}" '"format": "sha1"' 'SHA-1 receipt recorded'
    fge_assert_contains 'FG-2ZAV1-E2E-006' "${body}" '"format": "sha256"' 'SHA-256 receipt recorded'
    fge_assert_contains 'FG-2ZAV1-E2E-007' "${body}" '"bundle_identical": true' 'post-recovery bundle parity verified'
    fge_assert_contains 'FG-2ZAV1-E2E-008' "${body}" '"revoked_refused": true' 'revoked key epoch refusal verified'
    fge_assert_contains 'FG-2ZAV1-E2E-009' "${body}" '"erased_purged": true' 'erased key material purge verified'
    fge_assert_not_contains 'FG-2ZAV1-E2E-010' "${body}" '/tmp/' 'receipt redacts temporary paths'
    fge_assert_not_contains 'FG-2ZAV1-E2E-011' "${body}" '/data/' 'receipt redacts host storage paths'
    fge_assert_cmd 'FG-2ZAV1-E2E-012' 'sandboxed Git cloned both recovered tips and all twelve fixture blobs' \
      python3 -I -c 'import json, sys
rows = [json.loads(line) for line in open(sys.argv[1])]
assert sorted(r["format"] for r in rows) == ["sha1", "sha256"]
assert all(r["git_pin"] == "git-2.54.0" and r["git_clone_verified"] and r["git_clone_blobs"] == 12 for r in rows)' "${summary}"
  fi
  fge_phase teardown
}

run_offloaded_cargo_mode() {
  local cli_exit=0
  local node_exit=0
  local cli_out=''
  local node_out=''
  local receipt_path="${FGE_ARTIFACT_DIR}/raptorq-hardening-receipt.ndjson"
  local receipt_body=''
  local receipt_lines=0

  fge_phase setup
  fge_assert_file 'FG-2ZAV1-E2E-001' \
    "${REPOSITORY_ROOT}/crates/fgit-node/src/storage_maintenance/raptorq_repair/keyring.rs" \
    'secret KeyLifecycle keyring implementation is checked in'
  fge_assert_file 'FG-2ZAV1-E2E-002' \
    "${REPOSITORY_ROOT}/crates/fgit-cli/tests/raptorq_hardening_cli.rs" \
    'real-binary CLI hardening integration test is checked in'
  fge_assert_file 'FG-2ZAV1-E2E-003' \
    "${REPOSITORY_ROOT}/crates/fgit-node/tests/storage_maintenance.rs" \
    'node storage maintenance hardening suite is checked in'

  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$(fge_tempdir raptorq-hardening-target)"
    export CARGO_TARGET_DIR
  fi

  fge_phase action
  # 1. Offloaded real-binary CLI test executing the compiled `fg` binary end-to-end.
  fge_capture 'cli-raptorq-hardening' \
    cargo test --locked -p fgit-cli --test raptorq_hardening_cli -- --nocapture \
    || cli_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" cli-raptorq-hardening-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" cli-raptorq-hardening-stderr
  fi
  cli_out="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"
  fge_assert_exit 'FG-2ZAV1-E2E-010' 0 "${cli_exit}" \
    'fgit-cli real-binary raptorq_hardening_cli passed across SHA-1 and SHA-256'
  fge_assert_contains 'FG-2ZAV1-E2E-011' "${cli_out}" 'test result: ok. 1 passed; 0 failed' \
    'raptorq_hardening_cli executed 1 real-binary campaign test with zero failures'

  # 2. Offloaded node hardening suite (forgery, lifecycle, cross-domain, <1.5x mixed corpus, 4097 pagination).
  fge_capture 'node-raptorq-hardening' \
    cargo test --locked -p fgit-node --test storage_maintenance raptorq_ -- --nocapture \
    || node_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" node-raptorq-hardening-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" node-raptorq-hardening-stderr
  fi
  node_out="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"
  fge_assert_exit 'FG-2ZAV1-E2E-020' 0 "${node_exit}" \
    'fgit-node storage_maintenance raptorq_ hardening suite passed'
  fge_assert_contains 'FG-2ZAV1-E2E-021' "${node_out}" 'raptorq_public_id_forged_symbol_rejected_before_decode_and_valid_epoch_twin_repairs ... ok' \
    'public-ID forgery refusal and valid twin passed'
  fge_assert_contains 'FG-2ZAV1-E2E-022' "${node_out}" 'raptorq_key_lifecycle_rotation_verifies_historical_and_new_epochs_while_revoked_and_unknown_refuse ... ok' \
    'key rotation, retirement, revocation, erasure, and foreign-key refusal passed'
  fge_assert_contains 'FG-2ZAV1-E2E-023' "${node_out}" 'raptorq_external_failure_domain_survives_full_primary_object_and_manifest_loss_sha1_and_sha256 ... ok' \
    'full primary object + manifest destruction cross-domain recovery passed (SHA-1 & SHA-256)'
  fge_assert_contains 'FG-2ZAV1-E2E-024' "${node_out}" 'raptorq_multi_tier_mixed_corpus_achieves_under_1500_per_mille_and_deterministic_4097_pagination ... ok' \
    'mixed 100B-2MiB <1.5x amplification and 4097 sorted external pagination passed'
  fge_assert_contains 'FG-2ZAV1-E2E-025' "${node_out}" "${AMP_BENCH_PREFIX}" \
    'mixed-corpus amplification measurement emitted'

  fge_phase assert
  printf '%s\n' "${cli_out}" | sed -n "s/.*${CLI_RECEIPT_PREFIX}//p" | tr -d '\r' > "${receipt_path}"
  fge_assert_file 'FG-2ZAV1-E2E-030' "${receipt_path}" 'structured CLI hardening NDJSON receipt extracted'
  fge_assert_ndjson 'FG-2ZAV1-E2E-031' "${receipt_path}" 'CLI hardening receipt is valid NDJSON'
  if [[ -f "${receipt_path}" ]]; then
    fge_artifact "${receipt_path}" raptorq-hardening-receipt
    receipt_body="$(<"${receipt_path}")"
    receipt_lines="$(wc -l < "${receipt_path}" | tr -d ' ')"
    fge_assert_eq 'FG-2ZAV1-E2E-032' '2' "${receipt_lines}" \
      'two structured CLI hardening receipts emitted (SHA-1 and SHA-256)'
    fge_assert_contains 'FG-2ZAV1-E2E-033' "${receipt_body}" '"format":"sha1"' 'SHA-1 receipt present'
    fge_assert_contains 'FG-2ZAV1-E2E-034' "${receipt_body}" '"format":"sha256"' 'SHA-256 receipt present'
    fge_assert_contains 'FG-2ZAV1-E2E-035' "${receipt_body}" '"bundle_identical":true' 'post-recovery bundle parity present'
    fge_assert_contains 'FG-2ZAV1-E2E-036' "${receipt_body}" '"revoked_refused":true' 'revoked epoch refusal present'
    fge_assert_contains 'FG-2ZAV1-E2E-037' "${receipt_body}" '"erased_purged":true' 'erased key material purge present'
    fge_assert_not_contains 'FG-2ZAV1-E2E-038' "${receipt_body}" '/tmp/' 'receipt redacts temporary paths'
    fge_assert_not_contains 'FG-2ZAV1-E2E-039' "${receipt_body}" '/data/' 'receipt redacts host storage paths'
  fi
  fge_phase teardown
}

fge_init fg-2zav1-raptorq-hardening
if [[ -n "${FG_BIN:-}" ]]; then
  fge_kind e2e-binary
  fge_context evidence_class e2e_binary_raptorq_hardening
else
  fge_kind cargo-test-wrapper
  fge_context evidence_class offloaded_real_binary_and_node_raptorq_hardening
fi
fge_context bead frankengit-fg077-raptorq-permeation-2zav.1
fge_context crates 'fgit-object-fabric,fgit-raptorq,fgit-repair,fgit-node,fgit-cli'
fge_context non_claim 'Covers single-node + external local failure-domain directory custody (distinct path and st_dev check) with DUR-016 + multi-tier DUR-002 (<=4 MiB segments) and secret KeyLifecycle HMAC keying; remote cloud object-store custody and multi-region replication stay outside this suite.'

if [[ -n "${FG_BIN:-}" ]]; then
  run_direct_binary_mode
else
  run_offloaded_cargo_mode
fi
