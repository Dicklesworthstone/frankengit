#!/usr/bin/env bash
# frankengit-fg077-raptorq-permeation-2zav.1:
# Hardened production RaptorQ failure-domain repair custody verification:
#   1. Separate failure-domain and independent-device custody (--repair-store,
#      --require-distinct-failure-domain, --require-distinct-device), refusing
#      in-tree, nested, and same-device placement, and recovering from full
#      primary objects/+manifests/ destruction across distinct filesystems.
#   2. Secret fgit-crypto KeyLifecycle HMAC keying (keygen/rotate-key/revoke-key/
#      erase-key, 0600 custody), missing-key (key-loss) refusal, foreign-key
#      refusal, tampered on-disk .rq bundle refusal, backup-key recovery,
#      retired-epoch verification, and revoked/erased refusal.
#   3. Multi-tier DUR-002 + DUR-016 segment classes (<=8 KiB micro, <=68 KiB
#      medium, <=4.125 MiB striped large) achieving <1.5x coding amplification
#      on mixed corpora across SHA-1 and SHA-256.
#   4. Post-recovery fg fsck, fg scrub, byte-identical fg bundle export, and
#      sandboxed pinned Git 2.54.0 clone + git fsck --strict --full parity.
#
# Real-binary e2e-binary suite: requires prebuilt FG_BIN (fails closed if unset).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init fg-2zav1-raptorq-hardening
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg077-raptorq-permeation-2zav.1
fge_context evidence_class e2e_binary_raptorq_failure_domain_hardening
fge_context crates 'fgit-object-fabric,fgit-raptorq,fgit-repair,fgit-node,fgit-cli'
fge_context non_claim 'Covers single-node + independent local filesystem failure-domain custody (distinct path and st_dev enforcement), key-loss/foreign-key/tampered-symbol refusals, backup-key recovery, DUR-016 + multi-tier DUR-002 (<=4.125 MiB segments), and pinned Git clone parity; remote cloud object-store custody and multi-region replication stay outside this suite.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
is_regular_executable() {
  test -f "$1" && test -x "$1"
}
fge_assert_cmd 'FG-2ZAV1-E2E-001' 'FG_BIN names a prebuilt regular executable fg binary' \
  is_regular_executable "${FG_BIN}"
if [[ ! -f "${FG_BIN}" || ! -x "${FG_BIN}" ]]; then
  fge_die 'FG_BIN must name a prebuilt regular executable fg binary'
fi
fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"

work="$(fge_tempdir raptorq-hardening-e2e)"
summary="$(fge_artifact_path "evidence/raptorq-hardening-summary.ndjson")"
mkdir -p "$(dirname "${summary}")"
driver="${work}/driver.py"

cat >"${driver}" <<'PYEOF'
#!/usr/bin/env python3
"""Direct real-binary failure-domain E2E driver for frankengit-fg077-raptorq-permeation-2zav.1."""

import argparse
import hashlib
import json
import os
import shutil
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


def run_fg(
    fg_bin: str,
    args: list[str],
    expected_code: int | tuple[int, ...],
    label: str,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [fg_bin, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    allowed = (expected_code,) if isinstance(expected_code, int) else expected_code
    if proc.returncode not in allowed:
        raise RuntimeError(
            f"{label}: expected exit {allowed}, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def json_doc(proc: subprocess.CompletedProcess) -> dict:
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    require(len(lines) >= 1, f"expected JSON line, got empty stdout; stderr={proc.stderr}")
    return json.loads(lines[-1])


def pick_independent_device_base(primary_dir: Path) -> Path:
    primary_dev = os.stat(primary_dir).st_dev
    candidates: list[str] = []
    override = os.environ.get("FG_RAPTORQ_SECONDARY_MOUNT", "").strip()
    if override:
        candidates.append(override)
    candidates.extend(["/dev/shm", "/run/shm", "/data/ssd/tmp", "/var/tmp", "/tmp"])
    seen: set[str] = set()
    for raw in candidates:
        if raw in seen:
            continue
        seen.add(raw)
        cand = Path(raw)
        if not cand.is_dir() or not os.access(cand, os.W_OK | os.X_OK):
            continue
        try:
            if os.stat(cand).st_dev != primary_dev:
                return cand
        except OSError:
            continue
    raise RuntimeError(
        f"no independent writable filesystem mount found (primary st_dev={primary_dev}); "
        "set FG_RAPTORQ_SECONDARY_MOUNT to a writable directory on a distinct device"
    )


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


def count_files(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(1 for p in root.rglob("*") if p.is_file())


def unlink_all_files(root: Path) -> int:
    count = 0
    if not root.exists():
        return 0
    for p in sorted(root.rglob("*")):
        if p.is_file():
            os.unlink(p)
            count += 1
    return count


def tamper_all_rq_bundles(store_dir: Path) -> int:
    mutated = 0
    for path in sorted(store_dir.rglob("*.rq")):
        if not path.is_file():
            continue
        raw = bytearray(path.read_bytes())
        require(len(raw) >= 32, f"unexpectedly small .rq bundle: {path} ({len(raw)} bytes)")
        # Flip bytes in both header/body and tail so MAC/frame verification must fail.
        raw[-1] ^= 0xFF
        raw[len(raw) // 2] ^= 0xA5
        path.write_bytes(bytes(raw))
        mutated += 1
    require(mutated >= 1, f"expected at least one .rq bundle under {store_dir}")
    return mutated


def run_format(fg_bin: str, alg: str) -> dict:
    oracle = GitOracle(f"raptorq-{alg}")
    with tempfile.TemporaryDirectory(prefix=f"fg-2zav1-{alg}-") as td:
        root = Path(td)
        git_src = root / "src.git"
        storage = root / "primary"
        same_dev_store = root / "same-device-domain"
        key_file = root / "operator.key"
        key_backup = root / "operator.key.bak"
        foreign_key = root / "foreign.key"
        before_bundle = root / "before.bundle"
        after_bundle = root / "after.bundle"

        secondary_mount = pick_independent_device_base(root)
        secondary_tmp = Path(tempfile.mkdtemp(prefix=f"fg-2zav1-dev-{alg}-", dir=str(secondary_mount)))
        try:
            ext_store = secondary_tmp / "secondary-domain"
            corrupt_store = secondary_tmp / "corrupt-domain"

            expected_blobs = build_mixed_git_repo(git_src, alg)
            run_fg(fg_bin, ["init", str(storage), TENANT, REPOSITORY, alg], 0, "fg init")
            run_fg(
                fg_bin,
                ["import", str(storage), TENANT, REPOSITORY, ACTOR, "2zav1-seed", str(git_src)],
                0,
                "fg import",
            )

            # 1) Keygen + 0600 mode + overwrite refusal + foreign key for wrong-key control
            kg = json_doc(run_fg(fg_bin, ["repair", "keygen", str(key_file)], 0, "keygen"))
            require(kg["active_epoch"] == 1, f"expected active_epoch 1: {kg}")
            require(stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600, "key file must be 0600")
            run_fg(fg_bin, ["repair", "keygen", str(key_file)], 2, "keygen overwrite refusal")
            run_fg(fg_bin, ["repair", "keygen", str(foreign_key)], 0, "foreign keygen")

            common = [str(storage), TENANT, REPOSITORY, "--trusted-local", "--object-format", alg]

            # 2) Distinct failure-domain path AND distinct device refusal controls
            # The reason is checked too: exit 2 alone also fits a command that refuses everything.
            in_tree = run_fg(
                fg_bin,
                ["repair", "protect", *common, "--require-distinct-failure-domain", "--key-file", str(key_file)],
                2,
                "refuse in-tree store",
            )
            require("explicit external repair_store" in in_tree.stderr, in_tree.stderr)
            nested = run_fg(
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
            require("overlaps primary storage_root" in nested.stderr, nested.stderr)
            same_device = run_fg(
                fg_bin,
                [
                    "repair", "protect", *common,
                    "--repair-store", str(same_dev_store),
                    "--require-distinct-failure-domain",
                    "--require-distinct-device",
                    "--key-file", str(key_file),
                ],
                2,
                "refuse same-device store under --require-distinct-device",
            )
            require("same filesystem device" in same_device.stderr, same_device.stderr)

            # 3) Permitted independent-device protect across distinct st_dev
            t0 = time.monotonic()
            prot = json_doc(
                run_fg(
                    fg_bin,
                    [
                        "repair", "protect", *common,
                        "--repair-store", str(ext_store),
                        "--failure-domain", "az-independent-device-e2e",
                        "--require-distinct-failure-domain",
                        "--require-distinct-device",
                        "--key-file", str(key_file),
                        "--profile", "multi-tier",
                    ],
                    0,
                    "protect external independent-device multi-tier",
                )
            )
            protect_ms = int((time.monotonic() - t0) * 1000)
            require(prot["distinct_failure_domain_path"] is True, f"not distinct path: {prot}")
            require(prot["distinct_failure_domain_device"] is True, f"not distinct device: {prot}")
            require(prot["same_device_warning"] is False, f"unexpected same_device_warning: {prot}")
            require(prot["objects_oversized_skipped"] == 0, f"skipped oversized: {prot}")
            require(prot["tier1_medium_segments_created"] >= 1, f"missing tier1: {prot}")
            require(prot["tier2_large_segments_created"] >= 1, f"missing tier2: {prot}")
            require(prot["coding_amplification_per_mille"] < 1500, f"amp >= 1.5x: {prot}")
            require(prot["coding_beats_triple_replica"] is True, f"did not beat 3x: {prot}")

            run_fg(
                fg_bin,
                ["bundle", "export", str(storage), TENANT, REPOSITORY, str(before_bundle), "--trusted-local", "--object-format", alg],
                0,
                "baseline bundle export",
            )
            before_bytes = before_bundle.read_bytes()

            # 4) Rotate key (epoch 1 -> retired, epoch 2 -> active) and save operator key backup
            rot = json_doc(run_fg(fg_bin, ["repair", "rotate-key", str(key_file)], 0, "rotate-key"))
            require(rot["active_epoch"] == 2, f"expected active_epoch 2: {rot}")
            shutil.copy2(key_file, key_backup)
            os.chmod(key_backup, 0o600)

            # 5) Destroy ALL primary objects and manifests!
            wiped_objs = unlink_all_files(storage / "objects")
            wiped_manifests = unlink_all_files(storage / "manifests")
            require(wiped_objs >= 14 and wiped_manifests >= 2, f"unexpected wipe counts {wiped_objs}/{wiped_manifests}")
            require(count_files(storage / "objects") == 0, "primary objects must be empty after wipe")

            # 6) Key-loss (missing key file) refusal: fails closed, zero objects written
            os.unlink(key_file)
            run_fg(
                fg_bin,
                [
                    "repair", "run", *common, "--apply",
                    "--repair-store", str(ext_store),
                    "--require-distinct-failure-domain",
                    "--require-distinct-device",
                    "--key-file", str(key_file),
                ],
                2,
                "missing key file (key loss) refusal",
            )
            require(count_files(storage / "objects") == 0, "key-loss refusal must not mutate primary objects")

            # 7) Foreign/wrong key refusal: fails closed, zero objects repaired
            wrong_proc = run_fg(
                fg_bin,
                [
                    "repair", "run", *common, "--apply",
                    "--repair-store", str(ext_store),
                    "--require-distinct-failure-domain",
                    "--require-distinct-device",
                    "--key-file", str(foreign_key),
                ],
                (2, 3),
                "foreign key refusal",
            )
            if wrong_proc.returncode == 3:
                wrong_doc = json_doc(wrong_proc)
                require(
                    wrong_doc["objects_repaired"] == 0 and wrong_doc["repairs_refused"] >= 1,
                    f"foreign key did not refuse all targets: {wrong_doc}",
                )
            require(count_files(storage / "objects") == 0, "foreign key refusal must not write primary objects")

            # 8) Restore operator backup key after key loss, then verify tampered on-disk .rq refusal
            shutil.copy2(key_backup, key_file)
            os.chmod(key_file, 0o600)

            shutil.copytree(ext_store, corrupt_store)
            tampered_bundles = tamper_all_rq_bundles(corrupt_store)
            tamper_proc = run_fg(
                fg_bin,
                [
                    "repair", "run", *common, "--apply",
                    "--repair-store", str(corrupt_store),
                    "--require-distinct-failure-domain",
                    "--require-distinct-device",
                    "--key-file", str(key_file),
                ],
                (2, 3),
                "tampered on-disk .rq bundle refusal",
            )
            if tamper_proc.returncode == 3:
                tamper_doc = json_doc(tamper_proc)
                require(
                    tamper_doc["objects_repaired"] == 0 and tamper_doc["repairs_refused"] >= 1,
                    f"tampered .rq bundle did not refuse: {tamper_doc}",
                )
            require(count_files(storage / "objects") == 0, "tampered .rq refusal must not write forged primary objects")

            # 9) Stale head refusal + dry-run refusal
            stale_token = "alg:1:" + hashlib.sha256(b"stale-head-e2e").hexdigest()
            run_fg(
                fg_bin,
                [
                    "repair", "run", *common, "--apply",
                    "--expected-head", stale_token,
                    "--repair-store", str(ext_store),
                    "--require-distinct-failure-domain",
                    "--require-distinct-device",
                    "--key-file", str(key_file),
                ],
                2,
                "stale head refusal",
            )
            dry = json_doc(
                run_fg(
                    fg_bin,
                    [
                        "repair", "run", *common,
                        "--repair-store", str(ext_store),
                        "--require-distinct-failure-domain",
                        "--require-distinct-device",
                        "--key-file", str(key_file),
                    ],
                    3,
                    "dry-run repair",
                )
            )
            require(dry["objects_repaired"] == 0 and dry["dry_run_repairable_targets"] >= 1, f"bad dry-run: {dry}")

            # 10) Cross-device recovery from backup key + intact external store (with 2 dropped source symbols)
            t1 = time.monotonic()
            rep = json_doc(
                run_fg(
                    fg_bin,
                    [
                        "repair", "run", *common, "--apply",
                        "--expected-head", prot["snapshot_token"],
                        "--repair-store", str(ext_store),
                        "--failure-domain", "az-independent-device-e2e",
                        "--require-distinct-failure-domain",
                        "--require-distinct-device",
                        "--key-file", str(key_file),
                        "--drop-source-symbols", "2",
                    ],
                    0,
                    "cross-device apply repair after key-backup recovery",
                )
            )
            repair_ms = int((time.monotonic() - t1) * 1000)
            require(rep["distinct_failure_domain_path"] is True, f"repair not distinct path: {rep}")
            require(rep["distinct_failure_domain_device"] is True, f"repair not distinct device: {rep}")
            require(rep["same_device_warning"] is False, f"repair same_device_warning: {rep}")
            require(rep["objects_repaired"] == prot["objects_protected"], f"incomplete repair: {rep}")
            require(rep["repairs_refused"] == 0, f"unexpected refusal: {rep}")
            require(rep["key_epochs_verified"] == [1], f"expected epoch 1 verified: {rep}")

            run_fg(fg_bin, ["fsck", *common], 0, "post-recovery fsck")
            run_fg(fg_bin, ["scrub", *common], 0, "post-recovery scrub")
            run_fg(
                fg_bin,
                ["bundle", "export", str(storage), TENANT, REPOSITORY, str(after_bundle), "--trusted-local", "--object-format", alg],
                0,
                "post-recovery bundle export",
            )
            after_bytes = after_bundle.read_bytes()
            require(after_bytes == before_bytes, "post-recovery bundle diverged from baseline")

            # 11) Sandboxed pinned Git oracle clone + fsck --strict --full + blob verification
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

            # 12) Revoke epoch 1 -> subsequent repair MUST refuse; erase epoch 1 -> purges secret
            run_fg(fg_bin, ["repair", "revoke-key", str(key_file), "--epoch", "1"], 0, "revoke epoch 1")
            unlink_all_files(storage / "objects")
            rev_rep = json_doc(
                run_fg(
                    fg_bin,
                    [
                        "repair", "run", *common, "--apply",
                        "--repair-store", str(ext_store),
                        "--require-distinct-failure-domain",
                        "--require-distinct-device",
                        "--key-file", str(key_file),
                    ],
                    3,
                    "revoked epoch 1 repair refusal",
                )
            )
            require(
                rev_rep["repairs_refused"] >= 1 and rev_rep["objects_repaired"] == 0,
                f"revoked repair did not refuse: {rev_rep}",
            )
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
                "same_device_refused": True,
                "distinct_device_verified": True,
                "key_loss_refused": True,
                "foreign_key_refused": True,
                "tampered_bundles_refused": tampered_bundles,
                "backup_key_recovered": True,
                "bundle_sha256": hashlib.sha256(after_bytes).hexdigest(),
                "bundle_identical": True,
                "git_pin": oracle.pin,
                "git_clone_verified": True,
                "git_clone_blobs": len(expected_blobs),
                "revoked_refused": True,
                "erased_purged": True,
            }
        finally:
            shutil.rmtree(secondary_tmp, ignore_errors=True)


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
  'direct real-binary RaptorQ failure-domain hardening campaign passed across SHA-1 and SHA-256'
[[ "$FGE_LAST_EXIT" == 0 ]] || exit "$FGE_LAST_EXIT"

fge_phase assert
fge_assert_file 'FG-2ZAV1-E2E-003' "${summary}" 'structured NDJSON receipt file exists'
fge_assert_ndjson 'FG-2ZAV1-E2E-004' "${summary}" 'receipt file is valid NDJSON'
if [[ -f "${summary}" ]]; then
  fge_artifact "${summary}" raptorq-hardening-receipt
  body="$(<"${summary}")"
  fge_assert_contains 'FG-2ZAV1-E2E-005' "${body}" '"format": "sha1"' 'SHA-1 receipt recorded'
  fge_assert_contains 'FG-2ZAV1-E2E-006' "${body}" '"format": "sha256"' 'SHA-256 receipt recorded'
  fge_assert_contains 'FG-2ZAV1-E2E-007' "${body}" '"bundle_identical": true' 'post-recovery bundle parity verified'
  fge_assert_contains 'FG-2ZAV1-E2E-008' "${body}" '"revoked_refused": true' 'revoked key epoch refusal verified'
  fge_assert_contains 'FG-2ZAV1-E2E-009' "${body}" '"erased_purged": true' 'erased key material purge verified'
  fge_assert_not_contains 'FG-2ZAV1-E2E-010' "${body}" '/tmp/' 'receipt redacts temporary paths'
  fge_assert_not_contains 'FG-2ZAV1-E2E-011' "${body}" '/data/' 'receipt redacts host storage paths'
  fge_assert_not_contains 'FG-2ZAV1-E2E-012' "${body}" '/dev/shm/' 'receipt redacts secondary mount paths'
  fge_assert_cmd 'FG-2ZAV1-E2E-013' \
    'both formats verified independent devices, key-loss/foreign-key/tamper refusals, backup-key recovery, and pinned Git clone parity' \
    python3 -I -c 'import json, sys
rows = [json.loads(line) for line in open(sys.argv[1])]
assert sorted(r["format"] for r in rows) == ["sha1", "sha256"]
assert all(
    r["same_device_refused"]
    and r["distinct_device_verified"]
    and r["key_loss_refused"]
    and r["foreign_key_refused"]
    and r["tampered_bundles_refused"] >= 1
    and r["backup_key_recovered"]
    and r["bundle_identical"]
    and r["git_pin"] == "git-2.54.0"
    and r["git_clone_verified"]
    and r["git_clone_blobs"] == 12
    for r in rows
)' "${summary}"
fi
fge_phase teardown
