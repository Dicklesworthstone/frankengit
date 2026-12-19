#!/usr/bin/env bash
# e2e: real `fg` binary root-last compaction, compacted-segment read-path
# switching, loose-object reclamation, multi-tier (>8 KiB up to 4 MiB) segment
# profiles, cold-reopen stock `git clone` parity, and anti-rollback fail-closed
# refusal across SHA-1 and SHA-256 persisted nodes.
# Bead: frankengit-root-doctrine-x2mv.4.87. Not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init compaction-e2e
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.87
fge_context evidence_class e2e_binary_root_last_compaction
fge_context non_claim 'Drives the real fg CLI and stock git over persisted SHA-1 and SHA-256 local nodes for ADR-0004 multi-tier conservative interim compaction profiles (Tier-1 <=64 KiB microsegments, Tier-2 <=4 MiB medium segments, >4 MiB DocumentedDrop loose retention); delta-compressed physical packs remain separate under frankengit-epic-zy8q.51.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd COMPACT-E2E-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_assert_cmd COMPACT-E2E-002 'stock git is available for clone parity' command -v git

fge_phase action
WORK="$(fge_tempdir compaction-e2e)"
SUMMARY="$WORK/summary.json"
DRIVER="$WORK/driver.py"

cat >"$DRIVER" <<'PYEOF'
#!/usr/bin/env python3
"""Real-binary E2E driver for frankengit-root-doctrine-x2mv.4.87."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TENANT = "11" * 16
REPOSITORY = "22" * 16
PRINCIPAL = "33" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_cmd(cmd: list[str], *, cwd: Path | None = None, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    merged_env["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def json_doc(proc: subprocess.CompletedProcess) -> dict:
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    require(len(lines) >= 1, f"expected JSON stdout, got empty output; stderr={proc.stderr}")
    return json.loads(lines[-1])


def count_loose_objects(node_dir: Path) -> tuple[int, int]:
    objects_root = node_dir / "objects"
    if not objects_root.is_dir():
        return (0, 0)
    count = 0
    total = 0
    for p in objects_root.rglob("*"):
        if p.is_file() and not p.name.endswith(".tmp"):
            count += 1
            total += p.stat().st_size
    return (count, total)


def count_compacted_segments(node_dir: Path) -> tuple[int, int]:
    compacted_root = node_dir / "compacted"
    if not compacted_root.is_dir():
        return (0, 0)
    count = 0
    total = 0
    for p in compacted_root.rglob("*.seg"):
        if p.is_file():
            count += 1
            total += p.stat().st_size
    return (count, total)


def find_compacted_file(node_dir: Path, filename: str) -> Path | None:
    compacted_root = node_dir / "compacted"
    if not compacted_root.is_dir():
        return None
    matches = sorted(p for p in compacted_root.glob(f"*/{filename}") if p.is_file())
    return matches[0] if len(matches) == 1 else None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_mixed_corpus_bare_repo(work_dir: Path, bare_dir: Path, algorithm: str) -> dict:
    run_cmd(["git", "init", f"--object-format={algorithm}", "-b", "main", str(work_dir)])
    run_cmd(["git", "config", "user.name", "Compaction E2E"], cwd=work_dir)
    run_cmd(["git", "config", "user.email", "compaction-e2e@example.invalid"], cwd=work_dir)

    file_hashes: dict[str, str] = {}
    # 12 small Tier-1 blobs (100 B .. 48 KiB)
    for i, size in enumerate([100, 512, 1024, 2048, 4096, 8192, 12288, 16384, 24576, 32768, 40960, 49152]):
        name = f"tier1-{i:02d}-{size}.bin"
        payload = bytes(((j * (13 + i) + i * 7) % 251) for j in range(size))
        p = work_dir / name
        p.write_bytes(payload)
        file_hashes[name] = hashlib.sha256(payload).hexdigest()

    # 3 medium Tier-2 blobs (128 KiB, 1 MiB, 3 MiB)
    for name, size, mult in [
        ("tier2-128k.bin", 128 * 1024, 19),
        ("tier2-1m.bin", 1024 * 1024, 29),
        ("tier2-3m.bin", 3 * 1024 * 1024, 37),
    ]:
        # Fast deterministic non-repeating pattern via repeating 4096-byte prime blocks
        block = bytes(((j * mult + 11) % 251) for j in range(4096))
        payload = bytearray()
        for blk in range(size // 4096):
            shift = (blk * 7) % 4096
            payload.extend(block[shift:])
            payload.extend(block[:shift])
        p = work_dir / name
        p.write_bytes(bytes(payload))
        file_hashes[name] = hashlib.sha256(payload).hexdigest()

    # 1 oversized >4 MiB blob (4 MiB + 16 KiB) -> DocumentedDrop loose retention
    oversized_size = 4 * 1024 * 1024 + 16 * 1024
    over_block = bytes(((j * 43 + 5) % 251) for j in range(4096))
    over_payload = over_block * (oversized_size // 4096)
    p_over = work_dir / "oversized-over4m.bin"
    p_over.write_bytes(over_payload)
    file_hashes["oversized-over4m.bin"] = hashlib.sha256(over_payload).hexdigest()

    env = {
        "GIT_AUTHOR_DATE": "1700000100 +0000",
        "GIT_COMMITTER_DATE": "1700000100 +0000",
    }
    run_cmd(["git", "add", "."], cwd=work_dir, env=env)
    run_cmd(["git", "commit", "-m", "Mixed-size compaction E2E corpus"], cwd=work_dir, env=env)
    head_oid = run_cmd(["git", "rev-parse", "HEAD"], cwd=work_dir).stdout.strip()

    # Bare mirror with loose objects for `fg import`
    run_cmd(["git", "init", "--bare", f"--object-format={algorithm}", str(bare_dir)])
    run_cmd(["git", "push", str(bare_dir), "refs/heads/main:refs/heads/main"], cwd=work_dir)
    # Unpack into loose objects so `fg import` reads a clean bare loose store
    pack_dir = bare_dir / "objects" / "pack"
    if pack_dir.is_dir():
        for pack in list(pack_dir.glob("*.pack")):
            idx = pack.with_suffix(".idx")
            pack_bytes = pack.read_bytes()
            pack.unlink()
            if idx.exists():
                idx.unlink()
            proc = subprocess.run(
                ["git", "unpack-objects"],
                cwd=str(bare_dir),
                input=pack_bytes,
                capture_output=True,
                check=False,
            )
            require(proc.returncode == 0, f"git unpack-objects failed: {proc.stderr.decode(errors='replace')}")
    return {"head_oid": head_oid, "file_hashes": file_hashes}


def clone_via_live_serve_http(fg: str, node_dir: Path, work_root: Path, expected_head_oid: str, expected_hashes: dict) -> bool:
    work_root.mkdir(parents=True, exist_ok=True)
    token = "a" * 64
    token_file = work_root / "clone.token"
    token_file.write_text(token + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    out_path = work_root / "serve.out"
    err_path = work_root / "serve.err"
    args = [
        fg,
        "serve-http",
        str(node_dir),
        TENANT,
        REPOSITORY,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        str(token_file),
        "--principal",
        PRINCIPAL,
        "--idle-timeout-secs",
        "2",
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
        "--max-sessions",
        "32",
        "--max-in-flight",
        "4",
    ]
    with out_path.open("w", encoding="utf-8") as out_f, err_path.open("w", encoding="utf-8") as err_f:
        proc = subprocess.Popen(args, stdout=out_f, stderr=err_f)
        try:
            deadline = time.monotonic() + 30.0
            ready = None
            while time.monotonic() < deadline:
                for ln in out_path.read_text(encoding="utf-8").splitlines():
                    try:
                        rec = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if rec.get("type") == "smart_http_listening":
                        ready = rec
                        break
                if ready is not None:
                    break
                require(
                    proc.poll() is None,
                    f"fg serve-http exited early: {err_path.read_text(encoding='utf-8')[-2000:]}",
                )
                time.sleep(0.05)
            require(ready is not None, "fg serve-http did not become ready within 30s")
            url = ready["url"]

            clone_dir = work_root / "cloned"
            run_cmd(
                [
                    "git",
                    "-c",
                    f"http.extraHeader=Authorization: Bearer {token}",
                    "clone",
                    url,
                    str(clone_dir),
                ]
            )
            cloned_head = run_cmd(["git", "rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            require(
                cloned_head == expected_head_oid,
                f"cloned HEAD {cloned_head} != expected {expected_head_oid}",
            )
            for rel, expected_sha in expected_hashes.items():
                actual_sha = sha256_file(clone_dir / rel)
                require(actual_sha == expected_sha, f"cloned file {rel} sha256 mismatch")

            # Wait for clean idle drain (zero SIGKILL orphans).
            proc.wait(timeout=30)
            require(
                proc.returncode == 0,
                f"fg serve-http exited {proc.returncode}: {err_path.read_text(encoding='utf-8')[-2000:]}",
            )
            records = [json.loads(ln) for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            drained = [r for r in records if r.get("type") == "smart_http_drained"]
            require(len(drained) == 1, "serve-http did not emit smart_http_drained receipt")
            return True
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def run_format(fg: str, algorithm: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"fg-compact-e2e-{algorithm}-") as tmp:
        root = Path(tmp)
        src_work = root / "src-work"
        src_bare = root / "src.git"
        node = root / "node"

        corpus = build_mixed_corpus_bare_repo(src_work, src_bare, algorithm)
        run_cmd([fg, "init", str(node), TENANT, REPOSITORY, algorithm])
        run_cmd([fg, "import", str(node), TENANT, REPOSITORY, PRINCIPAL, "compact-e2e-seed", str(src_bare)])

        common = [str(node), TENANT, REPOSITORY, "--trusted-local", "--object-format", algorithm]

        # Baseline loose metrics & baseline bundle export
        loose_count_before, loose_bytes_before = count_loose_objects(node)
        before_bundle = root / "before.bundle"
        json_doc(run_cmd([fg, "bundle", "export", str(node), TENANT, REPOSITORY, str(before_bundle), "--trusted-local", "--object-format", algorithm]))
        bundle_sha_before = sha256_file(before_bundle)

        # 1. Dry-run compaction verifies multi-tier packing (Tier 1 + Tier 2) and DocumentedDrop
        dry = json_doc(run_cmd([fg, "compact", *common]))
        require(dry["schema"] == "frankengit.cli.compact.v1", f"unexpected compact schema: {dry}")
        require(dry["apply"] is False and dry["published"] is False and dry["durable"] is False, "dry-run must not publish")
        require(dry["logical_equivalence_verified"] is True, "dry-run equivalence must verify")
        require(dry["tier1_segments"] >= 1, f"expected >=1 Tier-1 microsegment: {dry}")
        require(dry["tier2_segments"] >= 1, f"expected >=1 Tier-2 medium segment: {dry}")
        require(dry["objects_documented_oversized"] == 1, f"expected exactly 1 >4 MiB DocumentedDrop: {dry}")
        require(
            bool(dry["toolchain_identity"]) and "rust-2024-local" not in dry["toolchain_identity"],
            f"toolchain_identity must be real build fingerprint: {dry['toolchain_identity']}",
        )
        require(find_compacted_file(node, "active.ptr") is None, "dry-run must not write active.ptr")

        # 2. Stale --expected-head refusal twin must exit 2 without mutating disk
        stale_head = "alg:2:" + ("ee" * 32)
        stale_proc = run_cmd([fg, "compact", *common, "--apply", "--expected-head", stale_head], check=False)
        require(stale_proc.returncode == 2, f"expected stale head exit 2, got {stale_proc.returncode}")
        require(find_compacted_file(node, "active.ptr") is None, "stale refusal must not write active.ptr")

        # 3. Root-last compaction publication (`fg compact --apply`)
        applied = json_doc(run_cmd([fg, "compact", *common, "--apply"]))
        require(applied["apply"] is True, "apply must be true")
        require(applied["published"] is True, "compaction must publish successor head")
        require(applied["durable"] is True, "compaction must confirm durability")
        require(applied["generation_id"] == dry["generation_id"], "generation_id must be deterministic")
        require(applied["compaction_sequence"] == 1, f"expected sequence 1, got {applied['compaction_sequence']}")
        require(applied["successor_head"] != applied["authority_head"], "successor head must advance")
        require(find_compacted_file(node, "active.ptr") is not None, "active.ptr must exist after publish")
        require(find_compacted_file(node, "hwm.seq") is not None, "hwm.seq must exist after publish")

        # 4. Authenticated GC dry-run then `--apply` reclaims all compacted loose files
        gc_dry = json_doc(run_cmd([fg, "gc", *common]))
        require(
            gc_dry["reclaimable_compacted_loose_objects"] == applied["objects_packed"],
            f"gc dry-run mismatch: {gc_dry}",
        )
        require(gc_dry["reclaimed_compacted_loose_objects"] == 0, "gc dry-run must reclaim 0 objects")

        gc_apply = json_doc(run_cmd([fg, "gc", *common, "--apply"]))
        require(
            gc_apply["reclaimed_compacted_loose_objects"] == applied["objects_packed"],
            f"gc apply reclaimed {gc_apply['reclaimed_compacted_loose_objects']} != {applied['objects_packed']}",
        )
        require(gc_apply["freed_compacted_loose_bytes"] > 0, "gc apply must free loose bytes")

        loose_count_after, loose_bytes_after = count_loose_objects(node)
        seg_count, seg_bytes = count_compacted_segments(node)
        require(loose_count_after == 1, f"expected only 1 oversized loose file remaining, got {loose_count_after}")
        require(seg_count == applied["output_segments"], f"segment count {seg_count} != {applied['output_segments']}")
        require(
            (loose_count_after + seg_count) < loose_count_before,
            "compaction + loose reclamation must strictly reduce total object+segment file count",
        )

        # 5. Cold-reopen verification: fg scrub, fg bundle export, and live stock git clone!
        scrub = json_doc(run_cmd([fg, "scrub", *common]))
        require(scrub["findings"] == [], f"cold-reopen scrub reported findings: {scrub['findings']}")
        require(scrub["all_selected_object_bytes_verified"] is True, "scrub must verify all objects")

        after_bundle = root / "after.bundle"
        json_doc(run_cmd([fg, "bundle", "export", str(node), TENANT, REPOSITORY, str(after_bundle), "--trusted-local", "--object-format", algorithm]))
        bundle_sha_after = sha256_file(after_bundle)
        require(bundle_sha_after == bundle_sha_before, "post-compaction bundle SHA-256 diverged from baseline")

        clone_ok = clone_via_live_serve_http(fg, node, root / "http-clone", corpus["head_oid"], corpus["file_hashes"])

        # 6. Anti-rollback & corruption fail-closed checks on copied compacted nodes
        corrupt_node = root / "node-corrupt-ptr"
        shutil.copytree(node, corrupt_node)
        ptr_file = find_compacted_file(corrupt_node, "active.ptr")
        require(ptr_file is not None, "expected active.ptr in copied node")
        raw_ptr = bytearray(ptr_file.read_bytes())
        raw_ptr[0] ^= 0x01
        ptr_file.write_bytes(bytes(raw_ptr))
        corrupt_proc = run_cmd(
            [fg, "scrub", str(corrupt_node), TENANT, REPOSITORY, "--trusted-local", "--object-format", algorithm],
            check=False,
        )
        corrupt_ptr_refused = corrupt_proc.returncode == 2

        missing_node = root / "node-missing-ptr"
        shutil.copytree(node, missing_node)
        missing_ptr = find_compacted_file(missing_node, "active.ptr")
        require(missing_ptr is not None, "expected active.ptr in missing-ptr test node")
        missing_ptr.unlink()
        missing_proc = run_cmd(
            [fg, "scrub", str(missing_node), TENANT, REPOSITORY, "--trusted-local", "--object-format", algorithm],
            check=False,
        )
        missing_ptr_refused = missing_proc.returncode == 2

        return {
            "published_and_durable": applied["published"] is True and applied["durable"] is True,
            "multi_tier_packed": applied["tier1_segments"] >= 1 and applied["tier2_segments"] >= 1 and applied["objects_documented_oversized"] == 1,
            "stale_head_refused": stale_proc.returncode == 2,
            "loose_reclaimed": gc_apply["reclaimed_compacted_loose_objects"] == applied["objects_packed"] and loose_count_after == 1,
            "file_count_reduced": (loose_count_after + seg_count) < loose_count_before,
            "cold_reopen_scrub_clean": scrub["findings"] == [] and scrub["all_selected_object_bytes_verified"] is True,
            "bundle_identical": bundle_sha_after == bundle_sha_before,
            "stock_git_clone_parity": clone_ok,
            "corrupt_ptr_refused": corrupt_ptr_refused,
            "missing_ptr_refused": missing_ptr_refused,
            "loose_count_before": loose_count_before,
            "loose_count_after": loose_count_after,
            "loose_bytes_before": loose_bytes_before,
            "loose_bytes_after": loose_bytes_after,
            "segment_count": seg_count,
            "compacted_segment_bytes": seg_bytes,
            "objects_packed": applied["objects_packed"],
            "objects_documented_oversized": applied["objects_documented_oversized"],
            "tier1_segments": applied["tier1_segments"],
            "tier2_segments": applied["tier2_segments"],
            "generation_id": applied["generation_id"],
            "toolchain_identity": applied["toolchain_identity"],
            "bundle_sha256_before": bundle_sha_before,
            "bundle_sha256_after": bundle_sha_after,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    summary = {
        "sha1": run_format(args.fg, "sha1"),
        "sha256": run_format(args.fg, "sha256"),
    }
    Path(args.summary).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
PYEOF

fge_run_timeout 300 campaign python3 "$DRIVER" --fg "$FG_BIN" --summary "$SUMMARY" || true
fge_assert_exit COMPACT-E2E-003 0 "$FGE_LAST_EXIT" 'real fg binary root-last compaction E2E campaign completed cleanly'
fge_artifact "$SUMMARY"

field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2" 2>/dev/null || echo missing
}

fge_phase assert
idx=10
for fmt in sha1 sha256; do
  fge_context "${fmt}_compaction_metrics" \
    "loose_before=$(field "$fmt" loose_count_before) loose_after=$(field "$fmt" loose_count_after) seg_count=$(field "$fmt" segment_count) loose_bytes_before=$(field "$fmt" loose_bytes_before) loose_bytes_after=$(field "$fmt" loose_bytes_after) seg_bytes=$(field "$fmt" compacted_segment_bytes) tier1=$(field "$fmt" tier1_segments) tier2=$(field "$fmt" tier2_segments)"
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" published_and_durable)" \
    "$fmt: fg compact --apply published successor RepositoryAuthorityHead and confirmed durability"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" multi_tier_packed)" \
    "$fmt: multi-tier profiles packed Tier-1 (<=64 KiB) and Tier-2 (<=4 MiB) and DocumentedDrop for >4 MiB"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" stale_head_refused)" \
    "$fmt: stale --expected-head refused exit 2 without mutating active.ptr"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" loose_reclaimed)" \
    "$fmt: fg gc --apply reclaimed all compacted loose files while retaining >4 MiB DocumentedDrop loose file"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" file_count_reduced)" \
    "$fmt: total physical object + segment file count strictly decreased after compaction + GC"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" cold_reopen_scrub_clean)" \
    "$fmt: cold-reopen fg scrub verified every selected object from compacted segments with 0 findings"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" bundle_identical)" \
    "$fmt: cold-reopen fg bundle export matched pre-compaction bundle SHA-256 identically"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" stock_git_clone_parity)" \
    "$fmt: live fg serve-http + stock git clone matched commit OID and every blob SHA-256 (100 B .. >4 MiB)"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" corrupt_ptr_refused)" \
    "$fmt: 1-byte active.ptr corruption failed closed (exit 2) without rolling back"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'COMPACT-E2E-%03d' "$idx")" True "$(field "$fmt" missing_ptr_refused)" \
    "$fmt: missing active.ptr with hwm.seq present failed closed (exit 2) without rolling back"
  idx=$((idx + 1))
done

fge_phase teardown
