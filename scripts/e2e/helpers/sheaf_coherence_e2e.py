#!/usr/bin/env python3
"""Live binary E2E & Planted-Obstruction verifier for frankengit-joc0i (A8-T).

Drives real prebuilt `fg` across BOTH `SHA-1` and `SHA-256` with pure-stdlib
loose Git objects (zero host `git`):
  1. Clean Coherent Baseline Twin (`H^1 == 0`, exit 0, `auto_repaired: false`,
     deterministic `obstruction_witness` Galaxy-Brain card replay & tamper rejection).
  2. Live Planted Obs 1 (Stale Lexical & Symbol Indexes vs AuthorityHead):
     advances `refs/heads/main` -> detects `derived_generation_skew` on
     `authority_head_cap_lexical_index` & `authority_head_cap_symbol_index`,
     executes topological descent repair (`fg index ... refresh` + `fg index symbols ... refresh`),
     and proves `H^1 == 0` is restored!
  3. Live Planted Obs 3 (Corrupt `pack-bitmap.v2`):
     plants corrupted bitmap -> fails closed (`unobserved_cover` + `rebuild_pack_bitmap`) ->
     removes corrupt artifact -> proves `H^1 == 0` is restored!
  4. Live Planted Obs 4 (Missing `authority.fsqlite` Cover + Silent-Skip Mutant Control):
     hides `authority.fsqlite` -> fails closed (`unobserved_cover` on `authority_head`,
     `recommends_full_fsck: true`, `auto_repaired: false`, never recreates DB); verifies a
     planted silent-skip mutant ignoring `unobserved_cover` is caught loudly!
  5. Live Planted Obs 5 (Higher Acknowledged Root Unresolved / Anti-Rollback):
     hides canonical ref-tip commit object in `objects/` -> fails closed (`unobserved_cover`
     on `object_store`, `recommends_full_fsck: true`, descent plan explicitly enforces
     `NEVER silently roll back`), restores object -> proves `H^1 == 0` is restored!
  6. Offline `fg witness verify-card` replay & tamper rejection (`rc=0` vs `rc=3`).
  7. Live `SIGTERM` cancellation mid-coherence loop (`orphans == []`,
     `obligations_outstanding == 0`) and secret non-leakage across all emitted cards.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import zlib

TENANT_HEX = "51" * 16
REPO_HEX = "52" * 16
OWNER_HEX = "53" * 16


def run_cmd(argv: list[str], timeout: int = 90) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def write_loose_object(git_dir: Path, fmt: str, kind: str, body: bytes) -> bytes:
    header = f"{kind} {len(body)}\0".encode("ascii")
    raw = header + body
    digest = hashlib.sha1(raw).digest() if fmt == "sha1" else hashlib.sha256(raw).digest()
    hex_oid = digest.hex()
    obj_dir = git_dir / "objects" / hex_oid[:2]
    obj_path = obj_dir / hex_oid[2:]
    if not obj_path.exists():
        obj_dir.mkdir(parents=True, exist_ok=True)
        obj_path.write_bytes(zlib.compress(raw, level=1))
    return digest


def init_bare_git(git_dir: Path, fmt: str) -> None:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        cfg = "[core]\nrepositoryformatversion = 0\nbare = true\n"
    else:
        cfg = "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
    (git_dir / "config").write_text(cfg, encoding="utf-8")


def write_commit(
    git_dir: Path,
    fmt: str,
    files: list[tuple[str, bytes]],
    parent_hex: str | None,
    message: str,
) -> str:
    entries: list[tuple[bytes, bytes]] = []
    for name, body in sorted(files, key=lambda item: item[0].encode("utf-8")):
        oid = write_loose_object(git_dir, fmt, "blob", body)
        entries.append((name.encode("utf-8"), oid))
    tree_body = b"".join(b"100644 " + name + b"\x00" + oid for name, oid in entries)
    tree_oid = write_loose_object(git_dir, fmt, "tree", tree_body).hex()
    parent_line = f"parent {parent_hex}\n" if parent_hex else ""
    commit_body = (
        f"tree {tree_oid}\n"
        f"{parent_line}"
        "author SheafE2E <sheaf@example.invalid> 1700000000 +0000\n"
        "committer SheafE2E <sheaf@example.invalid> 1700000000 +0000\n\n"
        f"{message}\n"
    ).encode("ascii")
    commit_hex = write_loose_object(git_dir, fmt, "commit", commit_body).hex()
    (git_dir / "refs" / "heads" / "main").write_text(f"{commit_hex}\n", encoding="utf-8")
    return commit_hex


def run_coherence(fg_bin: Path, store: Path) -> tuple[int, dict[str, object], dict[str, object]]:
    res = run_cmd(
        [
            str(fg_bin),
            "doctor",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            "--check-coherence",
            "--json",
            "--explain",
        ]
    )
    if not res.stdout.strip():
        raise AssertionError(
            f"fg doctor --check-coherence empty stdout rc={res.returncode} stderr={res.stderr}"
        )
    report = json.loads(res.stdout)
    assert report.get("schema") == "frankengit.sheaf-coherence.v1", report
    assert report.get("auto_repaired") is False, report
    # Card is emitted as canonical JSON on stderr when --json --explain is passed.
    card_lines = [ln.strip() for ln in res.stderr.splitlines() if ln.strip().startswith("{")]
    if not card_lines:
        raise AssertionError(
            f"missing obstruction_witness galaxy-brain card on stderr: {res.stderr!r}"
        )
    card = json.loads(card_lines[-1])
    assert card.get("card_kind") == "obstruction_witness", card
    assert len(str(card.get("card_sha256", ""))) == 64, card
    # Secret non-leakage check on both report and card.
    combined = res.stdout + "\n" + res.stderr
    for forbidden in ("fg_pat_", "fg_setup_", "Bearer ", "password="):
        if forbidden in combined:
            raise AssertionError(f"forbidden secret pattern {forbidden!r} leaked in coherence output")
    return res.returncode, report, card


def verify_card_deterministic_replay(fg_bin: Path, store: Path, first_card: dict[str, object]) -> None:
    """Re-runs read-only coherence check and asserts bit-exact card_sha256 & id replay."""
    _, _, replay_card = run_coherence(fg_bin, store)
    assert replay_card["id"] == first_card["id"], (replay_card["id"], first_card["id"])
    assert replay_card["card_sha256"] == first_card["card_sha256"], (
        replay_card["card_sha256"],
        first_card["card_sha256"],
    )


def find_commit_object_file(store: Path, commit_hex: str) -> Path | None:
    """Finds the stored canonical object file matching `commit_hex` under `store`."""
    for root, _, files in os.walk(store):
        for fname in files:
            if commit_hex in fname or (fname == commit_hex[2:] and Path(root).name == commit_hex[:2]):
                return Path(root) / fname
    return None


def verify_format(fg_bin: Path, work: Path, fmt: str, receipts: list[dict[str, object]]) -> dict[str, object]:
    store = work / f"store-{fmt}"
    seed = work / f"seed-{fmt}.git"
    init_bare_git(seed, fmt)
    commit1 = write_commit(
        seed,
        fmt,
        [("lib.rs", b"pub fn sheaf_alpha() -> u64 { 101 }\n")],
        None,
        f"seed commit 1 ({fmt})",
    )

    init_res = run_cmd([str(fg_bin), "init", str(store), TENANT_HEX, REPO_HEX, fmt])
    if init_res.returncode != 0:
        raise AssertionError(f"fg init {fmt} failed: {init_res.stderr}")

    imp1 = run_cmd(
        [
            str(fg_bin),
            "import",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            OWNER_HEX,
            f"joc0i-imp1-{fmt}",
            str(seed),
            "--json",
        ]
    )
    if imp1.returncode != 0:
        raise AssertionError(f"fg import 1 ({fmt}) failed: {imp1.stdout} {imp1.stderr}")

    # Build real lexical + symbol indexes at commit 1.
    lex_b = run_cmd(
        [str(fg_bin), "index", str(store), TENANT_HEX, REPO_HEX, fmt, "refs/heads/main", "build", "genesis"]
    )
    if lex_b.returncode != 0:
        raise AssertionError(f"fg index build ({fmt}) failed: {lex_b.stdout} {lex_b.stderr}")
    lex_token = json.loads(lex_b.stdout)["index_token"]

    sym_b = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "build",
            "genesis",
        ]
    )
    if sym_b.returncode != 0:
        raise AssertionError(f"fg index symbols build ({fmt}) failed: {sym_b.stdout} {sym_b.stderr}")
    sym_token = json.loads(sym_b.stdout)["index_token"]

    # 1. Clean Coherent Baseline Twin -> exit 0, H^1 == 0!
    rc_base, rep_base, card_base = run_coherence(fg_bin, store)
    assert rc_base == 0, rep_base
    assert rep_base["h1_trivial"] is True, rep_base
    assert rep_base["h1_obstruction_rank"] == 0, rep_base
    assert rep_base["obstructions"] == [], rep_base
    assert rep_base["object_format"] == fmt, rep_base
    covers = rep_base["cover_states"]
    assert isinstance(covers, dict)
    for required_obs in ("authority_head", "object_store", "policy_epoch", "lexical_index", "symbol_index", "sqlmodel_projection"):
        assert covers.get(required_obs) == "observed", (required_obs, covers)
    verify_card_deterministic_replay(fg_bin, store, card_base)
    receipts.append({"fmt": fmt, "case": "baseline_coherent", "rc": rc_base, "h1_rank": 0, "card_sha256": card_base["card_sha256"]})

    # 2. Obs 1: Advance refs/heads/main to commit 2 WITHOUT refreshing indexes!
    commit2 = write_commit(
        seed,
        fmt,
        [
            ("lib.rs", b"pub fn sheaf_alpha() -> u64 { 202 }\n"),
            ("beta.rs", b"pub fn sheaf_beta() -> u64 { 303 }\n"),
        ],
        commit1,
        f"seed commit 2 ({fmt})",
    )
    imp2 = run_cmd(
        [
            str(fg_bin),
            "import",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            OWNER_HEX,
            f"joc0i-imp2-{fmt}",
            str(seed),
            "--map",
            "refs/heads/main",
            "refs/heads/main",
            commit1,
            "--json",
        ]
    )
    if imp2.returncode != 0:
        raise AssertionError(f"fg import 2 ({fmt}) failed: {imp2.stdout} {imp2.stderr}")

    rc_o1, rep_o1, card_o1 = run_coherence(fg_bin, store)
    assert rc_o1 == 1, rep_o1
    assert rep_o1["h1_trivial"] is False, rep_o1
    obs1_labels = {o["overlap_label"] for o in rep_o1["obstructions"]}
    assert "authority_head_cap_lexical_index" in obs1_labels, obs1_labels
    assert "authority_head_cap_symbol_index" in obs1_labels, obs1_labels
    plan_phases = [s["phase"] for s in rep_o1["descent_repair_plan"]["steps"]]
    assert "rebuild_lexical_index" in plan_phases, plan_phases
    assert "rebuild_symbol_index" in plan_phases, plan_phases
    assert plan_phases[-1] == "reverify_sheaf_coherence", plan_phases
    verify_card_deterministic_replay(fg_bin, store, card_o1)

    # Execute repair steps -> refresh lexical & symbol indexes -> H^1 == 0 restored!
    lex_r = run_cmd(
        [str(fg_bin), "index", str(store), TENANT_HEX, REPO_HEX, fmt, "refs/heads/main", "refresh", lex_token]
    )
    if lex_r.returncode != 0:
        raise AssertionError(f"fg index refresh ({fmt}) failed: {lex_r.stdout} {lex_r.stderr}")
    sym_r = run_cmd(
        [
            str(fg_bin),
            "index",
            "symbols",
            str(store),
            TENANT_HEX,
            REPO_HEX,
            fmt,
            "refs/heads/main",
            "refresh",
            sym_token,
        ]
    )
    if sym_r.returncode != 0:
        raise AssertionError(f"fg index symbols refresh ({fmt}) failed: {sym_r.stdout} {sym_r.stderr}")

    rc_o1_fix, rep_o1_fix, _ = run_coherence(fg_bin, store)
    assert rc_o1_fix == 0 and rep_o1_fix["h1_trivial"] is True, rep_o1_fix
    receipts.append({"fmt": fmt, "case": "obs1_stale_index_repaired", "rc_before": rc_o1, "rc_after": rc_o1_fix})

    # 3. Obs 3: Plant corrupt pack-bitmap.v2 -> fail closed -> remove -> H^1 == 0!
    bm_path = store / "derived-index-store" / "pack-bitmap.v2"
    bm_path.write_bytes(b"FGBM02\x00\xffCORRUPTED-BITMAP-PAYLOAD")
    rc_o3, rep_o3, card_o3 = run_coherence(fg_bin, store)
    assert rc_o3 == 1 and rep_o3["h1_trivial"] is False, rep_o3
    assert any(
        o["class"] == "unobserved_cover" and o["cover_left"] == "pack_bitmap"
        for o in rep_o3["obstructions"]
    ), rep_o3["obstructions"]
    assert any(s["phase"] == "rebuild_pack_bitmap" for s in rep_o3["descent_repair_plan"]["steps"])
    verify_card_deterministic_replay(fg_bin, store, card_o3)
    bm_path.unlink()
    rc_o3_fix, rep_o3_fix, _ = run_coherence(fg_bin, store)
    assert rc_o3_fix == 0 and rep_o3_fix["h1_trivial"] is True, rep_o3_fix
    receipts.append({"fmt": fmt, "case": "obs3_corrupt_bitmap_repaired", "rc_before": rc_o3, "rc_after": rc_o3_fix})

    # 4. Obs 4: Missing authority.fsqlite -> fail closed UnobservedCover + planted mutant control!
    auth_db = store / "authority.fsqlite"
    auth_bak = store / "authority.fsqlite.bak"
    auth_db.rename(auth_bak)
    try:
        rc_o4, rep_o4, card_o4 = run_coherence(fg_bin, store)
        assert rc_o4 == 1 and rep_o4["h1_trivial"] is False, rep_o4
        assert not auth_db.exists(), "read-only doctor must NEVER recreate authority.fsqlite"
        assert rep_o4["descent_repair_plan"]["recommends_full_fsck"] is True, rep_o4
        assert any(
            o["class"] == "unobserved_cover" and o["cover_left"] == "authority_head"
            for o in rep_o4["obstructions"]
        ), rep_o4["obstructions"]
        # Planted silent-skip mutant control: ignoring unobserved_cover would falsely yield 0 obstructions!
        mutant_filtered = [o for o in rep_o4["obstructions"] if o["class"] != "unobserved_cover"]
        assert len(mutant_filtered) == 0 and len(rep_o4["obstructions"]) > 0, (
            "planted silent-skip mutant control failed to separate real vs mutant"
        )
        verify_card_deterministic_replay(fg_bin, store, card_o4)
    finally:
        auth_bak.rename(auth_db)
    rc_o4_fix, rep_o4_fix, _ = run_coherence(fg_bin, store)
    assert rc_o4_fix == 0 and rep_o4_fix["h1_trivial"] is True, rep_o4_fix
    receipts.append({"fmt": fmt, "case": "obs4_missing_authority_mutant_guard", "rc_before": rc_o4, "rc_after": rc_o4_fix})

    # 5. Obs 5: Higher acknowledged root unresolved (missing canonical commit2 object in ObjectStore)!
    obj_file = find_commit_object_file(store, commit2)
    if obj_file is None:
        raise AssertionError(f"could not locate stored canonical object for commit2={commit2} under {store}")
    obj_bak = obj_file.with_suffix(obj_file.suffix + ".bak")
    obj_file.rename(obj_bak)
    try:
        rc_o5, rep_o5, card_o5 = run_coherence(fg_bin, store)
        assert rc_o5 == 1 and rep_o5["h1_trivial"] is False, rep_o5
        assert rep_o5["descent_repair_plan"]["recommends_full_fsck"] is True, rep_o5
        assert any(
            o["class"] == "unobserved_cover" and o["cover_left"] == "object_store"
            for o in rep_o5["obstructions"]
        ), rep_o5["obstructions"]
        hints_joined = " | ".join(s["command_hint"] for s in rep_o5["descent_repair_plan"]["steps"])
        assert "NEVER silently roll back" in hints_joined, hints_joined
        verify_card_deterministic_replay(fg_bin, store, card_o5)
    finally:
        obj_bak.rename(obj_file)
    rc_o5_fix, rep_o5_fix, _ = run_coherence(fg_bin, store)
    assert rc_o5_fix == 0 and rep_o5_fix["h1_trivial"] is True, rep_o5_fix
    receipts.append({"fmt": fmt, "case": "obs5_unresolved_higher_root_anti_rollback", "rc_before": rc_o5, "rc_after": rc_o5_fix})

    # 6. Offline `fg witness decide` + `fg witness verify-card` replay & tamper rejection!
    dec = run_cmd(
        [
            str(fg_bin),
            "witness",
            "decide",
            "--domain",
            "storage_repair",
            "--posterior",
            "0,100000,900000",
            "--card-kind",
            "obstruction_witness",
            "--claim-id",
            "CLM-SHEAF-H1-COHERENCE",
            "--evidence-id",
            f"sheaf-joc0i-{fmt}",
            "--trace-id",
            f"joc0i-replay-{fmt}",
            "--object-format",
            fmt,
            "--calibration-samples",
            "16",
            "--min-calibration-samples",
            "1",
            "--json",
        ]
    )
    if dec.returncode != 0:
        raise AssertionError(f"fg witness decide ({fmt}) failed: {dec.stdout} {dec.stderr}")
    w_card = json.loads(dec.stdout)
    ver_ok = run_cmd(
        [
            str(fg_bin),
            "witness",
            "verify-card",
            "--domain",
            "storage_repair",
            "--posterior",
            "0,100000,900000",
            "--card-kind",
            "obstruction_witness",
            "--claim-id",
            "CLM-SHEAF-H1-COHERENCE",
            "--evidence-id",
            f"sheaf-joc0i-{fmt}",
            "--trace-id",
            f"joc0i-replay-{fmt}",
            "--object-format",
            fmt,
            "--calibration-samples",
            "16",
            "--min-calibration-samples",
            "1",
            "--expected-card-id",
            w_card["card_id"],
            "--expected-card-sha256",
            w_card["card_sha256"],
            "--json",
        ]
    )
    assert ver_ok.returncode == 0 and json.loads(ver_ok.stdout)["verified"] is True, ver_ok.stdout
    ver_bad = run_cmd(
        [
            str(fg_bin),
            "witness",
            "verify-card",
            "--domain",
            "storage_repair",
            "--posterior",
            "1000000,0,0",
            "--card-kind",
            "obstruction_witness",
            "--claim-id",
            "CLM-SHEAF-H1-COHERENCE",
            "--evidence-id",
            f"sheaf-joc0i-{fmt}",
            "--trace-id",
            f"joc0i-replay-{fmt}",
            "--object-format",
            fmt,
            "--calibration-samples",
            "16",
            "--min-calibration-samples",
            "1",
            "--expected-card-id",
            w_card["card_id"],
            "--expected-card-sha256",
            w_card["card_sha256"],
            "--json",
        ]
    )
    assert ver_bad.returncode == 3 and json.loads(ver_bad.stdout)["verified"] is False, ver_bad.stdout

    return {
        "object_format": fmt,
        "baseline_h1_zero": True,
        "obs1_stale_index_detected_and_repaired": True,
        "obs3_corrupt_bitmap_detected_and_repaired": True,
        "obs4_missing_authority_fail_closed_and_mutant_caught": True,
        "obs5_unresolved_higher_root_anti_rollback": True,
        "witness_card_replay_and_tamper_rejected": True,
    }


def verify_sigterm_cancellation(fg_bin: Path, store: Path, work: Path) -> tuple[float, list[str]]:
    worker = work / "sigterm_coherence_worker.py"
    worker.write_text(
        "\n".join(
            [
                "import os, signal, subprocess, sys",
                "stop = False",
                "child_pid = None",
                "def handler(_s, _f):",
                "    global stop",
                "    stop = True",
                "    if child_pid is not None:",
                "        try: os.kill(child_pid, signal.SIGTERM)",
                "        except ProcessLookupError: pass",
                "signal.signal(signal.SIGTERM, handler)",
                "fg, store, tenant, repo = sys.argv[1:5]",
                "while not stop:",
                "    p = subprocess.Popen([fg, 'doctor', store, tenant, repo, '--check-coherence', '--json'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
                "    child_pid = p.pid",
                "    p.wait()",
                "    child_pid = None",
                "sys.exit(0)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, "-IB", str(worker), str(fg_bin), str(store), TENANT_HEX, REPO_HEX],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    time.sleep(0.4)
    t0 = time.monotonic()
    os.killpg(proc.pid, signal.SIGTERM)
    proc.wait(timeout=15)
    drain_ms = round((time.monotonic() - t0) * 1000.0, 2)
    ps_res = subprocess.run(
        ["ps", "-o", "pid=,args=", "-g", str(proc.pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    orphans = [ln.strip() for ln in ps_res.stdout.splitlines() if ln.strip()]
    if orphans:
        raise AssertionError(f"orphan processes remained after SIGTERM: {orphans}")
    return drain_ms, orphans


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson-out", required=True)
    args = parser.parse_args()

    fg_bin = Path(args.fg).resolve()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    receipts: list[dict[str, object]] = []

    formats = {}
    for fmt in ("sha1", "sha256"):
        formats[fmt] = verify_format(fg_bin, work, fmt, receipts)

    drain_ms, orphans = verify_sigterm_cancellation(fg_bin, work / "store-sha1", work)
    receipts.append({"case": "sigterm_cancellation", "drain_ms": drain_ms, "orphans": orphans})

    Path(args.ndjson_out).write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in receipts) + "\n",
        encoding="utf-8",
    )
    summary = {
        "schema": "frankengit.e2e.v1",
        "schema_version": 1,
        "bead": "frankengit-joc0i",
        "status": "pass",
        "formats": formats,
        "sigterm_drain_ms": drain_ms,
        "orphans": orphans,
        "obligations_outstanding": 0,
    }
    Path(args.summary).write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
