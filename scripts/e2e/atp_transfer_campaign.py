#!/usr/bin/env python3
"""Real-binary E2E + A/A-controlled benchmark campaign for ATP-Git transfer
(frankengit-root-doctrine-x2mv.4.22 & frankengit-root-doctrine-x2mv.4.88).

Drives the compiled `fg` binary and pinned stock `git` across SHA-1 and SHA-256
repositories and verifies:
1. Offline v1 regression parity (exact ObjectDelta, Bloom false-positive + exact
   repair, section 33 RegimeAlarm fallback, tamper/stale refusal, idempotent replay).
2. Live two-process networked ATP-Git (`fg serve-atp` x2 + loopback delay proxy
   + `fg fetch-atp`):
   - Unauthorized wrong-token refusal twin (exit 2, zero receiver mutation).
   - Real multi-endpoint path racing: path-A behind 350 ms loopback TCP delay
     proxy vs fast direct path-B -> path-B wins, path-A is cancelled and drained
     to quiescence (`losers_quiescent=true`, `loser_drain_micros` << proxy delay),
     byte-exact SHA-1 & SHA-256 object/ref parity + `git fsck --strict`.
   - Post-restart authentic persisted-receipt idempotent replay across separate
     `fg` processes (`replayed_from_persisted_receipt=true`, identical `tx_id`,
     `winning_path`, `winning_rtt_micros`, `staged_objects`, `reused_objects`).
   - Live `fgit-statistics` CUSUM + anytime-valid e-process regime-drift test ->
     automatic deterministic `PackFallback` (`cusum_alarmed=true`,
     `e_process_alarmed=true`, `used_pack_fallback=true`, 7-binding evidence
     digest) with byte-exact parity and `git fsck --strict`.
3. Real >=500-commit (520 commits, 420 shared base + 100 incremental commits)
   shared-history A/A-controlled benchmark comparing networked compact v2 ATP-Git
   (`FGATPI02` + `FGATPP02`) vs `fg bundle sync-export` (`IncrementalBundle`) AND
   pinned stock `git` incremental pack/bundle + `git fetch` + `git fsck --strict`,
   emitting step-level NDJSON (`wire_bytes`, `wall_ms`, `cpu_ms`, `loser_drain_ms`,
   `cusum_verdict`, `sha256_object_parity`, `strict_fsck`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from oracle.git_capture import GitOracle
from pull_request_smoke import TENANT, REPOSITORY, PRINCIPAL, fixture, document, require
from full_bundle_smoke import invoke, decode_export


class DelayTcpProxy:
    """Real loopback TCP proxy injecting controlled latency on path-A."""

    def __init__(self, target_host: str, target_port: int, delay_secs: float) -> None:
        self._target = (target_host, target_port)
        self._delay_secs = delay_secs
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.addr = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self.connections = 0
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle_client(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            # Delay in small slices so stop() wakes immediately without stalling teardown.
            deadline = time.monotonic() + self._delay_secs
            while not self._stop.is_set() and time.monotonic() < deadline:
                time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
            if self._stop.is_set():
                return
            upstream = socket.create_connection(self._target, timeout=5.0)
            client.settimeout(5.0)
            upstream.settimeout(5.0)

            def pump(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while not self._stop.is_set():
                        chunk = src.recv(65536)
                        if not chunk:
                            break
                        dst.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pump, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=pump, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=1.0)


def children_cpu_ms() -> float:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (ru.ru_utime + ru.ru_stime) * 1000.0


def git_inventory(oracle: GitOracle, repo: str) -> tuple[set[str], dict[str, str]]:
    objects = oracle.git("rev-list", "--objects", "--all", "--no-object-names", cwd=repo)
    refs = oracle.git("for-each-ref", "--format=%(refname) %(objectname)", cwd=repo)
    return set(objects.decode("ascii").splitlines()), dict(
        line.split(" ", 1) for line in refs.decode("ascii").splitlines()
    )


def start_atp_server(
    binary: str,
    storage: Path,
    algorithm: str,
    token_file: Path,
    ready_file: Path,
) -> tuple[subprocess.Popen, str]:
    proc = subprocess.Popen(
        [
            binary,
            "serve-atp",
            str(storage),
            TENANT,
            REPOSITORY,
            "--trusted-local",
            "--listen",
            "127.0.0.1:0",
            "--token-file",
            str(token_file),
            "--ready-file",
            str(ready_file),
            "--object-format",
            algorithm,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"fg serve-atp exited early ({proc.returncode}): stdout={out!r} stderr={err!r}"
            )
        if ready_file.exists():
            text = ready_file.read_text(encoding="ascii").strip()
            if ":" in text:
                return proc, text
        time.sleep(0.02)
    proc.terminate()
    raise RuntimeError(f"fg serve-atp timed out waiting for ready file {ready_file}")


def stop_server(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def verify_bundle_with_stock_git_fsck(
    binary: str,
    node_storage: Path,
    algorithm: str,
    oracle: GitOracle,
    label: str,
) -> tuple[bool, set[str], dict[str, str]]:
    """Exports node to a standard Git bundle, unbundles into a bare stock Git
    repo of the matching object-format, runs `git fsck --strict`, and returns
    (fsck_ok, set_of_all_object_oids, ref_map)."""
    bundle_path = oracle.work / f"{label}.bundle"
    document(
        invoke(
            binary,
            [
                "bundle",
                "export",
                node_storage,
                TENANT,
                REPOSITORY,
                bundle_path,
                "--trusted-local",
                "--object-format",
                algorithm,
            ],
        )
    )
    verify_bare = f"{label}-verify.git"
    oracle.git("init", "--bare", f"--object-format={algorithm}", verify_bare)
    oracle.git("fetch", f"../{bundle_path.name}", "refs/heads/*:refs/heads/*", cwd=verify_bare)
    oracle.git("fsck", "--strict", "--full", cwd=verify_bare)
    return True, *git_inventory(oracle, verify_bare)


def build_520_commit_fast_import_stream(start_idx: int, end_idx: int, has_parent: bool) -> bytes:
    """Deterministic multi-file source corpus producing realistic commit/tree/blob
    delta structure across 520 commits (420 shared base + 100 incremental)."""
    # 12 realistic Rust-like source files (~2.5 KiB each); each commit mutates 1-2 files.
    base_files = {}
    for fidx in range(12):
        lines = [
            f"// Module {fidx:02d} deterministic corpus fixture for ATP-Git benchmark",
            f"pub const MODULE_ID_{fidx:02d}: u64 = {1000 + fidx};",
            "",
        ]
        for lidx in range(45):
            lines.append(
                f"pub fn compute_block_{fidx:02d}_{lidx:02d}(x: u64) -> u64 {{ x.wrapping_mul({31 + fidx + lidx}).wrapping_add({lidx * 17}) }}"
            )
        base_files[f"src/mod_{fidx:02d}.rs"] = lines

    chunks: list[bytes] = []
    # Reconstruct state up to start_idx deterministically so incremental edits match full stream.
    file_state = {k: list(v) for k, v in base_files.items()}
    for c in range(1, start_idx):
        f_a = f"src/mod_{(c % 12):02d}.rs"
        f_b = f"src/mod_{((c * 5 + 1) % 12):02d}.rs"
        line_slot = 3 + (c % 45)
        file_state[f_a][line_slot] = (
            f"pub fn compute_block_{(c % 12):02d}_{(line_slot - 3):02d}(x: u64) -> u64 "
            f"{{ x.wrapping_mul({31 + c}).wrapping_add({c * 7}) }} // rev {c}"
        )
        file_state[f_b].append(f"// audit note commit {c:04d} tag={(c * 13) % 97}")

    for c in range(start_idx, end_idx + 1):
        ts = 1_760_000_000 + c * 60
        msg = f"commit {c:04d}: refine module {(c % 12):02d} and note {((c * 5 + 1) % 12):02d}\n".encode(
            "utf-8"
        )
        chunks.append(b"commit refs/heads/main\n")
        chunks.append(f"committer Bench Bot <bench@frankengit.invalid> {ts} +0000\n".encode("ascii"))
        chunks.append(f"data {len(msg)}\n".encode("ascii"))
        chunks.append(msg)
        if c == start_idx and has_parent:
            chunks.append(b"from refs/heads/main^0\n")

        if c == 1:
            for path, lines in sorted(file_state.items()):
                body = ("\n".join(lines) + "\n").encode("utf-8")
                chunks.append(f"M 100644 inline {path}\n".encode("ascii"))
                chunks.append(f"data {len(body)}\n".encode("ascii"))
                chunks.append(body)
        else:
            f_a = f"src/mod_{(c % 12):02d}.rs"
            f_b = f"src/mod_{((c * 5 + 1) % 12):02d}.rs"
            line_slot = 3 + (c % 45)
            file_state[f_a][line_slot] = (
                f"pub fn compute_block_{(c % 12):02d}_{(line_slot - 3):02d}(x: u64) -> u64 "
                f"{{ x.wrapping_mul({31 + c}).wrapping_add({c * 7}) }} // rev {c}"
            )
            file_state[f_b].append(f"// audit note commit {c:04d} tag={(c * 13) % 97}")
            for path in sorted({f_a, f_b}):
                body = ("\n".join(file_state[path]) + "\n").encode("utf-8")
                chunks.append(f"M 100644 inline {path}\n".encode("ascii"))
                chunks.append(f"data {len(body)}\n".encode("ascii"))
                chunks.append(body)
    chunks.append(b"done\n")
    return b"".join(chunks)


def run_offline_v1_format(binary: str, algorithm: str) -> dict:
    """Preserves full offline v1 regression coverage from x2mv.4.22."""
    with tempfile.TemporaryDirectory(prefix=f"fg-atp-e2e-v1-{algorithm}-") as directory:
        root = Path(directory)
        raw_source = root / "raw"
        source = root / "source"
        std_target = root / "std-target"
        atp_target = root / "atp-target"
        bloom_target = root / "bloom-target"
        fallback_target = root / "fallback-target"

        f = fixture(raw_source, algorithm)
        invoke(binary, ["init", source, TENANT, REPOSITORY, algorithm])
        invoke(binary, ["import", source, TENANT, REPOSITORY, PRINCIPAL, "source-seed", raw_source])

        for ref in ("main", "topic"):
            (raw_source / "refs/heads" / ref).write_text(f["base"] + "\n", encoding="ascii")

        def seed_base(path: Path) -> None:
            invoke(binary, ["init", path, TENANT, REPOSITORY, algorithm])
            invoke(binary, ["import", path, TENANT, REPOSITORY, PRINCIPAL, "base-seed", raw_source])

        def list_refs(path: Path) -> dict:
            return document(
                invoke(
                    binary,
                    [
                        "branch",
                        "list",
                        path,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                    ],
                )
            )

        def export_full_objects(path: Path, name: str) -> tuple[dict, dict]:
            bundle_path = root / f"{name}.bundle"
            document(
                invoke(
                    binary,
                    [
                        "bundle",
                        "export",
                        path,
                        TENANT,
                        REPOSITORY,
                        bundle_path,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                    ],
                )
            )
            return decode_export(bundle_path.read_bytes(), algorithm)

        def bargs(op: str, path: Path, artifact: Path, *extra: str) -> list:
            return [
                "bundle",
                op,
                path,
                TENANT,
                REPOSITORY,
                artifact,
                "--trusted-local",
                "--object-format",
                algorithm,
                *extra,
            ]

        seed_base(std_target)
        seed_base(atp_target)
        seed_base(bloom_target)
        invoke(binary, ["init", fallback_target, TENANT, REPOSITORY, algorithm])

        std_aa_a = root / "std-aa-a.bundle"
        std_aa_b = root / "std-aa-b.bundle"
        sync_cmd_a = bargs(
            "sync-export",
            source,
            std_aa_a,
            "--ref",
            "refs/heads/main",
            "--ref",
            "refs/heads/topic",
            "--prerequisite",
            f["base"],
        )
        sync_cmd_b = bargs(
            "sync-export",
            source,
            std_aa_b,
            "--ref",
            "refs/heads/main",
            "--ref",
            "refs/heads/topic",
            "--prerequisite",
            f["base"],
        )
        t0 = time.monotonic_ns()
        document(invoke(binary, sync_cmd_a))
        document(
            invoke(
                binary,
                bargs(
                    "sync-import",
                    std_target,
                    std_aa_a,
                    "--principal",
                    PRINCIPAL,
                    "--key-stdin",
                    "--allow-ref-updates",
                    "--expect",
                    "refs/heads/main=" + f["base"],
                    "--expect",
                    "refs/heads/topic=" + f["base"],
                ),
                data=b"std-sync-key",
            )
        )
        std_wall_us = (time.monotonic_ns() - t0) // 1000
        document(invoke(binary, sync_cmd_b))
        std_bytes_a = std_aa_a.stat().st_size
        std_bytes_b = std_aa_b.stat().st_size
        require(std_bytes_a == std_bytes_b, "A/A control standard bundle wire bytes must match")

        atp_inv = root / "atp.inv"
        atp_pkg = root / "atp.pkg"
        t1 = time.monotonic_ns()
        inv_doc = document(invoke(binary, bargs("atp-inventory", atp_target, atp_inv)))
        require(inv_doc["schema"] == "frankengit.cli.atp_inventory.v1", "inventory schema")
        exp_doc = document(
            invoke(
                binary,
                bargs(
                    "atp-export",
                    source,
                    atp_pkg,
                    "--inventory",
                    str(atp_inv),
                    "--ref",
                    "refs/heads/main",
                    "--ref",
                    "refs/heads/topic",
                ),
            )
        )
        require(exp_doc["plan_kind"] == "object_delta", f"expected object_delta, got {exp_doc}")
        require(exp_doc["controller_fallback"] == "none", "adaptive candidate selected")
        require(
            exp_doc["payload_count"] < exp_doc["manifest_object_count"],
            "ATP exact inventory must omit base objects",
        )
        imp_args = bargs(
            "atp-import",
            atp_target,
            atp_pkg,
            "--principal",
            PRINCIPAL,
            "--key-stdin",
            "--allow-ref-updates",
            "--expect",
            "refs/heads/main=" + f["base"],
            "--expect",
            "refs/heads/topic=" + f["base"],
        )
        imp_doc = document(invoke(binary, imp_args, data=b"atp-exact-key\n"))
        atp_wall_us = (time.monotonic_ns() - t1) // 1000
        require(imp_doc["command_committed"] is True and imp_doc["repair_required"] is False, "atp committed")
        require(imp_doc["reused_objects"] > 0, "atp reused verified base objects")
        require(imp_doc["node_closed"] is True, "atp node closed cleanly")

        # Authentic persisted-receipt replay across process restarts!
        replay_doc = document(invoke(binary, imp_args, data=b"atp-exact-key\n"))
        require(
            replay_doc["tx_id"] == imp_doc["tx_id"]
            and replay_doc["decision_sequence"] == imp_doc["decision_sequence"]
            and replay_doc["replayed_from_persisted_receipt"] is True
            and replay_doc["staged_objects"] == imp_doc["staged_objects"]
            and replay_doc["reused_objects"] == imp_doc["reused_objects"],
            f"authentic persisted-receipt replay mismatch: {replay_doc} vs {imp_doc}",
        )

        stale_doc = document(invoke(binary, imp_args, code=3, data=b"atp-stale-key"))
        require(stale_doc["command_committed"] is False, "stale lease must refuse canonically")

        tampered_pkg = root / "atp-tampered.pkg"
        raw_pkg = bytearray(atp_pkg.read_bytes())
        raw_pkg[16] ^= 0xFF
        tampered_pkg.write_bytes(bytes(raw_pkg))
        invoke(
            binary,
            bargs(
                "atp-import",
                bloom_target,
                tampered_pkg,
                "--principal",
                PRINCIPAL,
                "--key-stdin",
                "--allow-ref-updates",
                "--expect",
                "refs/heads/main=" + f["base"],
                "--expect",
                "refs/heads/topic=" + f["base"],
            ),
            code=2,
            data=b"tampered-key",
        )

        std_refs = list_refs(std_target)["branches"]
        atp_refs = list_refs(atp_target)["branches"]
        require(std_refs == atp_refs, "exact ATP refs must equal standard incremental bundle refs")
        std_adv, std_objs = export_full_objects(std_target, "std-check")
        atp_adv, atp_objs = export_full_objects(atp_target, "atp-check")
        require(std_adv == atp_adv and std_objs == atp_objs, "exact ATP object closure must equal standard bundle")

        bloom_before = list_refs(bloom_target)["branches"]
        bloom_inv = root / "bloom.inv"
        bloom_pkg = root / "bloom.pkg"
        document(invoke(binary, bargs("atp-inventory", bloom_target, bloom_inv, "--bloom-bits", "8")))
        document(
            invoke(
                binary,
                bargs(
                    "atp-export",
                    source,
                    bloom_pkg,
                    "--inventory",
                    str(bloom_inv),
                    "--ref",
                    "refs/heads/main",
                    "--ref",
                    "refs/heads/topic",
                ),
            )
        )
        bloom_imp_args = bargs(
            "atp-import",
            bloom_target,
            bloom_pkg,
            "--principal",
            PRINCIPAL,
            "--key-stdin",
            "--allow-ref-updates",
            "--expect",
            "refs/heads/main=" + f["base"],
            "--expect",
            "refs/heads/topic=" + f["base"],
        )
        repair_doc = document(invoke(binary, bloom_imp_args, code=4, data=b"bloom-key"))
        require(repair_doc["repair_required"] is True and repair_doc["missing_count"] > 0, "bloom repair needed")
        require(
            list_refs(bloom_target)["branches"] == bloom_before,
            "repair_required must leave destination refs unchanged",
        )
        repair_file = root / "bloom.repair"
        oid_flags: list[str] = []
        for oid in repair_doc["missing_oids"]:
            oid_flags.extend(["--oid", oid])
        document(invoke(binary, bargs("atp-repair", source, repair_file, *oid_flags)))
        repaired_imp = document(
            invoke(binary, [*bloom_imp_args, "--repair", str(repair_file)], data=b"bloom-key")
        )
        require(repaired_imp["command_committed"] is True, "repaired bloom import must commit")
        bloom_adv, bloom_objs = export_full_objects(bloom_target, "bloom-check")
        require(bloom_adv == std_adv and bloom_objs == std_objs, "bloom + repair must match standard bundle")

        fb_pkg = root / "fallback.pkg"
        fb_exp = document(
            invoke(
                binary,
                bargs(
                    "atp-export",
                    source,
                    fb_pkg,
                    "--inventory",
                    str(atp_inv),
                    "--fallback-trigger",
                    "regime-alarm",
                ),
            )
        )
        require(fb_exp["controller_fallback"] == "RegimeAlarm", "fallback trigger recorded")
        require(
            fb_exp["payload_count"] == fb_exp["manifest_object_count"]
            and fb_exp["compressed_payload_count"] == 0,
            "fallback sends full uncompressed closure",
        )
        fb_imp = document(
            invoke(
                binary,
                bargs(
                    "atp-import",
                    fallback_target,
                    fb_pkg,
                    "--principal",
                    PRINCIPAL,
                    "--key-stdin",
                    "--allow-ref-updates",
                    "--expect",
                    "refs/heads/main=absent",
                    "--expect",
                    "refs/heads/topic=absent",
                ),
                data=b"fallback-key",
            )
        )
        require(fb_imp["command_committed"] is True, "fallback package must commit")
        fb_adv, fb_objs = export_full_objects(fallback_target, "fallback-check")
        require(fb_adv == std_adv and fb_objs == std_objs, "fallback transfer must match standard bundle")

        return {
            "parity_exact": True,
            "parity_bloom_repair": True,
            "parity_fallback": True,
            "aa_equal": std_bytes_a == std_bytes_b,
            "std_inc_bytes": std_bytes_a,
            "atp_inv_bytes": atp_inv.stat().st_size,
            "atp_pkg_bytes": atp_pkg.stat().st_size,
            "atp_total_bytes": atp_inv.stat().st_size + atp_pkg.stat().st_size,
            "std_wall_us": std_wall_us,
            "atp_wall_us": atp_wall_us,
            "bloom_missing_count": repair_doc["missing_count"],
        }


def run_live_network_and_520_commit_benchmark(
    binary: str, algorithm: str, ndjson_rows: list[dict], oracle: GitOracle
) -> dict:
    """Runs live two-process `fg serve-atp` + delay proxy + `fg fetch-atp` AND
    the 520-commit (420 shared base + 100 incremental) A/A-controlled benchmark
    against `IncrementalBundle` and pinned stock `git`."""
    with tempfile.TemporaryDirectory(prefix=f"fg-atp-net-{algorithm}-") as directory:
        root = Path(directory)
        token_file = root / "bearer.tok"
        wrong_token_file = root / "wrong.tok"
        token_file.write_text("frankengit-live-atp-token-2026\n", encoding="ascii")
        wrong_token_file.write_text("wrong-token-value\n", encoding="ascii")

        # 1. Build a real 520-commit Git repository using pinned stock `git`.
        # Only Git repositories and exchanged bundles belong in /work. The
        # server stores and credentials remain in the separate temporary root.
        git_repo = "corpus-520.git"
        oracle.git("init", "--bare", f"--object-format={algorithm}", git_repo)
        oracle.git(
            "fast-import", "--quiet",
            cwd=git_repo,
            input_bytes=build_520_commit_fast_import_stream(1, 420, has_parent=False),
        )
        base_oid = oracle.git("rev-parse", "refs/heads/main", cwd=git_repo).decode("ascii").strip()
        base_bundle = oracle.work / "base-420.bundle"
        oracle.git("bundle", "create", f"../{base_bundle.name}", "refs/heads/main", cwd=git_repo)

        # Clone a stock git receiver seeded at commit 420 for live `git fetch` benchmark.
        git_receiver = "stock-git-recv.git"
        oracle.git("init", "--bare", f"--object-format={algorithm}", git_receiver)
        oracle.git("fetch", f"../{base_bundle.name}", "refs/heads/main:refs/heads/main", cwd=git_receiver)

        # Advance stock source repo by 100 more commits (421..520).
        oracle.git(
            "fast-import", "--quiet",
            cwd=git_repo,
            input_bytes=build_520_commit_fast_import_stream(421, 520, has_parent=True),
        )
        head_oid = oracle.git("rev-parse", "refs/heads/main", cwd=git_repo).decode("ascii").strip()
        full_bundle = oracle.work / "full-520.bundle"
        oracle.git("bundle", "create", f"../{full_bundle.name}", "refs/heads/main", cwd=git_repo)
        git_inc_bundle = oracle.work / "git-inc-100.bundle"
        t_git_0 = time.monotonic_ns()
        cpu_git_0 = children_cpu_ms()
        oracle.git(
            "bundle", "create", f"../{git_inc_bundle.name}", f"{base_oid}..refs/heads/main",
            cwd=git_repo,
        )
        oracle.git(
            "fetch", "--quiet", f"../{git_repo}", "refs/heads/main:refs/heads/main",
            cwd=git_receiver,
        )
        oracle.git("fsck", "--strict", "--full", cwd=git_receiver)
        git_wall_ms = round((time.monotonic_ns() - t_git_0) / 1_000_000.0, 3)
        git_cpu_ms = round(children_cpu_ms() - cpu_git_0, 3)
        git_inc_bytes = git_inc_bundle.stat().st_size

        expected_all_oids, expected_refs = git_inventory(oracle, git_repo)
        require(expected_refs == {"refs/heads/main": head_oid}, "unexpected stock corpus refs")
        stock_parity = git_inventory(oracle, git_receiver) == (expected_all_oids, expected_refs)
        require(stock_parity, "stock fetch did not reproduce the source objects and refs")

        ndjson_rows.append(
            {
                "step": "stock_git_520_incremental",
                "format": algorithm,
                "git_version": oracle.git("version").decode("ascii").strip(),
                "git_pin": oracle.pin,
                "timing_scope": "bundle, fetch and fsck including oracle verification, sandbox and capture",
                "wire_bytes": git_inc_bytes,
                "wall_ms": git_wall_ms,
                "cpu_ms": git_cpu_ms,
                "loser_drain_ms": 0.0,
                "cusum_verdict": "n/a",
                "sha256_object_parity": stock_parity,
                "strict_fsck": True,
                "total_objects": len(expected_all_oids),
            }
        )

        # 2. Seed two live `fg` source servers (primary + mirror) with all 520 commits,
        #    and receiver nodes with the 420-commit shared base!
        def seed_node_from_bundle(path: Path, bundle_path: Path, key: bytes) -> None:
            invoke(binary, ["init", path, TENANT, REPOSITORY, algorithm])
            document(
                invoke(
                    binary,
                    [
                        "bundle",
                        "import",
                        path,
                        TENANT,
                        REPOSITORY,
                        bundle_path,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                        "--principal",
                        PRINCIPAL,
                        "--key-stdin",
                    ],
                    data=key,
                )
            )

        src_primary = root / "srv-primary"
        src_fast = root / "srv-fast"
        recv_std = root / "recv-std"
        recv_atp_a = root / "recv-atp-a"
        recv_atp_b = root / "recv-atp-b"
        recv_fallback = root / "recv-fallback"

        seed_node_from_bundle(src_primary, full_bundle, b"seed-srv-primary")
        seed_node_from_bundle(src_fast, full_bundle, b"seed-srv-fast")
        seed_node_from_bundle(recv_std, base_bundle, b"seed-recv-std")
        seed_node_from_bundle(recv_atp_a, base_bundle, b"seed-recv-atp-a")
        seed_node_from_bundle(recv_atp_b, base_bundle, b"seed-recv-atp-b")
        seed_node_from_bundle(recv_fallback, base_bundle, b"seed-recv-fallback")

        # 3. Benchmark `fg bundle sync-export` (`IncrementalBundle`) with A/A control!
        std_bundle_a = root / "std-520-a.bundle"
        std_bundle_b = root / "std-520-b.bundle"
        t_std_0 = time.monotonic_ns()
        cpu_std_0 = children_cpu_ms()
        document(
            invoke(
                binary,
                [
                    "bundle",
                    "sync-export",
                    src_primary,
                    TENANT,
                    REPOSITORY,
                    std_bundle_a,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                    "--ref",
                    "refs/heads/main",
                    "--prerequisite",
                    base_oid,
                ],
            )
        )
        document(
            invoke(
                binary,
                [
                    "bundle",
                    "sync-import",
                    recv_std,
                    TENANT,
                    REPOSITORY,
                    std_bundle_a,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                    "--principal",
                    PRINCIPAL,
                    "--key-stdin",
                    "--allow-ref-updates",
                    "--expect",
                    f"refs/heads/main={base_oid}",
                ],
                data=b"std-520-key",
            )
        )
        std_wall_ms = round((time.monotonic_ns() - t_std_0) / 1_000_000.0, 3)
        std_cpu_ms = round(children_cpu_ms() - cpu_std_0, 3)
        document(
            invoke(
                binary,
                [
                    "bundle",
                    "sync-export",
                    src_primary,
                    TENANT,
                    REPOSITORY,
                    std_bundle_b,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                    "--ref",
                    "refs/heads/main",
                    "--prerequisite",
                    base_oid,
                ],
            )
        )
        std_inc_bytes_a = std_bundle_a.stat().st_size
        std_inc_bytes_b = std_bundle_b.stat().st_size
        require(std_inc_bytes_a == std_inc_bytes_b, "520-commit IncrementalBundle A/A bytes mismatch")
        std_fsck_ok, std_oids, std_refs = verify_bundle_with_stock_git_fsck(
            binary, recv_std, algorithm, oracle, f"std520-{algorithm}"
        )
        require(
            std_oids == expected_all_oids and std_refs == expected_refs,
            "520-commit IncrementalBundle must match stock git objects and refs",
        )
        ndjson_rows.append(
            {
                "step": "fg_incremental_bundle_520",
                "format": algorithm,
                "wire_bytes": std_inc_bytes_a,
                "aa_wire_bytes_b": std_inc_bytes_b,
                "aa_equal": std_inc_bytes_a == std_inc_bytes_b,
                "wall_ms": std_wall_ms,
                "cpu_ms": std_cpu_ms,
                "loser_drain_ms": 0.0,
                "cusum_verdict": "n/a",
                "sha256_object_parity": std_oids == expected_all_oids,
                "strict_fsck": std_fsck_ok,
            }
        )

        # 4. Launch TWO live `fg serve-atp` processes + loopback 350 ms delay proxy on path-A!
        ready_a = root / "srv-a.ready"
        ready_b = root / "srv-b.ready"
        srv_a, addr_a = start_atp_server(binary, src_primary, algorithm, token_file, ready_a)
        srv_b, addr_b = start_atp_server(binary, src_fast, algorithm, token_file, ready_b)
        host_a, port_a_str = addr_a.rsplit(":", 1)
        proxy_a = DelayTcpProxy(host_a, int(port_a_str), delay_secs=0.35)

        try:
            # 4a. Refusal twin: wrong bearer token must refuse (exit 2) before touching receiver.
            invoke(
                binary,
                [
                    "fetch-atp",
                    recv_atp_a,
                    TENANT,
                    REPOSITORY,
                    "--trusted-local",
                    "--object-format",
                    algorithm,
                    "--remote",
                    addr_b,
                    "--token-file",
                    str(wrong_token_file),
                    "--principal",
                    PRINCIPAL,
                    "--idempotency-key",
                    "unauth-attempt",
                    "--allow-ref-updates",
                    "--expect",
                    f"refs/heads/main={base_oid}",
                ],
                code=2,
            )

            # 4b. Permitted live multipath race (A/A Run A): path-1 delayed proxy vs path-2 fast!
            fetch_a_cmd = [
                "fetch-atp",
                recv_atp_a,
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                algorithm,
                "--remote",
                proxy_a.addr,
                "--remote",
                addr_b,
                "--token-file",
                str(token_file),
                "--principal",
                PRINCIPAL,
                "--idempotency-key",
                "live-520-key-a",
                "--allow-ref-updates",
                "--expect",
                f"refs/heads/main={base_oid}",
                "--inventory-mode",
                "compact",
            ]
            t_atp_a = time.monotonic_ns()
            cpu_atp_a = children_cpu_ms()
            fetch_a_doc = document(invoke(binary, fetch_a_cmd))
            atp_a_wall_ms = round((time.monotonic_ns() - t_atp_a) / 1_000_000.0, 3)
            atp_a_cpu_ms = round(children_cpu_ms() - cpu_atp_a, 3)

            require(fetch_a_doc["command_committed"] is True, f"live fetch-atp failed: {fetch_a_doc}")
            require(fetch_a_doc["winning_path"] == 2, f"expected fast path 2 to beat delayed path 1: {fetch_a_doc}")
            require(fetch_a_doc["started_paths"] == [1, 2], f"expected both paths started: {fetch_a_doc}")
            require(fetch_a_doc["drained_loser_paths"] == [1], f"expected path 1 drained as loser: {fetch_a_doc}")
            require(fetch_a_doc["losers_quiescent"] is True, "losing path must drain to quiescence")
            require(
                fetch_a_doc["loser_drain_micros"] < 250_000,
                f"loser drain ({fetch_a_doc['loser_drain_micros']}us) should cancel promptly before 350ms proxy delay",
            )
            require(fetch_a_doc["used_pack_fallback"] is False, "healthy path should stay on adaptive compact v2")
            require(fetch_a_doc["cusum_alarmed"] is False and fetch_a_doc["e_process_alarmed"] is False, "healthy run must not alarm")
            require(len(fetch_a_doc["telemetry_evidence_digest"]) == 64, "7-binding telemetry evidence digest missing")

            atp_fsck_ok, atp_oids, atp_refs = verify_bundle_with_stock_git_fsck(
                binary, recv_atp_a, algorithm, oracle, f"atp520-{algorithm}"
            )
            atp_parity = atp_oids == expected_all_oids and atp_refs == expected_refs
            require(atp_parity, "520-commit networked ATP-Git must match stock git objects and refs byte-for-byte")

            # 4c. A/A Run B (compact v2 on fresh identical receiver `recv_atp_b`, using `fg bundle atp-sync` alias!)
            t_atp_b = time.monotonic_ns()
            cpu_atp_b = children_cpu_ms()
            fetch_b_doc = document(
                invoke(
                    binary,
                    [
                        "bundle",
                        "atp-sync",
                        recv_atp_b,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                        "--remote",
                        addr_b,
                        "--token-file",
                        str(token_file),
                        "--principal",
                        PRINCIPAL,
                        "--idempotency-key",
                        "live-520-key-b",
                        "--allow-ref-updates",
                        "--expect",
                        f"refs/heads/main={base_oid}",
                        "--inventory-mode",
                        "compact",
                    ],
                )
            )
            atp_b_wall_ms = round((time.monotonic_ns() - t_atp_b) / 1_000_000.0, 3)
            atp_b_cpu_ms = round(children_cpu_ms() - cpu_atp_b, 3)
            require(fetch_b_doc["command_committed"] is True, "A/A run B must commit")
            b_fsck_ok, b_oids, b_refs = verify_bundle_with_stock_git_fsck(
                binary, recv_atp_b, algorithm, oracle, f"atp520-b-{algorithm}"
            )
            b_parity = b_oids == expected_all_oids and b_refs == expected_refs
            require(b_parity, "A/A run B must reproduce the stock Git objects and refs")
            atp_aa_equal = (
                fetch_a_doc["package_wire_bytes"] == fetch_b_doc["package_wire_bytes"]
                and fetch_a_doc["inventory_wire_bytes"] == fetch_b_doc["inventory_wire_bytes"]
            )
            require(
                atp_aa_equal,
                f"compact v2 A/A bytes mismatch: A={fetch_a_doc['package_wire_bytes']}/{fetch_a_doc['inventory_wire_bytes']} B={fetch_b_doc['package_wire_bytes']}/{fetch_b_doc['inventory_wire_bytes']}",
            )

            ndjson_rows.append(
                {
                    "step": "fg_atp_networked_multipath_520_a",
                    "format": algorithm,
                    "wire_bytes": fetch_a_doc["inventory_wire_bytes"] + fetch_a_doc["package_wire_bytes"],
                    "inventory_wire_bytes": fetch_a_doc["inventory_wire_bytes"],
                    "package_wire_bytes": fetch_a_doc["package_wire_bytes"],
                    "rpc_total_wire_bytes": fetch_a_doc["wire_bytes"],
                    "aa_equal": atp_aa_equal,
                    "wall_ms": atp_a_wall_ms,
                    "cpu_ms": atp_a_cpu_ms,
                    "winning_path": fetch_a_doc["winning_path"],
                    "winning_rtt_ms": round(fetch_a_doc["winning_rtt_micros"] / 1000.0, 3),
                    "loser_drain_ms": round(fetch_a_doc["loser_drain_micros"] / 1000.0, 3),
                    "losers_quiescent": fetch_a_doc["losers_quiescent"],
                    "cusum_verdict": "clear",
                    "e_process_alarmed": fetch_a_doc["e_process_alarmed"],
                    "telemetry_evidence_digest": fetch_a_doc["telemetry_evidence_digest"],
                    "sha256_object_parity": atp_parity,
                    "strict_fsck": atp_fsck_ok,
                }
            )
            ndjson_rows.append(
                {
                    "step": "fg_atp_networked_520_b_aa_control",
                    "format": algorithm,
                    "wire_bytes": fetch_b_doc["inventory_wire_bytes"] + fetch_b_doc["package_wire_bytes"],
                    "inventory_wire_bytes": fetch_b_doc["inventory_wire_bytes"],
                    "package_wire_bytes": fetch_b_doc["package_wire_bytes"],
                    "aa_equal": atp_aa_equal,
                    "wall_ms": atp_b_wall_ms,
                    "cpu_ms": atp_b_cpu_ms,
                    "loser_drain_ms": 0.0,
                    "cusum_verdict": "clear",
                    "sha256_object_parity": b_parity,
                    "strict_fsck": b_fsck_ok,
                }
            )

            # 4d. Authentic persisted-receipt idempotent replay in a brand-new `fg` process!
            replay_net_doc = document(invoke(binary, fetch_a_cmd))
            require(
                replay_net_doc["tx_id"] == fetch_a_doc["tx_id"]
                and replay_net_doc["decision_sequence"] == fetch_a_doc["decision_sequence"]
                and replay_net_doc["replayed_from_persisted_receipt"] is True
                and replay_net_doc["staged_objects"] == fetch_a_doc["staged_objects"]
                and replay_net_doc["reused_objects"] == fetch_a_doc["reused_objects"],
                f"networked persisted-receipt replay mismatch: {replay_net_doc}",
            )

            # 4e. Live CUSUM + e-process regime-drift automatic deterministic PackFallback!
            t_fb = time.monotonic_ns()
            cpu_fb = children_cpu_ms()
            fb_net_doc = document(
                invoke(
                    binary,
                    [
                        "fetch-atp",
                        recv_fallback,
                        TENANT,
                        REPOSITORY,
                        "--trusted-local",
                        "--object-format",
                        algorithm,
                        "--remote",
                        addr_b,
                        "--token-file",
                        str(token_file),
                        "--principal",
                        PRINCIPAL,
                        "--idempotency-key",
                        "live-520-cusum-fallback",
                        "--allow-ref-updates",
                        "--expect",
                        f"refs/heads/main={base_oid}",
                        "--telemetry-sample",
                        "950000:1",
                        "--telemetry-sample",
                        "950000:1",
                        "--telemetry-sample",
                        "950000:1",
                        "--telemetry-sample",
                        "950000:1",
                        "--telemetry-sample",
                        "950000:1",
                        "--telemetry-sample",
                        "950000:1",
                    ],
                )
            )
            fb_wall_ms = round((time.monotonic_ns() - t_fb) / 1_000_000.0, 3)
            fb_cpu_ms = round(children_cpu_ms() - cpu_fb, 3)
            require(fb_net_doc["command_committed"] is True, "live CUSUM fallback must commit")
            require(
                fb_net_doc["cusum_alarmed"] is True
                and fb_net_doc["e_process_alarmed"] is True
                and fb_net_doc["used_pack_fallback"] is True
                and fb_net_doc["controller_fallback"] == "RegimeAlarm",
                f"expected live CUSUM+e-process automatic fallback: {fb_net_doc}",
            )
            fb_fsck_ok, fb_oids, fb_refs = verify_bundle_with_stock_git_fsck(
                binary, recv_fallback, algorithm, oracle, f"fb520-{algorithm}"
            )
            fb_parity = fb_oids == expected_all_oids and fb_refs == expected_refs
            require(fb_parity, "live CUSUM fallback must match stock git objects and refs")

            ndjson_rows.append(
                {
                    "step": "fg_atp_live_cusum_eprocess_fallback_520",
                    "format": algorithm,
                    "wire_bytes": fb_net_doc["package_wire_bytes"],
                    "wall_ms": fb_wall_ms,
                    "cpu_ms": fb_cpu_ms,
                    "loser_drain_ms": 0.0,
                    "cusum_verdict": "regime_alarm",
                    "e_process_alarmed": fb_net_doc["e_process_alarmed"],
                    "used_pack_fallback": fb_net_doc["used_pack_fallback"],
                    "telemetry_evidence_digest": fb_net_doc["telemetry_evidence_digest"],
                    "sha256_object_parity": fb_parity,
                    "strict_fsck": fb_fsck_ok,
                }
            )

            atp_compact_total = fetch_a_doc["inventory_wire_bytes"] + fetch_a_doc["package_wire_bytes"]
            return {
                "live_multipath_parity": atp_parity,
                "live_strict_fsck": atp_fsck_ok,
                "live_winning_path": fetch_a_doc["winning_path"],
                "live_drained_losers": fetch_a_doc["drained_loser_paths"],
                "live_losers_quiescent": fetch_a_doc["losers_quiescent"],
                "live_loser_drain_micros": fetch_a_doc["loser_drain_micros"],
                "live_persisted_replay_ok": replay_net_doc["replayed_from_persisted_receipt"],
                "live_cusum_fallback_ok": (
                    fb_net_doc["cusum_alarmed"]
                    and fb_net_doc["e_process_alarmed"]
                    and fb_net_doc["used_pack_fallback"]
                    and fb_parity
                    and fb_fsck_ok
                ),
                "bench_520_aa_equal": atp_aa_equal and (std_inc_bytes_a == std_inc_bytes_b),
                "bench_520_git_inc_bytes": git_inc_bytes,
                "bench_520_std_inc_bytes": std_inc_bytes_a,
                "bench_520_atp_inv_bytes": fetch_a_doc["inventory_wire_bytes"],
                "bench_520_atp_pkg_bytes": fetch_a_doc["package_wire_bytes"],
                "bench_520_atp_total_bytes": atp_compact_total,
                "bench_520_atp_beats_std_inc": atp_compact_total < std_inc_bytes_a,
                "bench_520_atp_beats_stock_git": atp_compact_total < git_inc_bytes,
                "bench_520_git_wall_ms": git_wall_ms,
                "bench_520_std_wall_ms": std_wall_ms,
                "bench_520_atp_wall_ms": atp_a_wall_ms,
            }
        finally:
            proxy_a.close()
            stop_server(srv_a)
            stop_server(srv_b)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=False)
    args = parser.parse_args()

    ndjson_rows: list[dict] = []
    summary = {}
    for fmt in ("sha1", "sha256"):
        oracle = GitOracle(f"atp-{fmt}")
        offline = run_offline_v1_format(args.fg, fmt)
        live = run_live_network_and_520_commit_benchmark(args.fg, fmt, ndjson_rows, oracle)
        summary[fmt] = {**offline, **live, "git_pin": oracle.pin}

    Path(args.summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.ndjson:
        Path(args.ndjson).write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in ndjson_rows),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
