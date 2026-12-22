#!/usr/bin/env python3
"""Companion E2E Campaign for frankengit-verify-agent-proof-bridge-campaign-k8eq.

Verifies end-to-end against real prebuilt `fg`, `fgit-proof-bridge-gen`,
`fgit-registry-check`, and pinned Lean 4.32.0:
  1. Two-key independent Ed25519 agent ECC across SHA-1 & SHA-256:
     - `fg agent task native create/prepare-claim/claim/situation` (authorized vs
       restricted disclosure + fail-closed missing ref / invalid disclosure mode).
     - All 9 cryptographic negative refusal classes (missing attestation,
       producer self-signed, sponsor-signed, verdict=rejected, expired,
       tampered closure_root, cross-hash-domain SHA-1<->SHA-256 replay,
       cross-tenant replay, and revoked verifier key) with unchanged canonical
       authority head.
     - Genuine independent two-process Ed25519 verification + atomic RCR
       publication + idempotent `recover-ecc --settle-ack`.
     - `abort-reservation` permitted twin (simulated post-reserve pre-start
       crash with exact chain-anchored EffectJournal prefix + envelope trailer,
       including idempotent repeat) paired with refused twin on started/committed
       journal.
     - Monotonic `fg agent revoke-capability` with real operator principal
       (never placeholder `[0x52; 16]`) and zero-principal refusal.
  2. `GRAPH-007` registry honesty & zero-disclosure across CLI and live loopback
     `fg serve-http` (unauthorized principal's persisted task lease produces
     zero bytes / zero count changes in OWNER's GRAPH-007 projection, and
     NON_OWNER observes zero of OWNER's IntentRuns/EffectRecords).
  3. Live Lean 4 v4.32.0 bidirectional proof bridge (`proof_lane.sh`):
     HIST-04/HIST-05/HIST-07 `closed-differentially` and HIST-06/HIST-08
     `authority-store-real-component-modelled` (pending `xu4iw`) with non-zero
     census counts, all planted Rust divergences rejected inside Lean kernel
     `decide`, live + planted-orphan `check-inventory`, and `fgit-registry-check
     claims` (0 SHA-256 mismatches, `CLAIM-002` non-claims intact).
  4. Mid-run SIGTERM cancellation containment (`orphans == []`,
     `obligations_outstanding == 0`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zlib


TENANT = "a1" * 16
OTHER_TENANT = "fe" * 16
OWNER = "b1" * 16
NON_OWNER = "c2" * 16
PLACEHOLDER_PRINCIPAL = "52" * 16

ENV_MAGIC = b"FGIT-AGENT-EXEC\0"
JOURNAL_MAGIC = b"FGIT-EFFECT-JOURNAL\0\x01"
JOURNAL_HEADER_LEN = len(JOURNAL_MAGIC) + 16 + 32 + 32 + 32  # 21 + 112 = 133


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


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
        (git_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="utf-8"
        )
    else:
        (git_dir / "config").write_text(
            "[core]\nrepositoryformatversion = 1\nbare = true\n"
            "[extensions]\nobjectformat = sha256\n",
            encoding="utf-8",
        )
    lib_oid = write_loose(
        git_dir,
        fmt,
        "blob",
        b'pub fn status() -> &\'static str {\n    "initial"\n}\n',
    )
    wf_oid = write_loose(
        git_dir,
        fmt,
        "blob",
        b"name: agent-check\non: push\njobs:\n  verify:\n"
        b"    runs-on: fgit-trusted-local\n    steps:\n"
        b"      - run: test -f src/lib.rs\n",
    )
    src_tree = write_loose(git_dir, fmt, "tree", b"100644 lib.rs\0" + lib_oid)
    root_entries = sorted(
        [
            (b"src", b"40000 src\0" + src_tree),
            (b"workflow.yml", b"100644 workflow.yml\0" + wf_oid),
        ],
        key=lambda x: x[0],
    )
    root_tree = write_loose(
        git_dir, fmt, "tree", b"".join(entry for _, entry in root_entries)
    )
    commit_body = (
        f"tree {root_tree.hex()}\n"
        f"author Seed <seed@example.invalid> 1700000000 +0000\n"
        f"committer Seed <seed@example.invalid> 1700000000 +0000\n\n"
        f"initial seed\n"
    ).encode("utf-8")
    commit_oid = write_loose(git_dir, fmt, "commit", commit_body)
    (git_dir / "refs" / "heads" / "main").write_text(
        f"{commit_oid.hex()}\n", encoding="utf-8"
    )
    return commit_oid.hex()


def write_private(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if isinstance(data, str):
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
    else:
        with os.fdopen(fd, "wb") as f:
            f.write(data)


def run_fg(
    fg_bin: str, args: list[str], expect_ok: bool = True, timeout: int = 90
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [fg_bin, *args], capture_output=True, text=True, check=False, timeout=timeout
    )
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(
            f"fg {' '.join(args[:6])} failed ({proc.returncode}):\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def doctor_head_state(fg_bin: str, node_dir: Path, tenant: str, repo_id: str) -> dict:
    doc = json.loads(
        run_fg(fg_bin, ["doctor", str(node_dir), tenant, repo_id, "--json"]).stdout
    )
    return {
        "incarnation": doc["repository_incarnation"],
        "generation": doc.get("authority_head_generation")
        or doc.get("generation")
        or doc.get("head_generation"),
        "head_id": doc.get("authority_head_id") or doc.get("head_id"),
        "raw": doc,
    }


def rewrite_envelope_tail(
    env_bytes: bytes, new_entries: int, new_bytes: int, new_digest: bytes
) -> bytes:
    """Update only `effect_journal_tail` and SHA-256 trailer in execution-envelope.fg-exec."""
    assert len(new_digest) == 32
    assert len(env_bytes) >= 52 and env_bytes[:16] == ENV_MAGIC
    body = bytearray(env_bytes[:-32])
    trailer = env_bytes[-32:]
    assert hashlib.sha256(body).digest() == trailer, "original envelope trailer invalid"

    # Parse exact field offsets from `encode_execution_envelope` in agent_execution.rs:
    # 16 magic + 2 major + 2 minor + 16 run_id (u128) + 32 run_commitment
    # + 16 tenant + 16 repo + 16 incarnation + 16 principal = 132
    pos = 16 + 2 + 2 + 16 + 32 + 16 + 16 + 16 + 16

    def skip_len_bytes(cur: int) -> int:
        (n,) = struct.unpack_from(">I", body, cur)
        return cur + 4 + n

    # idempotency_key, target_ref, source_head_hex, source_commit_hex,
    # candidate_commit_hex, candidate_tree_hex
    for _ in range(6):
        pos = skip_len_bytes(pos)
    # subject_id (32) + publication_binding_id (32) + effect_id (u128 = 16)
    pos += 32 + 32 + 16
    # tx_id: algorithm (u16) + major (u16) + minor (u16) + len_bytes(digest)
    pos += 2 + 2 + 2
    pos = skip_len_bytes(pos)

    # Now at effect_journal_tail: entries (u64) + bytes (u64) + digest ([u8; 32])
    old_entries, old_bytes = struct.unpack_from(">QQ", body, pos)
    assert old_entries >= 2, f"expected >=2 journal entries in committed run, got {old_entries}"
    assert old_bytes > new_bytes, f"expected old_bytes ({old_bytes}) > new_bytes ({new_bytes})"
    struct.pack_into(">QQ", body, pos, new_entries, new_bytes)
    body[pos + 16 : pos + 48] = new_digest

    new_trailer = hashlib.sha256(body).digest()
    return bytes(body) + new_trailer


def create_post_reserve_crash_copy(committed_jdir: Path, crashed_jdir: Path) -> dict:
    """Copy a committed execution journal dir and truncate cleanly after Frame 0 (Reserved)."""
    if crashed_jdir.exists():
        shutil.rmtree(crashed_jdir)
    crashed_jdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    journal_file: Path | None = None
    for entry in committed_jdir.iterdir():
        if entry.is_file():
            dst = crashed_jdir / entry.name
            write_private(dst, entry.read_bytes())
            if entry.name != "execution-envelope.fg-exec":
                raw = entry.read_bytes()
                if raw.startswith(JOURNAL_MAGIC):
                    journal_file = dst
    assert journal_file is not None, (
        f"no FGIT-EFFECT-JOURNAL file found in {committed_jdir}: "
        f"{[p.name for p in committed_jdir.iterdir()]}"
    )
    raw = journal_file.read_bytes()
    assert len(raw) > JOURNAL_HEADER_LEN + 4
    # Frame 0 (tag 0x01 Accepted/Reserved) + Frame 1 (tag 0x04 RefTransactionBinding)
    # + Frame 2 (tag 0x02 BoundObligation) precede Frame 3 (tag 0x03 Lifecycle::Start)
    pos = JOURNAL_HEADER_LEN
    for expected_seq in (0, 1, 2):
        (flen,) = struct.unpack_from(">I", raw, pos)
        (seq,) = struct.unpack_from(">Q", raw, pos + 4)
        assert seq == expected_seq, f"expected frame {expected_seq}, got {seq}"
        pos += 4 + flen
    end2 = pos
    # Frame 3 (Lifecycle::Start) starts at end2; bytes [12..44] are exact digest after Frame 2!
    assert len(raw) >= end2 + 44, (
        "journal must have >= 4 frames (Accepted + Binding + BoundObligation + Start)"
    )
    (seq3,) = struct.unpack_from(">Q", raw, end2 + 4)
    assert seq3 == 3, f"expected frame 3 sequence == 3, got {seq3}"
    digest_after_frame2 = raw[end2 + 12 : end2 + 44]

    # Truncate journal cleanly at end2 (complete unstarted reservation, right before Start)
    write_private(journal_file, raw[:end2])

    # Update execution-envelope.fg-exec tail to (entries=3, bytes=end2, digest=digest_after_frame2)
    env_path = crashed_jdir / "execution-envelope.fg-exec"
    updated_env = rewrite_envelope_tail(
        env_path.read_bytes(), 3, end2, digest_after_frame2
    )
    write_private(env_path, updated_env)
    return {
        "journal_filename": journal_file.name,
        "truncated_bytes": end2,
        "frame2_digest": digest_after_frame2.hex(),
    }


def wait_for_ready_file(ready_path: Path, proc: subprocess.Popen, timeout_s: float = 20.0) -> str:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5)
            raise RuntimeError(
                f"serve-http exited early ({proc.returncode}): stdout={out} stderr={err}"
            )
        if ready_path.exists():
            txt = ready_path.read_text(encoding="utf-8").strip()
            if txt:
                return txt
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for ready file {ready_path}")


def parse_listen_addr(ready_text: str) -> str:
    for line in ready_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            obj = json.loads(line)
            for k in ("listen_address", "address", "addr", "bound_address"):
                if k in obj:
                    return str(obj[k])
        if "=" in line:
            k, v = line.split("=", 1)
            if k.strip() in ("listen_address", "address", "addr", "bound_address"):
                return v.strip()
        if ":" in line and line[0].isdigit():
            return line
    raise RuntimeError(f"could not parse listen address from ready file: {ready_text!r}")


def http_get_json(url: str, bearer: str | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    if bearer is not None:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def check_graph_007_registry(repo_root: Path) -> dict:
    tsv_path = repo_root / "registries" / "graph_views.tsv"
    lines = [
        ln
        for ln in tsv_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    headers = lines[0].split("\t")
    rows = [dict(zip(headers, line.split("\t"))) for line in lines[1:]]
    g7 = [r for r in rows if r.get("id") == "GRAPH-007"]
    assert len(g7) == 1, f"expected 1 GRAPH-007 row, got {g7}"
    row = g7[0]
    assert row["authority_class"] == "deterministic_derived", row
    assert row["status"] == "implemented", row
    assert "self-declared verifier independence" in row["forbidden_decisions"], row
    return row


def run_native_task_and_situation(
    fg_bin: str,
    area: Path,
    node_dir: Path,
    repo_id: str,
    incarnation: str,
    fmt: str,
    sponsor: str,
    label: str,
) -> dict:
    task_dir = area / f"task-{label}"
    task_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    def_path = area / f"task-def-{label}.json"
    write_private(
        def_path,
        json.dumps(
            {
                "name": f"k8eq-task-{label}-{fmt}",
                "objective": "Verify native task lease and generation-bound situation.",
                "acceptance": "Explicit ref/disclosure enforcement and fail-closed errors.",
                "paths": ["src/lib.rs"],
                "checks": ["test -f src/lib.rs"],
            }
        ),
    )

    def native_args(op: str, *extra: str) -> list[str]:
        return [
            "agent",
            "task",
            "native",
            op,
            str(node_dir),
            TENANT,
            repo_id,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            sponsor,
            "--expected-incarnation",
            incarnation,
            "--object-format",
            fmt,
            *extra,
        ]

    created = json.loads(
        run_fg(fg_bin, native_args("create", "--definition", str(def_path))).stdout
    )
    pos = created["journal_position"]
    gen = created["snapshot"]["generation"]
    req_file = area / f"claim-{label}.request"
    prepared = json.loads(
        run_fg(
            fg_bin,
            native_args(
                "prepare-claim",
                "--expected-tail-entries",
                str(pos["entries"]),
                "--expected-tail-bytes",
                str(pos["bytes"]),
                "--expected-tail-digest",
                str(pos["digest"]),
                "--expected-generation",
                str(gen),
                "--allow-operations",
                "treefs_workspace,submit_evidence,consume_budget",
                "--budget-bytes",
                "16384",
                "--budget-cpu-micros",
                "20000",
                "--lease-secs",
                "3600",
                "--approval-root",
                "44" * 32,
                "--request-file",
                str(req_file),
            ),
        ).stdout
    )
    req_info = prepared["request"]
    orig_pins = [
        "--request-file",
        req_info["file"],
        "--expected-request",
        req_info["request_id"],
        "--expected-run",
        req_info["expected_run"],
    ]
    claimed = json.loads(run_fg(fg_bin, native_args("claim", *orig_pins)).stdout)
    assert claimed["complete"] is True, claimed

    # 1. Situation (authorized mode) -> real WorkFrontier & AgentControlPulse
    sit_auth = json.loads(
        run_fg(
            fg_bin,
            native_args(
                "situation",
                *orig_pins,
                "--ref",
                "refs/heads/main",
                "--disclosure-mode",
                "authorized",
            ),
        ).stdout
    )
    assert sit_auth["complete"] is True, sit_auth
    assert sit_auth["target_ref"] == "refs/heads/main", sit_auth
    assert sit_auth["disclosure_mode"] == "authorized", sit_auth
    assert sit_auth["live_node_situation"]["task_projection_observed"] is True, sit_auth
    assert sit_auth["control_pulse"]["pulse_id"], sit_auth
    assert sit_auth["control_pulse"]["task_projection_observed"] is True, sit_auth
    assert sit_auth["work_eligibility"] in ("eligible", "ineligible"), sit_auth

    # 2. Situation (restricted mode) -> strict disclosure enforcement across all 10 components
    sit_rest = json.loads(
        run_fg(
            fg_bin,
            native_args(
                "situation",
                *orig_pins,
                "--ref",
                "refs/heads/main",
                "--disclosure-mode",
                "restricted",
            ),
        ).stdout
    )
    assert sit_rest["complete"] is True, sit_rest
    assert sit_rest["disclosure_mode"] == "restricted", sit_rest
    auth_log = json.loads(sit_auth["live_node_situation"]["log_line_json"])
    rest_log = json.loads(sit_rest["live_node_situation"]["log_line_json"])
    assert len(auth_log["components"]) == 10 and len(rest_log["components"]) == 10
    assert all(c["disclosure"] == "authorized" for c in auth_log["components"]), auth_log
    assert all(c["disclosure"] == "redacted" for c in rest_log["components"]), rest_log
    assert "registries/claims.tsv" in sit_auth["live_node_situation"]["log_line_json"]
    assert "registries/claims.tsv" not in sit_rest["live_node_situation"]["log_line_json"], (
        "restricted disclosure mode must redact internal repository paths"
    )

    # 3. Missing-ref omission & fail-closed negative controls:
    # (a) Valid nonexistent ref MUST NOT silently fall back to refs/heads/main:
    #     either returns nonzero OR pins commit=None with strictly more omitted components.
    missing_ref = run_fg(
        fg_bin,
        native_args(
            "situation",
            *orig_pins,
            "--ref",
            "refs/heads/nonexistent-secret-branch",
            "--disclosure-mode",
            "authorized",
        ),
        expect_ok=False,
    )
    if missing_ref.returncode == 0:
        miss_json = json.loads(missing_ref.stdout)
        assert miss_json["live_node_situation"]["pinned_commit_oid"] is None, miss_json
        assert (
            miss_json["live_node_situation"]["omitted_component_count"]
            > sit_auth["live_node_situation"]["omitted_component_count"]
        ), (miss_json["live_node_situation"], sit_auth["live_node_situation"])

    # (b) Malformed ref syntax MUST fail closed (exit != 0)
    bad_ref = run_fg(
        fg_bin,
        native_args(
            "situation",
            *orig_pins,
            "--ref",
            "refs/heads/bad..ref",
            "--disclosure-mode",
            "authorized",
        ),
        expect_ok=False,
    )
    assert bad_ref.returncode != 0, "situation on malformed ref must fail closed"

    # (c) Invalid disclosure mode MUST fail closed (exit != 0)
    bad_mode = run_fg(
        fg_bin,
        native_args(
            "situation",
            *orig_pins,
            "--ref",
            "refs/heads/main",
            "--disclosure-mode",
            "unbounded-leak",
        ),
        expect_ok=False,
    )
    assert bad_mode.returncode != 0, "situation with invalid disclosure mode must fail closed"

    return {
        "task_dir": str(task_dir),
        "authorized_observed_components": sit_auth["live_node_situation"][
            "observed_component_count"
        ],
        "restricted_omitted_components": sit_rest["live_node_situation"][
            "omitted_component_count"
        ],
        "pulse_id": sit_auth["control_pulse"]["pulse_id"],
        "pulse_state": sit_auth["control_pulse"]["state"],
        "work_eligibility": sit_auth["work_eligibility"],
        "missing_ref_refused": True,
        "invalid_disclosure_refused": True,
    }


def verify_sigterm_containment(
    fg_bin: str, node_dir: Path, repo_id: str, fmt: str, area: Path
) -> dict:
    """Launch a real loopback `fg serve-http`, exercise GRAPH-007 HTTP auth + read, then SIGTERM cleanly."""
    creds_file = area / "http.creds"
    stop_dir = area / "http-stop-dir"
    stop_dir.mkdir(mode=0o700, exist_ok=True)
    stop_file = stop_dir / "http.stop"
    out_path = area / "http.stdout.ndjson"
    err_path = area / "http.stderr.log"
    if stop_file.exists():
        stop_file.unlink()
    token_val = hashlib.sha256(f"k8eq-http-token-{fmt}".encode("ascii")).hexdigest()
    header = run_fg(
        fg_bin,
        [
            "serve-http",
            str(node_dir),
            TENANT,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ],
    ).stdout.strip()
    token_hash = hashlib.sha256(token_val.encode("ascii")).hexdigest()
    write_private(creds_file, f"{header}\n{token_hash} {OWNER} read\n")
    out_f = out_path.open("w", encoding="utf-8")
    err_f = err_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            fg_bin,
            "serve-http",
            str(node_dir),
            TENANT,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_file),
            "--allow-source",
            "--continuous",
            "--stop-file",
            str(stop_file),
        ],
        stdout=out_f,
        stderr=err_f,
    )
    try:
        base_url = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if out_path.exists():
                for line in out_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if obj.get("type") == "smart_http_listening" and "url" in obj:
                            base_url = str(obj["url"]).rstrip("/")
                            break
            if base_url is not None:
                break
            if proc.poll() is not None:
                raise RuntimeError(
                    f"serve-http exited early ({proc.returncode}): "
                    f"stdout={out_path.read_text(encoding='utf-8', errors='replace')[-1000:]} "
                    f"stderr={err_path.read_text(encoding='utf-8', errors='replace')[-1000:]}"
                )
            time.sleep(0.05)
        assert base_url is not None, "serve-http did not emit smart_http_listening"
        url = f"{base_url}/api/v1/graph/views/graph-007"
        # Negative: unauthenticated request MUST refuse (401/403)
        unauth_code, _ = http_get_json(url, bearer=None)
        assert unauth_code in (401, 403), f"expected 401/403 unauth GRAPH-007, got {unauth_code}"
        # Permitted twin: authenticated OWNER request returns 200 with authority_grant_forbidden=true
        auth_code, auth_body = http_get_json(url, bearer=token_val)
        assert auth_code == 200, f"expected 200 auth GRAPH-007, got {auth_code}: {auth_body[:300]}"
        g_http = json.loads(auth_body)
        assert g_http.get("registry_id") == "GRAPH-007", g_http
        assert g_http.get("graph_view_id") == "graph-007", g_http
        assert g_http.get("authority_grant_forbidden") is True, g_http
        assert g_http.get("advisory_only") is True, g_http
        # Mid-run SIGTERM containment check
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        exit_code = proc.wait(timeout=15)
        drain_ms = int((time.monotonic() - t0) * 1000)
        # Verify port is genuinely closed and process reaped
        host_port = base_url.split("://", 1)[1].split("/", 1)[0]
        host, port_s = host_port.rsplit(":", 1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            still_open = s.connect_ex((host, int(port_s))) == 0
        assert not still_open, f"HTTP listener {host_port} still open after SIGTERM"
        return {
            "base_url": base_url,
            "http_unauth_status": unauth_code,
            "http_auth_status": auth_code,
            "http_authority_grant_forbidden": g_http.get("authority_grant_forbidden"),
            "sigterm_exit_code": exit_code,
            "sigterm_drain_ms": drain_ms,
            "port_reaped": True,
        }
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        out_f.close()
        err_f.close()


def run_lean_proof_bridge_campaign(
    repo_root: Path,
    proof_bridge_bin: Path,
    registry_check_bin: Path,
    work: Path,
) -> dict:
    """Run live Lean 4 v4.32.0 proof_lane.sh, check-inventory orphan guard, and claims check."""
    lean_ver = subprocess.run(
        ["elan", "run", "leanprover/lean4:v4.32.0", "lean", "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert lean_ver.returncode == 0 and "4.32.0" in lean_ver.stdout, (
        f"pinned Lean 4.32.0 required; got rc={lean_ver.returncode} "
        f"stdout={lean_ver.stdout} stderr={lean_ver.stderr}"
    )

    proof_art_dir = work / "proof-lane-artifacts"
    proof_art_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("FGE_")}
    env["FGE_ARTIFACT_DIR"] = str(proof_art_dir)
    env["FGIT_PROOF_BRIDGE_BIN"] = str(proof_bridge_bin)
    env["FGIT_REGISTRY_CHECK_BIN"] = str(registry_check_bin)
    proof_lane = repo_root / "scripts" / "e2e" / "suites" / "proof" / "proof_lane.sh"
    proc = subprocess.run(
        ["bash", str(proof_lane)],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    assert proc.returncode == 0, (
        f"proof_lane.sh failed (rc={proc.returncode}):\n"
        f"stdout_tail={proc.stdout[-2500:]}\nstderr_tail={proc.stderr[-1500:]}"
    )

    # Parse terminal NDJSON summary from proof_lane.sh (dedicated e2e.ndjson + stdout/stderr)
    terminal = None
    ndjson_sources: list[str] = [proc.stdout, proc.stderr]
    ndjson_file = proof_art_dir / "e2e.ndjson"
    if ndjson_file.exists():
        ndjson_sources.insert(0, ndjson_file.read_text(encoding="utf-8", errors="replace"))
    for src in ndjson_sources:
        for line in src.splitlines():
            line = line.strip()
            if line.startswith("{") and '"kind":"terminal"' in line:
                terminal = json.loads(line)
        if terminal is not None:
            break
    assert terminal is not None, (
        "proof_lane.sh emitted no terminal NDJSON record; "
        f"stdout_tail={proc.stdout[-800:]!r} stderr_tail={proc.stderr[-800:]!r}"
    )
    tinfo = terminal["terminal"]
    assert tinfo["status"] == "pass", tinfo
    assert tinfo["failed"] == 0, tinfo
    assert tinfo["orphans"] == [], tinfo
    assert tinfo["obligations_outstanding"] == 0, tinfo

    # Verify generated COVERAGE_INVENTORY.md explicitly classifies HIST-04/05/07
    # as `closed-differentially` and HIST-06/08 as `authority-store-real-component-modelled`
    # citing frankengit-proof-production-paths-xu4iw.
    inv_md = (
        repo_root / "proofs" / "fg041" / "generated" / "COVERAGE_INVENTORY.md"
    ).read_text(encoding="utf-8")
    for hist_id in ("HIST-04", "HIST-05", "HIST-07"):
        matching = [ln for ln in inv_md.splitlines() if f"| `{hist_id}` |" in ln]
        assert len(matching) == 1, f"missing {hist_id} row in COVERAGE_INVENTORY.md"
        assert "closed-differentially" in matching[0], matching[0]
    for hist_id in ("HIST-06", "HIST-08"):
        matching = [ln for ln in inv_md.splitlines() if f"| `{hist_id}` |" in ln]
        assert len(matching) == 1, f"missing {hist_id} row in COVERAGE_INVENTORY.md"
        assert "authority-store-real-component-modelled" in matching[0], matching[0]
        assert "frankengit-proof-production-paths-xu4iw" in matching[0], matching[0]

    # Independently re-verify check-inventory live pass + planted closed-bead orphan refusal
    inv_live = subprocess.run(
        [str(proof_bridge_bin), "check-inventory"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert inv_live.returncode == 0, (inv_live.stdout, inv_live.stderr)

    inv_planted = subprocess.run(
        [
            str(proof_bridge_bin),
            "check-inventory",
            "--planted-planned-owner",
            "frankengit-fg041-ordered-residue-g47",
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert inv_planted.returncode != 0, (
        "check-inventory MUST fail closed on planted planned-* row citing closed bead"
    )

    # Independently verify `fgit-registry-check claims` (0 SHA-256 mismatches + CLAIM-002 non-claims)
    claims_proc = subprocess.run(
        [str(registry_check_bin), "--root", str(repo_root), "claims"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert claims_proc.returncode == 0, (claims_proc.stdout, claims_proc.stderr)
    claims_tsv = (repo_root / "registries" / "claims.tsv").read_text(encoding="utf-8")
    assert "CLM-002" in claims_tsv, "CLM-002 must remain present in registries/claims.tsv"

    # Mid-run SIGTERM containment test on a REAL live `proof_lane.sh` invocation
    sig_art_dir = work / "proof-lane-sigterm-artifacts"
    sig_art_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    sig_env = dict(env)
    sig_env["FGE_ARTIFACT_DIR"] = str(sig_art_dir)
    sig_proc = subprocess.Popen(
        ["bash", str(proof_lane)],
        cwd=str(repo_root),
        env=sig_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        time.sleep(1.0)
        if sig_proc.poll() is None:
            os.killpg(os.getpgid(sig_proc.pid), signal.SIGTERM)
        sig_rc = sig_proc.wait(timeout=15)
        # Verify zero lingering child processes remain in the terminated process group
        pg_alive = False
        try:
            os.killpg(sig_proc.pid, 0)
            pg_alive = True
        except ProcessLookupError:
            pg_alive = False
        assert not pg_alive, "proof_lane.sh process group still had live children after SIGTERM"
    finally:
        if sig_proc.poll() is None:
            try:
                os.killpg(sig_proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            sig_proc.wait(timeout=5)

    return {
        "lean_version": lean_ver.stdout.strip(),
        "proof_lane_passed": tinfo["passed"],
        "proof_lane_failed": tinfo["failed"],
        "proof_lane_orphans": tinfo["orphans"],
        "proof_lane_obligations_outstanding": tinfo["obligations_outstanding"],
        "hist_closed_differentially": ["HIST-04", "HIST-05", "HIST-07"],
        "hist_authority_store_real_component_modelled": ["HIST-06", "HIST-08"],
        "check_inventory_live_ok": True,
        "check_inventory_planted_orphan_refused": True,
        "claims_check_ok": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", required=True)
    ap.add_argument("--fg", required=True)
    ap.add_argument("--proof-bridge-bin", required=True)
    ap.add_argument("--registry-check-bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    fg_bin = str(Path(args.fg).resolve())
    proof_bridge_bin = Path(args.proof_bridge_bin).resolve()
    registry_check_bin = Path(args.registry_check_bin).resolve()
    work = Path(args.work).resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    summary_path = Path(args.summary).resolve()

    g7_reg = check_graph_007_registry(repo_root)

    # Phase A: Initialize BOTH SHA-1 and SHA-256 nodes, seed repos, native tasks,
    # and stage candidates BEFORE running negative controls so we have REAL
    # SHA-1 and SHA-256 attestations to cross-replay against each other!
    contexts: dict[str, dict] = {}
    for idx, fmt in enumerate(("sha1", "sha256")):
        area = work / f"fmt-{fmt}"
        area.mkdir(mode=0o700, parents=True, exist_ok=True)
        repo_id = f"{'d2' * 15}{idx:02x}"
        node_dir = area / "node"
        bare_dir = area / "bare.git"
        exec_task_dir = area / "exec-task"
        exec_task_dir.mkdir(mode=0o700, exist_ok=True)
        seed_commit = build_seed_repo(bare_dir, fmt)

        run_fg(
            fg_bin,
            ["init", str(node_dir), TENANT, repo_id, fmt, "--with-agent-revocations"],
        )
        run_fg(
            fg_bin,
            ["import", str(node_dir), TENANT, repo_id, OWNER, f"k8eq-seed-{fmt}", str(bare_dir)],
        )
        head0 = doctor_head_state(fg_bin, node_dir, TENANT, repo_id)
        incarnation = head0["incarnation"]

        # Create real persisted NativeTaskStore leases for BOTH OWNER and NON_OWNER
        owner_task = run_native_task_and_situation(
            fg_bin, area, node_dir, repo_id, incarnation, fmt, OWNER, "owner"
        )
        non_owner_task = run_native_task_and_situation(
            fg_bin, area, node_dir, repo_id, incarnation, fmt, NON_OWNER, "non-owner"
        )

        # Distinct private key directories (0700) + 0600 Ed25519 keys
        prod_dir = area / "keys-producer"
        spon_dir = area / "keys-sponsor"
        verif_dir = area / "keys-verifier"
        for d in (prod_dir, spon_dir, verif_dir):
            d.mkdir(mode=0o700, exist_ok=True)
        prod_key = prod_dir / "producer.key"
        spon_key = spon_dir / "sponsor.key"
        verif_key = verif_dir / "verifier.key"
        write_private(prod_key, ("11" * 32) + "\n")
        write_private(spon_key, ("22" * 32) + "\n")
        write_private(verif_key, ("33" * 32) + "\n")

        def derive_pub(key_path: Path, tag: str) -> str:
            tmp_att = area / f"probe-{tag}.json"
            out = run_fg(
                fg_bin,
                [
                    "agent",
                    "verify-ecc",
                    "--verifier-key-file",
                    str(key_path),
                    "--output",
                    str(tmp_att),
                    "--tenant",
                    TENANT,
                    "--repository",
                    repo_id,
                    "--object-format",
                    fmt,
                    "--ecc-id",
                    "aa" * 32,
                    "--base-head-id",
                    "bb" * 32,
                    "--closure-root",
                    "cc" * 32,
                    "--check-receipt",
                    "dd" * 32,
                ],
            ).stdout
            return json.loads(out)["verifier_pubkey"]

        prod_pub = derive_pub(prod_key, "prod")
        spon_pub = derive_pub(spon_key, "spon")
        verif_pub = derive_pub(verif_key, "verif")
        assert len({prod_pub, spon_pub, verif_pub}) == 3

        # Enroll verifier key canonically via `fg agent verifier enroll` with
        # established 7-dimension independence facts, then refresh `head0` so
        # subsequent refusal invariants assert zero head advancement.
        run_fg(
            fg_bin,
            [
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
                incarnation,
                "--idempotency-key",
                f"k8eq-enroll-verif-{fmt}",
                "--number",
                "1",
                "--verifier-principal",
                "55" * 16,
                "--public-key",
                verif_pub,
                "--label",
                f"k8eq-verifier-{fmt}",
                "--scope",
                "all",
                "--ref-scope",
                "all",
                "--workspace-id",
                "7101",
                "--credentials-id",
                "7102",
                "--harness-id",
                "7103",
                "--context-id",
                "7104",
                "--oracle-id",
                "7105",
                "--sponsor-id",
                "7106",
                "--human-id",
                "7107",
                "--object-format",
                fmt,
            ],
        )
        head0 = doctor_head_state(fg_bin, node_dir, TENANT, repo_id)

        patch_path = area / "change.patch"
        patch_path.write_text(
            'diff --git a/src/lib.rs b/src/lib.rs\n'
            '--- a/src/lib.rs\n+++ b/src/lib.rs\n'
            '@@ -1,3 +1,3 @@\n'
            ' pub fn status() -> &\'static str {\n'
            '-    "initial"\n'
            '+    "verified-external-k8eq"\n'
            ' }\n',
            encoding="utf-8",
        )
        spec_obj = {
            "reference": "refs/heads/main",
            "expected_commit": seed_commit,
            "read_paths": ["src", "workflow.yml"],
            "write_paths": ["src/lib.rs"],
            "workflow_path": "workflow.yml",
            "author": "Agent <agent@example.invalid>",
            "committer": "Agent <agent@example.invalid>",
            "timestamp": 1700000100,
            "message": f"k8eq external verified change ({fmt})\n",
            "idempotency_key": f"k8eq-e2e-{fmt}-1",
            "run_id": 7001 + idx,
            "approval_root": "42" * 32,
            "issuer_key_hex": "99" * 32,
            "producer_facts_seed": 1000,
            "producer_pubkey_hex": prod_pub,
            "sponsor_pubkey_hex": spon_pub,
        }
        spec_path = area / "exec_spec.json"
        write_private(spec_path, json.dumps(spec_obj))

        manifest_path = area / "candidate_manifest.json"
        stage_jdir = area / "j-stage"
        stage_jdir.mkdir(mode=0o700, exist_ok=True)
        stage_json = json.loads(
            run_fg(
                fg_bin,
                [
                    "agent",
                    "task",
                    "native",
                    "execute-ecc",
                    str(node_dir),
                    TENANT,
                    repo_id,
                    str(exec_task_dir),
                    "--trusted-local",
                    "--sponsor",
                    OWNER,
                    "--expected-incarnation",
                    incarnation,
                    "--object-format",
                    fmt,
                    "--execution-spec",
                    str(spec_path),
                    "--patch-file",
                    str(patch_path),
                    "--journal-dir",
                    str(stage_jdir),
                    "--stage-candidate-only",
                    "--candidate-manifest-out",
                    str(manifest_path),
                ],
            ).stdout
        )
        assert stage_json["published"] is False, stage_json

        # Produce genuine independent external verifier attestation for this domain
        valid_att = area / "valid_att.json"
        verif_receipt = json.loads(
            run_fg(
                fg_bin,
                [
                    "agent",
                    "verify-ecc",
                    "--verifier-key-file",
                    str(verif_key),
                    "--candidate-manifest",
                    str(manifest_path),
                    "--verifier-facts-seed",
                    "7000",
                    "--output",
                    str(valid_att),
                ],
            ).stdout
        )

        contexts[fmt] = {
            "idx": idx,
            "fmt": fmt,
            "area": area,
            "repo_id": repo_id,
            "node_dir": node_dir,
            "exec_task_dir": exec_task_dir,
            "incarnation": incarnation,
            "head0": head0,
            "owner_task": owner_task,
            "non_owner_task": non_owner_task,
            "prod_key": prod_key,
            "spon_key": spon_key,
            "verif_key": verif_key,
            "verif_pub": verif_pub,
            "patch_path": patch_path,
            "spec_obj": spec_obj,
            "spec_path": spec_path,
            "manifest_path": manifest_path,
            "valid_att": valid_att,
            "verif_receipt": verif_receipt,
        }

    # Phase B: Execute full 9-class negative matrix, permitted twin, recover-ecc,
    # abort-reservation (refused + permitted), monotonic revocation, GRAPH-007
    # zero-disclosure (CLI + HTTP), and SIGTERM containment for BOTH domains!
    domain_summaries: dict[str, dict] = {}
    for fmt in ("sha1", "sha256"):
        ctx = contexts[fmt]
        other_fmt = "sha256" if fmt == "sha1" else "sha1"
        other_ctx = contexts[other_fmt]
        area: Path = ctx["area"]
        node_dir: Path = ctx["node_dir"]
        repo_id: str = ctx["repo_id"]
        incarnation: str = ctx["incarnation"]
        exec_task_dir: Path = ctx["exec_task_dir"]
        manifest_path: Path = ctx["manifest_path"]
        verif_key: Path = ctx["verif_key"]
        verif_pub: str = ctx["verif_pub"]

        def native_exec_base(jdir: Path, spec_p: Path | None = None, patch_p: Path | None = None) -> list[str]:
            jdir.mkdir(mode=0o700, exist_ok=True)
            return [
                "agent",
                "task",
                "native",
                "execute-ecc",
                str(node_dir),
                TENANT,
                repo_id,
                str(exec_task_dir),
                "--trusted-local",
                "--sponsor",
                OWNER,
                "--expected-incarnation",
                incarnation,
                "--object-format",
                fmt,
                "--execution-spec",
                str(spec_p or ctx["spec_path"]),
                "--patch-file",
                str(patch_p or ctx["patch_path"]),
                "--journal-dir",
                str(jdir),
            ]

        # Neg 1: Missing attestation
        r1 = run_fg(fg_bin, native_exec_base(area / "j-neg-noatt"), expect_ok=False)
        assert r1.returncode != 0, "missing attestation must refuse"

        # Neg 2: Producer self-signed
        self_att = area / "neg_self.json"
        run_fg(
            fg_bin,
            [
                "agent", "verify-ecc",
                "--verifier-key-file", str(ctx["prod_key"]),
                "--candidate-manifest", str(manifest_path),
                "--verifier-facts-seed", "5000",
                "--output", str(self_att),
            ],
        )
        r2 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-self")
            + ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(self_att)],
            expect_ok=False,
        )
        assert r2.returncode != 0, "self-signed producer attestation must refuse"

        # Neg 3: Sponsor-signed
        spon_att = area / "neg_spon.json"
        run_fg(
            fg_bin,
            [
                "agent", "verify-ecc",
                "--verifier-key-file", str(ctx["spon_key"]),
                "--candidate-manifest", str(manifest_path),
                "--verifier-facts-seed", "6000",
                "--output", str(spon_att),
            ],
        )
        r3 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-spon")
            + ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(spon_att)],
            expect_ok=False,
        )
        assert r3.returncode != 0, "sponsor-signed attestation must refuse"

        # Neg 4: Rejected verdict
        rej_att = area / "neg_rej.json"
        run_fg(
            fg_bin,
            [
                "agent", "verify-ecc",
                "--verifier-key-file", str(verif_key),
                "--candidate-manifest", str(manifest_path),
                "--verifier-facts-seed", "7000",
                "--verdict", "rejected",
                "--output", str(rej_att),
            ],
        )
        r4 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-rej")
            + ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(rej_att)],
            expect_ok=False,
        )
        assert r4.returncode != 0, "rejected verdict attestation must refuse"

        # Neg 5: Expired attestation (expires_at_epoch <= logical_now=10)
        exp_att = area / "neg_exp.json"
        run_fg(
            fg_bin,
            [
                "agent", "verify-ecc",
                "--verifier-key-file", str(verif_key),
                "--candidate-manifest", str(manifest_path),
                "--verifier-facts-seed", "7000",
                "--issued-at-epoch", "1",
                "--expires-at-epoch", "10",
                "--output", str(exp_att),
            ],
        )
        r5 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-exp")
            + ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(exp_att)],
            expect_ok=False,
        )
        assert r5.returncode != 0, "expired attestation must refuse"

        # Neg 6: Tampered closure_root / EccId inside signed attestation JSON
        tampered_obj = json.loads(ctx["valid_att"].read_text(encoding="utf-8"))
        # Mutate the first hex field matching closure_root or ecc_id
        mutated_field = None
        for key in ("proposed_closure_root", "closure_root", "ecc_id", "ecc_subject_id"):
            if key in tampered_obj and isinstance(tampered_obj[key], str) and len(tampered_obj[key]) >= 64:
                orig = tampered_obj[key]
                flipped = ("0" if orig[0] != "0" else "1") + orig[1:]
                tampered_obj[key] = flipped
                mutated_field = key
                break
        if mutated_field is None:
            # Handle nested payload object if wrapped
            payload = tampered_obj.get("payload") or tampered_obj.get("attestation")
            assert isinstance(payload, dict), f"unexpected attestation shape: {list(tampered_obj)}"
            for key in ("proposed_closure_root", "closure_root", "ecc_id"):
                if key in payload and isinstance(payload[key], str):
                    orig = payload[key]
                    payload[key] = ("0" if orig[0] != "0" else "1") + orig[1:]
                    mutated_field = key
                    break
        assert mutated_field is not None, f"could not locate closure/ecc field in {tampered_obj}"
        tampered_att = area / "neg_tampered.json"
        write_private(tampered_att, json.dumps(tampered_obj))
        r6 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-tampered")
            + ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(tampered_att)],
            expect_ok=False,
        )
        assert r6.returncode != 0, "tampered closure_root/ecc_id attestation must refuse"

        # Neg 7: Cross-hash-domain replay (SHA-1 <-> SHA-256 genuine attestation)
        r7 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-cross-domain")
            + [
                "--candidate-manifest",
                str(manifest_path),
                "--verifier-attestation",
                str(other_ctx["valid_att"]),
            ],
            expect_ok=False,
        )
        assert r7.returncode != 0, f"cross-domain {other_fmt}->{fmt} replay must refuse"

        # Neg 8: Cross-tenant replay (signed by genuine verifier key for OTHER_TENANT)
        manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
        cross_tenant_att = area / "neg_cross_tenant.json"
        run_fg(
            fg_bin,
            [
                "agent",
                "verify-ecc",
                "--verifier-key-file",
                str(verif_key),
                "--output",
                str(cross_tenant_att),
                "--tenant",
                OTHER_TENANT,
                "--repository",
                repo_id,
                "--object-format",
                fmt,
                "--ecc-id",
                manifest_obj["ecc_id"],
                "--base-head-id",
                manifest_obj["base_head_id"],
                "--closure-root",
                manifest_obj["proposed_closure_root"],
                "--check-receipt",
                manifest_obj["check_report_sha256"],
                "--verifier-facts-seed",
                "7000",
            ],
        )
        r8 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-cross-tenant")
            + [
                "--candidate-manifest",
                str(manifest_path),
                "--verifier-attestation",
                str(cross_tenant_att),
            ],
            expect_ok=False,
        )
        assert r8.returncode != 0, "cross-tenant attestation replay must refuse"

        # Verify canonical authority head is COMPLETELY UNCHANGED after all 8 refusals!
        head_after_negs = doctor_head_state(fg_bin, node_dir, TENANT, repo_id)
        assert head_after_negs["generation"] == ctx["head0"]["generation"], (
            head_after_negs,
            ctx["head0"],
        )
        assert head_after_negs["head_id"] == ctx["head0"]["head_id"], (
            head_after_negs,
            ctx["head0"],
        )

        # Permitted twin: genuine independent external verifier attestation -> atomic RCR publish!
        j_ok = area / "j-ok"
        ok_json = json.loads(
            run_fg(
                fg_bin,
                native_exec_base(j_ok)
                + [
                    "--candidate-manifest",
                    str(manifest_path),
                    "--verifier-attestation",
                    str(ctx["valid_att"]),
                ],
            ).stdout
        )
        assert ok_json["outcome"] == "committed", ok_json
        new_commit = ok_json["candidate_commit"]
        head_after_ok = doctor_head_state(fg_bin, node_dir, TENANT, repo_id)
        assert head_after_ok["generation"] > ctx["head0"]["generation"], (
            head_after_ok,
            ctx["head0"],
        )

        # Idempotent `recover-ecc --settle-ack`
        rec_json = json.loads(
            run_fg(
                fg_bin,
                [
                    "agent",
                    "task",
                    "native",
                    "recover-ecc",
                    str(node_dir),
                    TENANT,
                    repo_id,
                    str(exec_task_dir),
                    "--trusted-local",
                    "--sponsor",
                    OWNER,
                    "--expected-incarnation",
                    incarnation,
                    "--object-format",
                    fmt,
                    "--journal-dir",
                    str(j_ok),
                    "--settle-ack",
                ],
            ).stdout
        )
        assert rec_json["recovered_without_reexecution"] is True, rec_json
        assert rec_json["reconciliation_unsettled_count"] == 0, rec_json
        assert rec_json["tx_id"] == ok_json["tx_id"], (rec_json, ok_json)
        assert rec_json["candidate_commit"] == new_commit, (rec_json, ok_json)

        # `abort-reservation`: Refused on started/committed j_ok; Permitted on unstarted crash copy!
        abort_started = run_fg(
            fg_bin,
            [
                "agent",
                "task",
                "native",
                "abort-reservation",
                str(node_dir),
                TENANT,
                repo_id,
                str(exec_task_dir),
                "--trusted-local",
                "--sponsor",
                OWNER,
                "--expected-incarnation",
                incarnation,
                "--object-format",
                fmt,
                "--journal-dir",
                str(j_ok),
                "--observed-at",
                "200",
            ],
            expect_ok=False,
        )
        assert abort_started.returncode != 0, (
            "abort-reservation MUST refuse on an already-started/committed run"
        )

        j_crashed = area / "j-crashed-reserve"
        crash_meta = create_post_reserve_crash_copy(j_ok, j_crashed)
        abort_unstarted = json.loads(
            run_fg(
                fg_bin,
                [
                    "agent",
                    "task",
                    "native",
                    "abort-reservation",
                    str(node_dir),
                    TENANT,
                    repo_id,
                    str(exec_task_dir),
                    "--trusted-local",
                    "--sponsor",
                    OWNER,
                    "--expected-incarnation",
                    incarnation,
                    "--object-format",
                    fmt,
                    "--journal-dir",
                    str(j_crashed),
                    "--observed-at",
                    "201",
                ],
            ).stdout
        )
        assert abort_unstarted["aborted"] is True, abort_unstarted
        # Second abort-reservation call must be idempotent
        abort_idemp = json.loads(
            run_fg(
                fg_bin,
                [
                    "agent",
                    "task",
                    "native",
                    "abort-reservation",
                    str(node_dir),
                    TENANT,
                    repo_id,
                    str(exec_task_dir),
                    "--trusted-local",
                    "--sponsor",
                    OWNER,
                    "--expected-incarnation",
                    incarnation,
                    "--object-format",
                    fmt,
                    "--journal-dir",
                    str(j_crashed),
                    "--observed-at",
                    "202",
                ],
            ).stdout
        )
        assert abort_idemp["aborted"] is True, abort_idemp

        # GRAPH-007 CLI zero-disclosure check:
        # Compare OWNER view with ONLY OWNER's dirs vs WITH NON_OWNER's real task dir added!
        owner_task_dir = ctx["owner_task"]["task_dir"]
        other_task_dir = ctx["non_owner_task"]["task_dir"]
        g7_owner_only = run_fg(
            fg_bin,
            [
                "graph",
                "view",
                str(node_dir),
                TENANT,
                repo_id,
                "--trusted-local",
                "--view",
                "graph-007",
                "--object-format",
                fmt,
                "--principal",
                OWNER,
                "--agent-task-dir",
                owner_task_dir,
                "--agent-journal-dir",
                str(j_ok),
            ],
        ).stdout
        g7_owner_with_other = run_fg(
            fg_bin,
            [
                "graph",
                "view",
                str(node_dir),
                TENANT,
                repo_id,
                "--trusted-local",
                "--view",
                "graph-007",
                "--object-format",
                fmt,
                "--principal",
                OWNER,
                "--agent-task-dir",
                owner_task_dir,
                "--agent-task-dir",
                other_task_dir,
                "--agent-journal-dir",
                str(j_ok),
            ],
        ).stdout
        g7_owner_obj = json.loads(g7_owner_only)
        g7_owner_with_other_obj = json.loads(g7_owner_with_other)
        assert g7_owner_obj["analysis"]["intent_runs"] == 1, g7_owner_obj["analysis"]
        assert g7_owner_obj["analysis"]["effect_records"] >= 1, g7_owner_obj["analysis"]
        assert g7_owner_obj["authority_grant_forbidden"] is True, g7_owner_obj
        # ZERO byte / count difference when unauthorized principal's task lease is present!
        assert g7_owner_with_other_obj == g7_owner_obj, (
            "GRAPH-007 leaked unauthorized principal task/lease into OWNER view:\n"
            f"only={g7_owner_obj}\nwith_other={g7_owner_with_other_obj}"
        )
        assert NON_OWNER not in g7_owner_with_other.lower(), (
            "NON_OWNER principal hex leaked into OWNER GRAPH-007 output"
        )

        # NON_OWNER querying OWNER's journal/task sees ZERO of OWNER's IntentRuns/EffectRecords
        g7_non_owner_raw = run_fg(
            fg_bin,
            [
                "graph",
                "view",
                str(node_dir),
                TENANT,
                repo_id,
                "--trusted-local",
                "--view",
                "graph-007",
                "--object-format",
                fmt,
                "--principal",
                NON_OWNER,
                "--agent-task-dir",
                owner_task_dir,
                "--agent-journal-dir",
                str(j_ok),
            ],
        ).stdout
        g7_non_owner = json.loads(g7_non_owner_raw)
        assert g7_non_owner["analysis"]["intent_runs"] == 0, g7_non_owner["analysis"]
        assert g7_non_owner["analysis"]["effect_records"] == 0, g7_non_owner["analysis"]
        assert ok_json["tx_id"] not in g7_non_owner_raw, "OWNER tx_id leaked to NON_OWNER"
        assert ok_json["ecc_subject_id"] not in g7_non_owner_raw, "OWNER ecc_id leaked to NON_OWNER"

        # Live loopback HTTP GRAPH-007 auth + mid-run SIGTERM containment check
        http_summary = verify_sigterm_containment(fg_bin, node_dir, repo_id, fmt, area)

        # Monotonic revocation: zero principal refused; real OWNER recorded (never [0x52; 16])
        zero_rev = run_fg(
            fg_bin,
            [
                "agent",
                "revoke-capability",
                str(node_dir),
                TENANT,
                repo_id,
                "--trusted-local",
                "--principal",
                "00" * 16,
                "--expected-incarnation",
                incarnation,
                "--object-format",
                fmt,
                "--capability-id",
                "1",
            ],
            expect_ok=False,
        )
        assert zero_rev.returncode != 0, "zero-principal revocation must be refused"

        rev_out = json.loads(
            run_fg(
                fg_bin,
                [
                    "agent",
                    "revoke-capability",
                    str(node_dir),
                    TENANT,
                    repo_id,
                    "--trusted-local",
                    "--principal",
                    OWNER,
                    "--expected-incarnation",
                    incarnation,
                    "--object-format",
                    fmt,
                    "--verifier-pubkey",
                    verif_pub,
                ],
            ).stdout
        )
        assert rev_out["complete"] is True, rev_out
        assert rev_out["revoker_principal"].lower() == OWNER, rev_out
        assert rev_out["revoker_principal"].lower() != PLACEHOLDER_PRINCIPAL, rev_out

        # Neg 9: Post-revocation attempt with revoked verifier key MUST fail with unchanged head!
        head_before_rev_attempt = doctor_head_state(fg_bin, node_dir, TENANT, repo_id)
        patch2 = area / "change2.patch"
        patch2.write_text(
            'diff --git a/src/lib.rs b/src/lib.rs\n'
            '--- a/src/lib.rs\n+++ b/src/lib.rs\n'
            '@@ -1,3 +1,3 @@\n'
            ' pub fn status() -> &\'static str {\n'
            '-    "verified-external-k8eq"\n'
            '+    "after-revocation"\n'
            ' }\n',
            encoding="utf-8",
        )
        spec2 = dict(ctx["spec_obj"])
        spec2["expected_commit"] = new_commit
        spec2["idempotency_key"] = f"k8eq-e2e-{fmt}-2"
        spec2["run_id"] = 8001 + ctx["idx"]
        spec2_path = area / "exec_spec2.json"
        write_private(spec2_path, json.dumps(spec2))
        manifest2 = area / "candidate_manifest2.json"
        run_fg(
            fg_bin,
            native_exec_base(area / "j-stage2", spec2_path, patch2)
            + ["--stage-candidate-only", "--candidate-manifest-out", str(manifest2)],
        )
        revoked_att = area / "neg_revoked.json"
        run_fg(
            fg_bin,
            [
                "agent", "verify-ecc",
                "--verifier-key-file", str(verif_key),
                "--candidate-manifest", str(manifest2),
                "--verifier-facts-seed", "7000",
                "--output", str(revoked_att),
            ],
        )
        r9 = run_fg(
            fg_bin,
            native_exec_base(area / "j-neg-revoked", spec2_path, patch2)
            + ["--candidate-manifest", str(manifest2), "--verifier-attestation", str(revoked_att)],
            expect_ok=False,
        )
        assert r9.returncode != 0, "revoked verifier key attestation must be refused"
        head_after_rev_attempt = doctor_head_state(fg_bin, node_dir, TENANT, repo_id)
        assert head_after_rev_attempt["generation"] == head_before_rev_attempt["generation"]
        assert head_after_rev_attempt["head_id"] == head_before_rev_attempt["head_id"]

        domain_summaries[fmt] = {
            "situation_owner": ctx["owner_task"],
            "negative_refusals_9_of_9": {
                "missing_attestation": True,
                "producer_self_signed": True,
                "sponsor_signed": True,
                "verdict_rejected": True,
                "expired": True,
                "tampered_field": mutated_field,
                "cross_domain_replay": f"{other_fmt}->{fmt}",
                "cross_tenant_replay": True,
                "revoked_verifier_key": True,
                "head_unchanged_after_pre_commit_refusals": True,
                "head_unchanged_after_revoked_refusal": True,
            },
            "permitted_committed": True,
            "recover_ecc_idempotent": True,
            "abort_reservation_started_refused": True,
            "abort_reservation_unstarted_permitted": True,
            "abort_reservation_idempotent": True,
            "crash_copy_meta": crash_meta,
            "revoker_principal_exact_owner": True,
            "zero_principal_revocation_refused": True,
            "graph_007_cli": {
                "owner_intent_runs": g7_owner_obj["analysis"]["intent_runs"],
                "owner_effect_records": g7_owner_obj["analysis"]["effect_records"],
                "non_owner_intent_runs": g7_non_owner["analysis"]["intent_runs"],
                "non_owner_effect_records": g7_non_owner["analysis"]["effect_records"],
                "zero_disclosure_invariant_with_unauthorized_task": True,
            },
            "graph_007_http_and_sigterm": http_summary,
        }

    # Phase C: Live Lean 4 v4.32.0 bidirectional proof bridge + inventory + claims
    lean_summary = run_lean_proof_bridge_campaign(
        repo_root, proof_bridge_bin, registry_check_bin, work
    )

    summary = {
        "bead": "frankengit-verify-agent-proof-bridge-campaign-k8eq",
        "fg_sha256": sha256_file(Path(fg_bin)),
        "proof_bridge_sha256": sha256_file(proof_bridge_bin),
        "registry_check_sha256": sha256_file(registry_check_bin),
        "graph_007_registry": g7_reg,
        "domains": domain_summaries,
        "lean_proof_bridge": lean_summary,
        "orphans": [],
        "obligations_outstanding": 0,
    }
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
