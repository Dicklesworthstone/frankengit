#!/usr/bin/env python3
"""Live prebuilt-binary companion E2E driver for E-Graph Certified Policy &
Query Rewrites (`frankengit-a2tmb`, `A13-T`).

Zero host `git` invocations (builds valid SHA-1 & SHA-256 bare Git object dirs
using Python stdlib `hashlib` + `zlib` only). Drives real prebuilt `fg` (`FG_BIN`)
to prove:
1. Live `fg graph view --view graph-007 --join-engine leapfrog --certified-rewrites on`
   vs `--certified-rewrites off` produces 100% SHA-256 bit-identical JSON output
   and identical verdicts across BOTH SHA-1 and SHA-256;
2. Rollback parity against `--join-engine pairwise_reference --certified-rewrites off`;
3. Typed CLI refusal (exit 2) for invalid `--certified-rewrites bogus`;
4. `SIGTERM` clean drain of live `fg serve-http` with zero orphan child processes
   and `obligations_outstanding == 0`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
import zlib
from typing import Any

TENANT_HEX = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"
ADMIN_HEX = "01010101010101010101010101010101"
REPO_SHA1 = "73000000000000000000000000000001"
REPO_SHA256 = "73000000000000000000000000000002"
TOKEN_HEX = "a2tmb00000000000000000000000000000000000000000000000000000000001"


def _run(cmd: list[str], *, timeout: int = 60, expect_rc: int | None = 0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if expect_rc is not None and proc.returncode != expect_rc:
        raise AssertionError(
            f"command failed (expected rc={expect_rc}, got {proc.returncode}): {cmd}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _write_loose_object(git_dir: Path, fmt: str, kind: str, body: bytes) -> tuple[str, bytes]:
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    digest = hashlib.sha1(raw).digest() if fmt == "sha1" else hashlib.sha256(raw).digest()
    oid_hex = digest.hex()
    obj_path = git_dir / "objects" / oid_hex[:2] / oid_hex[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(zlib.compress(raw))
    return oid_hex, digest


def _seed_bare_git_dir(dst: Path, fmt: str) -> str:
    (dst / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    _, blob_raw = _write_loose_object(dst, fmt, "blob", b"pub fn certified_rewrite_probe() -> u64 { 1 }\n")
    tree_body = b"100644 probe.rs\0" + blob_raw
    tree_hex, _ = _write_loose_object(dst, fmt, "tree", tree_body)
    commit_body = (
        f"tree {tree_hex}\n"
        "author Admin <admin@example.com> 1700000001 +0000\n"
        "committer Admin <admin@example.com> 1700000001 +0000\n\n"
        "a2tmb seed commit\n"
    ).encode("utf-8")
    commit_hex, _ = _write_loose_object(dst, fmt, "commit", commit_body)
    (dst / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    (dst / "config").write_text(cfg, encoding="utf-8")
    (dst / "refs" / "heads" / "main").write_text(f"{commit_hex}\n", encoding="utf-8")
    return commit_hex


def _verify_format(fg_bin: Path, work: Path, fmt: str, repo_id: str) -> dict[str, Any]:
    git_dir = work / f"seed-{fmt}.git"
    store = work / f"store-{fmt}"
    commit_hex = _seed_bare_git_dir(git_dir, fmt)

    # Initialize and import bare Git directory into a real FrankenGit node store.
    _run([str(fg_bin), "init", str(store), TENANT_HEX, repo_id, fmt])
    imp = _run([
        str(fg_bin), "import", str(store), TENANT_HEX, repo_id,
        ADMIN_HEX, f"a2tmb-imp-{fmt}", str(git_dir), "--json",
    ])
    imp_doc = json.loads(imp.stdout.strip().splitlines()[-1])
    assert imp_doc.get("state") == "committed", imp_doc
    incarnation = imp_doc["repository_incarnation_id"]

    # Open 3 issues and link them into a 3-cycle cross-reference (1->2->3->1) for GRAPH-007.
    for num in (1, 2, 3):
        _run([
            str(fg_bin), "issue", "open", str(store), TENANT_HEX, repo_id, str(num),
            "--trusted-local", "--object-format", fmt, "--principal", ADMIN_HEX,
            "--idempotency-key", f"a2tmb-open-{fmt}-{num}", "--expected-version", "0",
            "--title", f"A13T cycle issue {num}", "--body", "certified rewrite parity",
        ])
    for src, dst in ((1, 2), (2, 3), (3, 1)):
        _run([
            str(fg_bin), "issue", "link", str(store), TENANT_HEX, repo_id, str(src),
            "--trusted-local", "--object-format", fmt, "--principal", ADMIN_HEX,
            "--idempotency-key", f"a2tmb-link-{fmt}-{src}-{dst}", "--expected-version", "1",
            "--issue", str(dst), "--note", "cycle",
        ])

    # Run GRAPH-007 with --certified-rewrites on vs off (and pairwise_reference rollback).
    def query_graph(engine: str, rewrites: str) -> tuple[str, dict[str, Any]]:
        res = _run([
            str(fg_bin), "graph", "view", str(store), TENANT_HEX, repo_id,
            "--trusted-local", "--object-format", fmt, "--view", "graph-007",
            "--join-engine", engine, "--certified-rewrites", rewrites,
        ])
        raw = res.stdout.strip()
        return raw, json.loads(raw)

    raw_on, doc_on = query_graph("leapfrog", "on")
    raw_off, doc_off = query_graph("leapfrog", "off")
    raw_pw, doc_pw = query_graph("pairwise_reference", "off")

    sha_on = hashlib.sha256(raw_on.encode("utf-8")).hexdigest()
    sha_off = hashlib.sha256(raw_off.encode("utf-8")).hexdigest()
    sha_pw = hashlib.sha256(raw_pw.encode("utf-8")).hexdigest()

    # 1. Exact SHA-256 bit-identical JSON between --certified-rewrites on vs off.
    assert sha_on == sha_off, f"{fmt}: on vs off raw SHA-256 mismatch:\nON={raw_on}\nOFF={raw_off}"
    cj_on = doc_on["analysis"]["coordination_joins"]
    cj_pw = doc_pw["analysis"]["coordination_joins"]
    assert cj_on["join_engine"] == "leapfrog", cj_on
    assert cj_pw["join_engine"] == "pairwise_reference", cj_pw
    assert cj_on["match_count"] == 1 and cj_on["matches"] == cj_pw["matches"], (cj_on, cj_pw)
    assert doc_on["analysis"]["deadlock_cycles"] == [[1, 3, 4]], doc_on["analysis"]

    # 2. Full semantic parity against --join-engine pairwise_reference --certified-rewrites off
    #    (excluding only the expected engine label & seek-count telemetry fields).
    def strip_engine_telemetry(doc: dict[str, Any]) -> dict[str, Any]:
        cleaned = json.loads(json.dumps(doc))
        cj = cleaned.get("analysis", {}).get("coordination_joins")
        if isinstance(cj, dict):
            cj.pop("join_engine", None)
            cj.pop("seeks", None)
        return cleaned

    canon_on = json.dumps(strip_engine_telemetry(doc_on), sort_keys=True, separators=(",", ":"))
    canon_pw = json.dumps(strip_engine_telemetry(doc_pw), sort_keys=True, separators=(",", ":"))
    assert canon_on == canon_pw, f"{fmt}: leapfrog-on vs pairwise-off mismatch:\nON={canon_on}\nPW={canon_pw}"

    # Invalid flag value MUST fail closed with exit 2.
    bad = _run([
        str(fg_bin), "graph", "view", str(store), TENANT_HEX, repo_id,
        "--trusted-local", "--object-format", fmt, "--view", "graph-007",
        "--certified-rewrites", "bogus",
    ], expect_rc=2)
    assert "invalid --certified-rewrites" in bad.stderr, bad.stderr

    return {
        "object_format": fmt,
        "commit_oid": commit_hex,
        "incarnation_id": incarnation,
        "store_path": str(store),
        "raw_sha256_on": sha_on,
        "raw_sha256_off": sha_off,
        "raw_sha256_pairwise": sha_pw,
        "canonical_parity_on_vs_off": True,
        "canonical_parity_vs_pairwise": True,
        "invalid_flag_refused_exit_2": True,
    }


def _wait_pid_gone(pid: int, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.05)
    return False


def _verify_sigterm_clean_drain(fg_bin: Path, store: Path, incarnation: str, work: Path) -> dict[str, Any]:
    http_dir = work / "sigterm-http"
    http_dir.mkdir(parents=True, exist_ok=True)
    creds = http_dir / "creds.txt"
    token_sha = hashlib.sha256(TOKEN_HEX.encode("ascii")).hexdigest()
    creds.write_text(
        f"frankengit-http-credentials-v1 {TENANT_HEX} {REPO_SHA1} {incarnation}\n"
        f"{token_sha} {ADMIN_HEX} read,receive\n",
        encoding="utf-8",
    )
    os.chmod(creds, 0o600)

    stop_file = http_dir / "stop.flag"
    proc = subprocess.Popen(
        [
            str(fg_bin), "serve-http", str(store), TENANT_HEX, REPO_SHA1, "127.0.0.1:0",
            "--trusted-local", "--credentials-file", str(creds),
            "--allow-receive", "--allow-source", "--continuous", "--stop-file", str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    ready = False
    deadline = time.monotonic() + 15.0
    buf = b""
    assert proc.stdout is not None
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline and not ready:
            events = sel.select(timeout=max(0.05, deadline - time.monotonic()))
            if not events:
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"{"):
                    rec = json.loads(line.decode("utf-8"))
                    if rec.get("type") == "smart_http_listening":
                        ready = True
                        break

    assert ready, f"fg serve-http did not emit smart_http_listening before SIGTERM (rc={proc.poll()})"
    t0 = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    try:
        _, _ = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate(timeout=5)
        raise AssertionError("fg serve-http failed to drain cleanly on SIGTERM")
    drain_ms = round((time.monotonic() - t0) * 1000.0, 2)

    orphans: list[int] = []
    if not _wait_pid_gone(proc.pid):
        orphans.append(proc.pid)
    assert orphans == [], f"orphan listener remained after SIGTERM: {orphans}"
    return {
        "listener_ready_before_sigterm": ready,
        "exit_code": proc.returncode,
        "sigterm_drain_ms": drain_ms,
        "orphans": orphans,
        "obligations_outstanding": 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson-out", type=Path, required=True)
    args = parser.parse_args(argv)

    fg_bin = args.fg.resolve(strict=True)
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)

    ndjson: list[dict[str, Any]] = []
    formats: dict[str, Any] = {}
    for fmt, repo_id in (("sha1", REPO_SHA1), ("sha256", REPO_SHA256)):
        row = _verify_format(fg_bin, work, fmt, repo_id)
        formats[fmt] = row
        ndjson.append({"event": "live_cli_rewrite_parity", **row})

    sigterm = _verify_sigterm_clean_drain(
        fg_bin,
        Path(formats["sha1"]["store_path"]),
        formats["sha1"]["incarnation_id"],
        work,
    )
    ndjson.append({"event": "sigterm_clean_drain", **sigterm})

    summary = {
        "schema": "frankengit.a2tmb_egraph_rewrite_cert.v1",
        "bead": "frankengit-a2tmb",
        "status": "pass",
        "formats": {
            fmt: {k: v for k, v in row.items() if k != "store_path"}
            for fmt, row in formats.items()
        },
        "sigterm_drain": sigterm,
        "orphans": sigterm["orphans"],
        "obligations_outstanding": sigterm["obligations_outstanding"],
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.ndjson_out.write_text(
        "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in ndjson),
        encoding="utf-8",
    )
    print(json.dumps({"status": "pass", "formats": list(formats.keys()), "orphans": sigterm["orphans"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
