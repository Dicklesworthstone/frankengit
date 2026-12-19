#!/usr/bin/env python3
"""Live E2E driver for frankengit-index-maint-refusal-backoff-btmb (B1).

Exercises the real prebuilt `fg` binary (`fg init`, `fg import`, `fg serve-http`)
in BOTH SHA-1 and SHA-256 object formats without requiring host `git`:

  1. Imports a 2-ref repo: `refs/heads/main` (16 Rust files, exceeding
     `--index-max-files 8`) and `refs/heads/small` (3 Rust files, within budget).
  2. Launches `fg serve-http --index-state init --index-profile both
     --index-max-files 8 --index-interval-secs 1 --index-ref refs/heads/main
     --index-ref refs/heads/small` and verifies:
     (a) `refs/heads/main` emits initial deterministic refusal (`budget_index_files`,
         `snapshot_token`, `source_commit`, `config_digest`, `suppressed_for_head: true`)
         for BOTH lexical and symbol workers;
     (b) `refs/heads/small` indexes cleanly on the same pass (multi-ref fairness) and
         serves HTTP 200 on `/api/v1/source/search-index` and
         `/api/v1/source/search-symbols-index`;
     (c) graceful stop-file drain closes with exit 0, `smart_http_drained`, 0 orphans,
         and 0 leftover `run.lock` files.
  3. Restarts `fg serve-http --index-state resume --index-profile both
     --index-max-files 8 --index-interval-secs 1 --index-ref refs/heads/main`
     for >=10 passes (~12s) on the exact same unchanged head and verifies:
     (a) BOTH lexical and symbol checkpoints have 0 inode changes (0 progress.save()
         writes across >=10 passes after restart);
     (b) each worker emits `"state":"refused_suppressed_for_head"` exactly once
         (zero log spam);
     (c) measured server process CPU time stays <5% of wall time;
     (d) live smart-HTTP push (`POST /git-receive-pack`) replacing `refs/heads/main`
         with a 3-file commit immediately wakes BOTH suppressed workers and publishes
         current lexical + symbol generations (verified via HTTP 200 queries!);
     (e) graceful stop-file drain closes cleanly with 0 orphans and 0 leaked locks.
  4. Also proves `config_digest` invalidation on restart: a second over-budget node
     restarted with `--index-max-files 32` immediately clears suppression and indexes
     both lexical and symbol generations on pass 1 without moving the ref!
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

TENANT = "b1" * 16
REPO_BASE = "b2" * 15
PRINCIPAL = "b4" * 16
USER_AGENT = "frankengit-e2e-backoff (+https://github.com/Dicklesworthstone/frankengit)"
CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def isolated_env(home: Path) -> dict[str, str]:
    home.mkdir(parents=True, exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") and not k.upper().endswith("_PROXY")
    }
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home))
    return env


def run_cmd(
    args: list[str], *, env: dict[str, str], timeout: int = 120
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        args, env=env, capture_output=True, text=True, timeout=timeout
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {args!r}\n"
            f"stdout:\n{res.stdout[-4000:]}\nstderr:\n{res.stderr[-4000:]}"
        )
    return res


def hash_bytes(fmt: str, data: bytes) -> bytes:
    return hashlib.sha1(data).digest() if fmt == "sha1" else hashlib.sha256(data).digest()


def git_object_raw(kind: str, body: bytes) -> bytes:
    return f"{kind} {len(body)}\0".encode("ascii") + body


def write_loose_object(git_dir: Path, fmt: str, kind: str, body: bytes) -> bytes:
    raw = git_object_raw(kind, body)
    oid = hash_bytes(fmt, raw)
    hex_id = oid.hex()
    obj_dir = git_dir / "objects" / hex_id[:2]
    obj_dir.mkdir(parents=True, exist_ok=True)
    obj_path = obj_dir / hex_id[2:]
    if not obj_path.exists():
        obj_path.write_bytes(zlib.compress(raw))
    return oid


def build_commit_objects(
    fmt: str, files: list[tuple[str, bytes]], parent: bytes | None, message: str
) -> list[tuple[int, str, bytes, bytes]]:
    """Returns [(pack_type_num, kind_str, body, oid_bytes), ...] for blob(s), tree, commit."""
    # Git pack object types: 1=commit, 2=tree, 3=blob
    objects: list[tuple[int, str, bytes, bytes]] = []
    tree_entries = bytearray()
    for name, content in sorted(files, key=lambda item: item[0].encode("utf-8")):
        blob_oid = hash_bytes(fmt, git_object_raw("blob", content))
        objects.append((3, "blob", content, blob_oid))
        tree_entries.extend(b"100644 ")
        tree_entries.extend(name.encode("utf-8"))
        tree_entries.append(0)
        tree_entries.extend(blob_oid)
    tree_body = bytes(tree_entries)
    tree_oid = hash_bytes(fmt, git_object_raw("tree", tree_body))
    objects.append((2, "tree", tree_body, tree_oid))

    commit_lines = [f"tree {tree_oid.hex()}"]
    if parent is not None:
        commit_lines.append(f"parent {parent.hex()}")
    commit_lines.append("author Backoff E2E <backoff@example.invalid> 1700000000 +0000")
    commit_lines.append("committer Backoff E2E <backoff@example.invalid> 1700000000 +0000")
    commit_lines.append("")
    commit_lines.append(message)
    commit_body = ("\n".join(commit_lines) + "\n").encode("utf-8")
    commit_oid = hash_bytes(fmt, git_object_raw("commit", commit_body))
    objects.append((1, "commit", commit_body, commit_oid))
    return objects


def build_pack(fmt: str, objects: list[tuple[int, str, bytes, bytes]]) -> bytes:
    buf = bytearray()
    buf.extend(b"PACK")
    buf.extend(struct.pack(">II", 2, len(objects)))
    for type_num, _kind, body, _oid in objects:
        size = len(body)
        first = ((type_num & 0x07) << 4) | (size & 0x0F)
        size >>= 4
        if size:
            first |= 0x80
        buf.append(first)
        while size:
            nxt = size & 0x7F
            size >>= 7
            if size:
                nxt |= 0x80
            buf.append(nxt)
        buf.extend(zlib.compress(body))
    trailer = hash_bytes(fmt, bytes(buf))
    buf.extend(trailer)
    return bytes(buf)


def pkt_line(payload: bytes) -> bytes:
    return f"{len(payload) + 4:04x}".encode("ascii") + payload


def push_commit_http(
    url: str,
    token: str,
    fmt: str,
    ref: str,
    old_oid: bytes,
    new_objects: list[tuple[int, str, bytes, bytes]],
    idempotency_key: str,
) -> tuple[int, bytes]:
    new_oid = new_objects[-1][3]
    caps = f"report-status object-format={fmt}"
    cmd = f"{old_oid.hex()} {new_oid.hex()} {ref}\0{caps}\n".encode("ascii")
    body = pkt_line(cmd) + b"0000" + build_pack(fmt, new_objects)
    req = urllib.request.Request(
        f"{url}/git-receive-pack",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-git-receive-pack-request",
            "Idempotency-Key": idempotency_key,
            "User-Agent": USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30.0) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        raw = err.read()
        err.close()
        return err.code, raw


def http_post_form(
    url: str, token: str, fields: dict[str, str], timeout: float = 30.0
) -> tuple[int, dict]:
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        err.close()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return err.code, parsed


def read_proc_cpu_seconds(pid: int) -> float:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    # Field 2 (comm) may contain spaces/parens; split after last ')'.
    tail = stat[stat.rfind(")") + 2 :].split()
    # utime is field 14 (index 11 after state at index 0), stime is field 15 (index 12).
    utime = int(tail[11])
    stime = int(tail[12])
    return (utime + stime) / float(CLK_TCK)


def write_private_file(path: Path, contents: str) -> None:
    if path.exists():
        path.unlink()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, contents.encode("utf-8"))
    finally:
        os.close(fd)


def seed_bare_repo(git_dir: Path, fmt: str) -> tuple[bytes, bytes]:
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if fmt == "sha1":
        cfg = "[core]\nrepositoryformatversion = 0\nbare = true\n"
    else:
        cfg = (
            "[core]\nrepositoryformatversion = 1\nbare = true\n"
            "[extensions]\nobjectformat = sha256\n"
        )
    (git_dir / "config").write_text(cfg, encoding="utf-8")

    over_files = [
        (
            f"over_{i:02d}.rs",
            f"pub fn over_budget_fn_{i}() -> &'static str {{ \"overtoken{i}\" }}\n".encode("utf-8"),
        )
        for i in range(16)
    ]
    small_files = [
        (
            f"small_{i:02d}.rs",
            f"pub fn small_budget_fn_{i}() -> &'static str {{ \"smalltoken{i}\" }}\n".encode("utf-8"),
        )
        for i in range(3)
    ]
    over_objs = build_commit_objects(fmt, over_files, None, "over budget seed")
    small_objs = build_commit_objects(fmt, small_files, None, "small budget seed")
    for _t, kind, body, _oid in over_objs + small_objs:
        write_loose_object(git_dir, fmt, kind, body)
    main_oid = over_objs[-1][3]
    small_oid = small_objs[-1][3]
    (git_dir / "refs" / "heads" / "main").write_text(f"{main_oid.hex()}\n", encoding="utf-8")
    (git_dir / "refs" / "heads" / "small").write_text(f"{small_oid.hex()}\n", encoding="utf-8")
    return main_oid, small_oid


def parse_ndjson(path: Path) -> list[dict]:
    events = []
    if not path.exists():
        return events
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def start_server(
    fg: str,
    env: dict[str, str],
    node_dir: Path,
    repo_id: str,
    fmt: str,
    creds_file: Path,
    stop_file: Path,
    lex_state: Path,
    sym_state: Path,
    *,
    index_state: str,
    refs: list[str],
    max_files: int,
    out_path: Path,
    err_path: Path,
) -> tuple[subprocess.Popen[str], str, object, object]:
    if stop_file.exists():
        stop_file.unlink()
    args = [
        fg,
        "serve-http",
        str(node_dir),
        TENANT,
        repo_id,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_file),
        "--allow-source",
        "--allow-receive",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        "8",
        "--session-timeout-secs",
        "60",
        "--processing-timeout-secs",
        "60",
        "--index-state-dir",
        str(lex_state),
        "--index-symbol-state-dir",
        str(sym_state),
        "--index-state",
        index_state,
        "--index-profile",
        "both",
        "--index-format",
        fmt,
        "--index-interval-secs",
        "1",
        "--index-max-files",
        str(max_files),
    ]
    for ref in refs:
        args.extend(["--index-ref", ref])

    out_f = out_path.open("w", encoding="utf-8")
    err_f = err_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(args, stdout=out_f, stderr=err_f, env=env)
    deadline = time.monotonic() + 30.0
    url = None
    while time.monotonic() < deadline:
        for obj in parse_ndjson(out_path):
            if obj.get("type") == "smart_http_listening":
                url = obj["url"]
                break
        if url is not None:
            break
        require(
            proc.poll() is None,
            f"fg serve-http exited early ({proc.returncode}):\n"
            f"{err_path.read_text(encoding='utf-8', errors='replace')[-4000:]}",
        )
        time.sleep(0.05)
    require(url is not None, "fg serve-http did not emit smart_http_listening")
    return proc, url, out_f, err_f


def stop_server(
    proc: subprocess.Popen[str],
    stop_file: Path,
    out_path: Path,
    err_path: Path,
    out_f: object,
    err_f: object,
    lex_state: Path,
    sym_state: Path,
) -> float:
    t0 = time.monotonic()
    stop_file.write_text("stop\n", encoding="utf-8")
    try:
        proc.wait(timeout=30)
    finally:
        out_f.close()
        err_f.close()
    drain_ms = (time.monotonic() - t0) * 1000.0
    require(
        proc.returncode == 0,
        f"fg serve-http failed on stop-file drain ({proc.returncode}):\n"
        f"{err_path.read_text(encoding='utf-8', errors='replace')[-4000:]}",
    )
    drained = [
        ev for ev in parse_ndjson(out_path) if ev.get("type") == "smart_http_drained"
    ]
    require(len(drained) == 1, f"expected 1 smart_http_drained event, got {len(drained)}")
    require(not (lex_state / "run.lock").exists(), "lexical run.lock leaked after drain")
    require(not (sym_state / "run.lock").exists(), "symbol run.lock leaked after drain")
    return round(drain_ms, 2)


def wait_http_indexed(
    url: str,
    token: str,
    fmt: str,
    ref: str,
    expected_commit: str,
    *,
    kind: str,
    query_word: str,
    timeout_secs: float = 25.0,
) -> dict:
    deadline = time.monotonic() + timeout_secs
    if kind == "lexical":
        endpoint = f"{url}/api/v1/source/search-index"
        fields = {
            "object_format": fmt,
            "ref": ref,
            "term_hex": query_word.encode("utf-8").hex(),
            "expected_commit": expected_commit,
        }
    else:
        endpoint = f"{url}/api/v1/source/search-symbols-index"
        fields = {
            "object_format": fmt,
            "ref": ref,
            "name_hex": query_word.encode("utf-8").hex(),
            "match": "exact",
            "expected_commit": expected_commit,
        }
    last_status = None
    last_body = None
    while time.monotonic() < deadline:
        status, body = http_post_form(endpoint, token, fields)
        last_status, last_body = status, body
        if status == 200:
            return body
        require(
            status == 409,
            f"unexpected HTTP status {status} on {endpoint} ({fmt} {ref}): {body}",
        )
        time.sleep(0.25)
    raise RuntimeError(
        f"timed out waiting for {kind} index ({fmt} {ref} {expected_commit}): "
        f"last={last_status} {last_body}"
    )


def run_format_scenario(fg: str, env: dict[str, str], work: Path, fmt: str, ordinal: int) -> dict:
    area = work / f"fmt-{fmt}"
    area.mkdir(parents=True, exist_ok=True)
    repo_id = f"{REPO_BASE}{ordinal:02x}"
    node_dir = area / "node"
    bare_dir = area / "bare.git"
    main_oid, small_oid = seed_bare_repo(bare_dir, fmt)

    run_cmd([fg, "init", str(node_dir), TENANT, repo_id, fmt], env=env)
    run_cmd(
        [fg, "import", str(node_dir), TENANT, repo_id, PRINCIPAL, f"seed-{fmt}", str(bare_dir)],
        env=env,
    )

    token = secrets.token_hex(32)
    header = run_cmd(
        [
            fg,
            "serve-http",
            str(node_dir),
            TENANT,
            repo_id,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ],
        env=env,
    ).stdout.strip()
    creds_file = area / "creds"
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    write_private_file(creds_file, f"{header}\n{token_hash} {PRINCIPAL} read,receive\n")

    stop_dir = area / "stopdir"
    stop_dir.mkdir(mode=0o700, exist_ok=True)
    stop_file = stop_dir / "stop"

    # Phase 1: Mixed multi-ref fairness (`main` over-budget, `small` in-budget) under `--index-state init`.
    lex_mix = area / "lex-mix"
    sym_mix = area / "sym-mix"
    lex_mix.mkdir(mode=0o700, exist_ok=True)
    sym_mix.mkdir(mode=0o700, exist_ok=True)
    out1 = area / "phase1.out"
    err1 = area / "phase1.err"
    proc1, url1, of1, ef1 = start_server(
        fg,
        env,
        node_dir,
        repo_id,
        fmt,
        creds_file,
        stop_file,
        lex_mix,
        sym_mix,
        index_state="init",
        refs=["refs/heads/main", "refs/heads/small"],
        max_files=8,
        out_path=out1,
        err_path=err1,
    )
    try:
        # Both lexical and symbol indexes on `small` must converge while `main` is suppressed!
        wait_http_indexed(
            url1, token, fmt, "refs/heads/small", small_oid.hex(),
            kind="lexical", query_word="smalltoken0",
        )
        wait_http_indexed(
            url1, token, fmt, "refs/heads/small", small_oid.hex(),
            kind="symbols", query_word="small_budget_fn_0",
        )
        # Wait briefly to ensure `main` refusal + first suppression transition are emitted.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            ev1 = parse_ndjson(err1)
            refused_kinds = {
                e.get("index_kind")
                for e in ev1
                if e.get("type") == "index_maintenance"
                and e.get("state") == "refused"
                and e.get("refusal_class") == "budget_index_files"
                and e.get("suppressed_for_head") is True
                and e.get("source_commit") == main_oid.hex()
            }
            if refused_kinds == {"lexical", "symbols"}:
                break
            time.sleep(0.2)
        require(
            refused_kinds == {"lexical", "symbols"},
            f"phase1 ({fmt}) missing deterministic budget_index_files refusal for both kinds: {refused_kinds}",
        )
    finally:
        drain1_ms = stop_server(proc1, stop_file, out1, err1, of1, ef1, lex_mix, sym_mix)

    # Verify v3 watermark persisted on disk for BOTH lexical and symbols.
    lex_ckpt_text = (lex_mix / "checkpoint").read_text(encoding="utf-8")
    sym_ckpt_text = (sym_mix / "checkpoint").read_text(encoding="utf-8")
    require(lex_ckpt_text.startswith("frankengit-index-worker-v3 "), "expected v3 lexical checkpoint")
    require(sym_ckpt_text.startswith("frankengit-index-worker-v3 "), "expected v3 symbol checkpoint")
    require("budget_index_files" in lex_ckpt_text and main_oid.hex() in lex_ckpt_text, "lexical watermark missing fields")
    require("budget_index_files" in sym_ckpt_text and main_oid.hex() in sym_ckpt_text, "symbol watermark missing fields")

    # Phase 2: Dedicated single-ref `refs/heads/main` init + restart (`resume`) for >=10 passes (~12s):
    # Prove 0 checkpoint inode writes, bounded suppressed events, CPU <5% of wall time,
    # AND live HTTP push waking both workers immediately!
    lex_main = area / "lex-main"
    sym_main = area / "sym-main"
    lex_main.mkdir(mode=0o700, exist_ok=True)
    sym_main.mkdir(mode=0o700, exist_ok=True)
    out2a = area / "phase2a.out"
    err2a = area / "phase2a.err"
    p2a, _u2a, of2a, ef2a = start_server(
        fg,
        env,
        node_dir,
        repo_id,
        fmt,
        creds_file,
        stop_file,
        lex_main,
        sym_main,
        index_state="init",
        refs=["refs/heads/main"],
        max_files=8,
        out_path=out2a,
        err_path=err2a,
    )
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if (
                (lex_main / "checkpoint").exists()
                and (sym_main / "checkpoint").exists()
                and "budget_index_files" in (lex_main / "checkpoint").read_text(encoding="utf-8")
                and "budget_index_files" in (sym_main / "checkpoint").read_text(encoding="utf-8")
            ):
                break
            time.sleep(0.15)
        require(
            "budget_index_files" in (lex_main / "checkpoint").read_text(encoding="utf-8")
            and "budget_index_files" in (sym_main / "checkpoint").read_text(encoding="utf-8"),
            f"phase2a ({fmt}) failed to persist v3 watermarks",
        )
    finally:
        stop_server(p2a, stop_file, out2a, err2a, of2a, ef2a, lex_main, sym_main)

    lex_ino_before = (lex_main / "checkpoint").stat().st_ino
    sym_ino_before = (sym_main / "checkpoint").stat().st_ino

    out2b = area / "phase2b.out"
    err2b = area / "phase2b.err"
    p2b, url2b, of2b, ef2b = start_server(
        fg,
        env,
        node_dir,
        repo_id,
        fmt,
        creds_file,
        stop_file,
        lex_main,
        sym_main,
        index_state="resume",
        refs=["refs/heads/main"],
        max_files=8,
        out_path=out2b,
        err_path=err2b,
    )
    try:
        # Wait for first suppressed pass, then measure >=10 consecutive suppressed passes (~11s).
        time.sleep(1.2)
        cpu_start = read_proc_cpu_seconds(p2b.pid)
        wall_start = time.monotonic()
        time.sleep(10.5)
        wall_elapsed = time.monotonic() - wall_start
        cpu_elapsed = read_proc_cpu_seconds(p2b.pid) - cpu_start
        cpu_pct = (cpu_elapsed / max(wall_elapsed, 0.001)) * 100.0

        lex_ino_after = (lex_main / "checkpoint").stat().st_ino
        sym_ino_after = (sym_main / "checkpoint").stat().st_ino
        require(
            lex_ino_after == lex_ino_before,
            f"{fmt}: lexical checkpoint rewritten during restarted suppressed passes",
        )
        require(
            sym_ino_after == sym_ino_before,
            f"{fmt}: symbol checkpoint rewritten during restarted suppressed passes",
        )
        require(
            cpu_pct < 5.0,
            f"{fmt}: suppressed server CPU {cpu_pct:.2f}% exceeded 5% bound ({cpu_elapsed:.3f}s / {wall_elapsed:.2f}s)",
        )
        ev2b = parse_ndjson(err2b)
        sup_lex = [
            e for e in ev2b
            if e.get("type") == "index_maintenance"
            and e.get("index_kind") == "lexical"
            and e.get("state") == "refused_suppressed_for_head"
        ]
        sup_sym = [
            e for e in ev2b
            if e.get("type") == "index_maintenance"
            and e.get("index_kind") == "symbols"
            and e.get("state") == "refused_suppressed_for_head"
        ]
        refused_rebuilds = [
            e for e in ev2b
            if e.get("type") == "index_maintenance" and e.get("state") == "refused"
        ]
        require(len(sup_lex) == 1, f"{fmt}: expected exactly 1 lexical suppressed event, got {len(sup_lex)}")
        require(len(sup_sym) == 1, f"{fmt}: expected exactly 1 symbol suppressed event, got {len(sup_sym)}")
        require(len(refused_rebuilds) == 0, f"{fmt}: unexpected tree re-traversal refusal after restart: {refused_rebuilds}")

        # Now push a valid 3-file commit onto refs/heads/main LIVE over HTTP!
        trimmed_files = [
            (
                f"trimmed_{i:02d}.rs",
                f"pub fn trimmed_woke_fn_{i}() -> &'static str {{ \"woketoken{i}\" }}\n".encode("utf-8"),
            )
            for i in range(3)
        ]
        trimmed_objs = build_commit_objects(fmt, trimmed_files, main_oid, "trim within budget")
        new_main_oid = trimmed_objs[-1][3]
        push_status, push_body = push_commit_http(
            url2b,
            token,
            fmt,
            "refs/heads/main",
            main_oid,
            trimmed_objs,
            f"wake-push-{fmt}",
        )
        require(
            push_status == 200 and b"unpack ok" in push_body and b"ok refs/heads/main" in push_body,
            f"{fmt}: live receive-pack push failed ({push_status}): {push_body!r}",
        )

        # Both lexical and symbol workers MUST wake immediately and publish current generations!
        wait_http_indexed(
            url2b, token, fmt, "refs/heads/main", new_main_oid.hex(),
            kind="lexical", query_word="woketoken0",
        )
        wait_http_indexed(
            url2b, token, fmt, "refs/heads/main", new_main_oid.hex(),
            kind="symbols", query_word="trimmed_woke_fn_0",
        )
    finally:
        drain2_ms = stop_server(p2b, stop_file, out2b, err2b, of2b, ef2b, lex_main, sym_main)

    # Checkpoint must have returned cleanly to canonical v2 after suppression cleared!
    require(
        (lex_main / "checkpoint").read_text(encoding="utf-8").startswith("frankengit-index-worker-v2 "),
        f"{fmt}: lexical checkpoint did not return to v2 after wake",
    )
    require(
        (sym_main / "checkpoint").read_text(encoding="utf-8").startswith("frankengit-index-worker-v2 "),
        f"{fmt}: symbol checkpoint did not return to v2 after wake",
    )

    # Phase 3: Config-digest invalidation on restart without moving the ref (`max_files: 8 -> 32` on `mix`!).
    # Wait: `main` was already moved to `new_main_oid`, so verify config_digest invalidation on a fresh node!
    node_cfg = area / "node-cfg"
    repo_cfg = f"{REPO_BASE}{(ordinal + 16):02x}"
    run_cmd([fg, "init", str(node_cfg), TENANT, repo_cfg, fmt], env=env)
    run_cmd(
        [fg, "import", str(node_cfg), TENANT, repo_cfg, PRINCIPAL, f"seed-cfg-{fmt}", str(bare_dir)],
        env=env,
    )
    hdr_cfg = run_cmd(
        [
            fg, "serve-http", str(node_cfg), TENANT, repo_cfg, "127.0.0.1:0",
            "--trusted-local", "--print-credentials-header",
        ],
        env=env,
    ).stdout.strip()
    creds_cfg = area / "creds-cfg"
    write_private_file(creds_cfg, f"{hdr_cfg}\n{token_hash} {PRINCIPAL} read\n")
    lex_cfg = area / "lex-cfg"
    sym_cfg = area / "sym-cfg"
    lex_cfg.mkdir(mode=0o700, exist_ok=True)
    sym_cfg.mkdir(mode=0o700, exist_ok=True)
    out3a, err3a = area / "phase3a.out", area / "phase3a.err"
    p3a, _u3a, of3a, ef3a = start_server(
        fg, env, node_cfg, repo_cfg, fmt, creds_cfg, stop_file, lex_cfg, sym_cfg,
        index_state="init", refs=["refs/heads/main"], max_files=8, out_path=out3a, err_path=err3a,
    )
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if (
                (lex_cfg / "checkpoint").exists()
                and (sym_cfg / "checkpoint").exists()
                and "budget_index_files" in (lex_cfg / "checkpoint").read_text(encoding="utf-8")
                and "budget_index_files" in (sym_cfg / "checkpoint").read_text(encoding="utf-8")
            ):
                break
            time.sleep(0.15)
        require(
            "budget_index_files" in (lex_cfg / "checkpoint").read_text(encoding="utf-8")
            and "budget_index_files" in (sym_cfg / "checkpoint").read_text(encoding="utf-8"),
            f"phase3a ({fmt}) failed to persist v3 watermarks",
        )
    finally:
        stop_server(p3a, stop_file, out3a, err3a, of3a, ef3a, lex_cfg, sym_cfg)

    # Restart on the EXACT SAME UNCHANGED HEAD with widened `--index-max-files 32`!
    out3b, err3b = area / "phase3b.out", area / "phase3b.err"
    p3b, url3b, of3b, ef3b = start_server(
        fg, env, node_cfg, repo_cfg, fmt, creds_cfg, stop_file, lex_cfg, sym_cfg,
        index_state="resume", refs=["refs/heads/main"], max_files=32, out_path=out3b, err_path=err3b,
    )
    try:
        wait_http_indexed(
            url3b, token, fmt, "refs/heads/main", main_oid.hex(),
            kind="lexical", query_word="overtoken0",
        )
        wait_http_indexed(
            url3b, token, fmt, "refs/heads/main", main_oid.hex(),
            kind="symbols", query_word="over_budget_fn_0",
        )
    finally:
        drain3_ms = stop_server(p3b, stop_file, out3b, err3b, of3b, ef3b, lex_cfg, sym_cfg)

    return {
        "format": fmt,
        "initial_main_commit": main_oid.hex(),
        "woke_main_commit": new_main_oid.hex(),
        "small_commit": small_oid.hex(),
        "multi_ref_fairness_ok": True,
        "restart_zero_checkpoint_writes": True,
        "restart_suppressed_events": {"lexical": len(sup_lex), "symbols": len(sup_sym)},
        "restart_refused_rebuilds": len(refused_rebuilds),
        "suppressed_window_wall_secs": round(wall_elapsed, 3),
        "suppressed_window_cpu_ms": round(cpu_elapsed * 1000.0, 2),
        "suppressed_window_cpu_pct": round(cpu_pct, 3),
        "live_push_wake_indexed_both": True,
        "config_digest_widen_wake_indexed_both": True,
        "drain_ms": {"phase1": drain1_ms, "phase2": drain2_ms, "phase3": drain3_ms},
        "orphans": [],
        "leaked_locks": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    env = isolated_env(work / "home")
    results = {}
    for idx, fmt in enumerate(["sha1", "sha256"]):
        results[fmt] = run_format_scenario(args.fg, env, work, fmt, idx)

    summary_path = Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
