#!/usr/bin/env bash
# e2e: process-local pack computation cache (--pack-cache-mib) parity,
# alternated cold-vs-warm server CPU with A-A control, and bounded RSS across
# mixed repositories under one serving process.
# Bead: frankengit-grvl
#
# FG_BIN must name an already-built binary. No build is performed here.
# Optional scale knobs (defaults keep run_all.sh fast; raise for full campaign):
#   GRVL_EVO_COMMITS         Commits in evolutionary perf corpus (default: 20)
#   GRVL_EVO_FILES           Distinct source files in evolutionary perf corpus (default: 48)
#   GRVL_EVO_LINES           Initial lines per file in evolutionary corpus (default: 600)
#   GRVL_RANDOM_MIB          MiB of pseudo-random blobs in random perf corpus (default: 8; full: 160)
#   GRVL_PERF_ROUNDS         Alternated enabled/disabled server pairs (default: 2)
#   GRVL_MAX_WARM_CPU_RATIO  Upper bound on warm/cold server CPU ratio (default: 0.30)
#   GRVL_SOAK_CLONES         Mixed-repo clone count for RSS bound check (default: 40; full: 1000)
#   GRVL_SOAK_CACHE_MIB      Listener-wide --pack-cache-mib during RSS soak (default: 8)
#   GRVL_SOAK_WORKERS        Concurrent stock-git clone workers during soak (default: 4)
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init pack-computation-cache
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-grvl
fge_context evidence_class e2e_binary_stock_client
fge_context non_claim 'Recorded host Git version, loopback TCP, process-local cache only (does not survive restart, no cold-clone speedup claim); pack contents and profiles are unchanged.'
fge_phase setup

FG_BIN="${FG_BIN:-}"
[ -n "$FG_BIN" ] && [ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
for tool in git python3 timeout; do
  command -v "$tool" >/dev/null || fge_die "required stock-client tool is missing: $tool"
done

GRVL_EVO_COMMITS="${GRVL_EVO_COMMITS:-20}"
GRVL_EVO_FILES="${GRVL_EVO_FILES:-48}"
GRVL_EVO_LINES="${GRVL_EVO_LINES:-600}"
GRVL_RANDOM_MIB="${GRVL_RANDOM_MIB:-8}"
GRVL_PERF_ROUNDS="${GRVL_PERF_ROUNDS:-2}"
GRVL_MAX_WARM_CPU_RATIO="${GRVL_MAX_WARM_CPU_RATIO:-0.30}"
GRVL_SOAK_CLONES="${GRVL_SOAK_CLONES:-40}"
GRVL_SOAK_CACHE_MIB="${GRVL_SOAK_CACHE_MIB:-8}"
GRVL_SOAK_WORKERS="${GRVL_SOAK_WORKERS:-4}"

fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context random_mib "$GRVL_RANDOM_MIB"
fge_context perf_rounds "$GRVL_PERF_ROUNDS"
fge_context soak_clones "$GRVL_SOAK_CLONES"
fge_context soak_cache_mib "$GRVL_SOAK_CACHE_MIB"

WORK="$(fge_tempdir pack-computation-cache)"

cat > "$WORK/driver.py" <<'PY'
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

TENANT_BASE = "d1"
REPO_BASE = "d2"
PRINCIPAL = "d3" * 16
OWNED: set[subprocess.Popen] = set()
OWNED_LOCK = threading.Lock()
GIT = shutil.which("git")
CLK_TCK = os.sysconf("SC_CLK_TCK")
BASE_ENV = {
    key: value for key, value in os.environ.items()
    if not key.startswith("GIT_") and not key.upper().endswith("_PROXY")
}
BASE_ENV.update(
    GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
    GIT_TERMINAL_PROMPT="0", LC_ALL="C", TZ="UTC",
    GIT_AUTHOR_NAME="Pack cache fixture",
    GIT_AUTHOR_EMAIL="pack-cache@example.invalid",
    GIT_COMMITTER_NAME="Pack cache fixture",
    GIT_COMMITTER_EMAIL="pack-cache@example.invalid",
    GIT_AUTHOR_DATE="946684800 +0000", GIT_COMMITTER_DATE="946684800 +0000",
)


def kill_owned(process: subprocess.Popen) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def interrupted(signum, _frame) -> None:
    with OWNED_LOCK:
        procs = tuple(OWNED)
    for process in procs:
        kill_owned(process)
    raise RuntimeError(f"campaign interrupted by signal {signum}")


signal.signal(signal.SIGTERM, interrupted)
signal.signal(signal.SIGINT, interrupted)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def private_file(path: Path, text: str) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        out.write(text)


def proc_cpu_seconds(pid: int) -> float:
    stat = Path(f"/proc/{pid}/stat").read_text()
    fields = stat[stat.rfind(")") + 2:].split()
    return (int(fields[11]) + int(fields[12])) / CLK_TCK


def proc_rss_mib(pid: int) -> float:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024.0
    return 0.0


def records(path: Path) -> list[dict]:
    result = []
    for line in path.read_text(errors="replace").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            result.append(row)
    return result


class Runner:
    def __init__(self, logs: Path):
        self.logs = logs
        self.logs.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.serial = 0

    def run(self, args: list[str], *, env=None, timeout=180, log_output=True) -> str:
        with self.lock:
            self.serial += 1
            serial = self.serial
        if log_output:
            stem = self.logs / f"{serial:04d}"
            stdout_path, stderr_path = stem.with_suffix(".out"), stem.with_suffix(".err")
            with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
                proc = subprocess.Popen(
                    args, env=BASE_ENV if env is None else env,
                    stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                    start_new_session=True,
                )
        else:
            proc = subprocess.Popen(
                args, env=BASE_ENV if env is None else env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
        with OWNED_LOCK:
            OWNED.add(proc)
        try:
            if log_output:
                proc.wait(timeout=timeout)
                require(
                    proc.returncode == 0,
                    f"command failed ({proc.returncode}): {args!r}\n"
                    f"{stderr_path.read_text(errors='replace')[-4000:]}",
                )
                return stdout_path.read_text(errors="replace").strip()
            out_b, err_b = proc.communicate(timeout=timeout)
            require(
                proc.returncode == 0,
                f"command failed ({proc.returncode}): {args!r}\n"
                f"{err_b.decode('utf-8', errors='replace')[-4000:]}",
            )
            return out_b.decode("utf-8", errors="replace").strip()
        finally:
            kill_owned(proc)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
            with OWNED_LOCK:
                OWNED.discard(proc)

    def git(self, *args: str, env=None, timeout=180, log_output=True) -> str:
        return self.run(
            [
                GIT, "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
                "-c", f"core.hooksPath={os.devnull}", "-c", "pack.threads=1",
                "-c", "protocol.version=2", *args,
            ],
            env=env, timeout=timeout, log_output=log_output,
        )


def pack_digest_and_bytes(mirror: Path) -> tuple[str, int]:
    packs = sorted((mirror / "objects/pack").glob("*.pack"))
    require(len(packs) == 1, f"expected 1 pack in {mirror}, found {len(packs)}")
    h = hashlib.sha256()
    total = 0
    with packs[0].open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def make_evolutionary_repo(runner: Runner, dst: Path, obj_format: str, commits: int = 35, files: int = 12, lines_per_file: int = 600) -> None:
    runner.git("init", "-q", "-b", "main", f"--object-format={obj_format}", str(dst))
    # Generate realistic source/JSON/data files with varied tokens (~3-4:1 DEFLATE ratio)
    # and multi-region edits across commits (matching real-repo delta/DEFLATE profiles
    # rather than trivial 1-line-edited 27:1 repetitive comment templates).
    vocab = [
        "fn", "let", "mut", "struct", "enum", "impl", "pub", "match", "return", "Result",
        "Option", "Vec", "BTreeMap", "ObjectId", "PackWriter", "DeltaSelector", "AuthorityHead",
        "Receipt", "Canonical", "Verified", "Transaction", "Projection", "Watermark", "Session",
        "checkpoint", "deadline", "budget", "quorum", "manifest", "incarnation", "generation",
        "payload", "digest", "commit", "tree", "blob", "header", "trailer", "window", "offset",
    ]
    n_vocab = len(vocab)
    for i in range(files):
        raw = hashlib.shake_256(f"evo-{obj_format}-file-{i}".encode()).digest(lines_per_file * 10)
        lines = []
        for j in range(lines_per_file):
            o = j * 10
            toks = [vocab[raw[o + t] % n_vocab] for t in range(6)]
            num = int.from_bytes(raw[o + 6:o + 10], "big")
            lines.append(f"{toks[0]} {toks[1]}_{num:08x}({toks[2]}: {toks[3]}) -> {toks[4]} {{ {toks[5]} }}\n")
        (dst / f"mod_{i:02d}.rs").write_text("".join(lines))
    runner.git("-C", str(dst), "add", ".")
    runner.git("-C", str(dst), "commit", "-q", "-m", "initial")
    for c in range(1, commits):
        env = BASE_ENV.copy()
        stamp = f"{946684800 + c * 60} +0000"
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = stamp
        for k in range(3):
            idx = (c * 3 + k) % files
            p = dst / f"mod_{idx:02d}.rs"
            lines = p.read_text().splitlines(keepends=True)
            # Multi-region edits (beginning, middle, near-end) so PrefixSuffix
            # cannot trivially bypass IndexedBlocks delta search.
            edit_bytes = hashlib.shake_256(f"{obj_format}-{c}-{k}".encode()).digest(36)
            for region in range(3):
                pos = ((region * len(lines)) // 3 + c * 17 + k * 53) % len(lines)
                h = edit_bytes[region * 12:(region + 1) * 12].hex()
                lines[pos] = f"// rev {c}.{k}.{region} patch_{h}\n"
            p.write_text("".join(lines))
        runner.git("-C", str(dst), "add", ".")
        runner.git("-C", str(dst), "commit", "-q", "-m", f"commit {c}", env=env)


def make_random_repo(runner: Runner, dst: Path, obj_format: str, total_mib: int, tag: str = "rand") -> None:
    runner.git("init", "-q", "-b", "main", f"--object-format={obj_format}", str(dst))
    # Use 1 MiB blobs when total_mib >= 16 (matching the 160 MiB corpus shape:
    # 160 x 1 MiB random blobs); use 512 KiB blobs for small fast-mode runs so
    # delta_work / rank_for_budget (16 blobs > 8 scans) is still exercised.
    blob_kib = 1024 if total_mib >= 16 else 512
    blob_count = max(1, (total_mib * 1024) // blob_kib)
    blob_bytes = blob_kib * 1024
    for i in range(blob_count):
        seed = f"{tag}-{obj_format}-{i}".encode()
        (dst / f"blob_{i:04d}.bin").write_bytes(hashlib.shake_256(seed).digest(blob_bytes))
    runner.git("-C", str(dst), "add", ".")
    runner.git("-C", str(dst), "commit", "-q", "-m", f"random {total_mib} MiB")


def start_single_server(
    fg: str,
    storage: Path,
    tenant: str,
    repo: str,
    work: Path,
    label: str,
    transport: str,
    cache_mib: int,
    *,
    allow_receive: bool = False,
    pack_max_expanded_mib: int | None = None,
) -> tuple[subprocess.Popen, Path, str, dict, Path, Path, str]:
    stop = work / f"stop-{label}"
    out_path = work / f"srv-{label}.out"
    err_path = work / f"srv-{label}.err"
    remote_env = BASE_ENV.copy()
    if transport == "http":
        server_cmd, ready_type, drain_type = "serve-http", "smart_http_listening", "smart_http_drained"
        token = secrets.token_hex(32)
        tok_file = work / f"token-{label}"
        private_file(tok_file, token + "\n")
        creds = ["--trusted-local", "--token-file", str(tok_file), "--principal", PRINCIPAL]
        if allow_receive:
            creds.append("--allow-receive")
        remote_env.update(
            GIT_CONFIG_COUNT="2",
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0=f"Authorization: Bearer {token}",
            GIT_CONFIG_KEY_1="http.proxy",
            GIT_CONFIG_VALUE_1="",
        )
    else:
        server_cmd, ready_type, drain_type = "serve", "git_daemon_listening", "git_daemon_drained"
        creds = ["--receive-principal", PRINCIPAL] if allow_receive else []

    args = [
        fg, server_cmd, str(storage), tenant, repo, "127.0.0.1:0",
        *creds,
        "--continuous", "--stop-file", str(stop),
        "--max-in-flight", "4",
        "--session-timeout-secs", "300",
        "--received-pack-cache-mib", "0",
        "--pack-cache-mib", str(cache_mib),
    ]
    if pack_max_expanded_mib is not None:
        args += ["--pack-max-expanded-mib", str(pack_max_expanded_mib)]
    if allow_receive and pack_max_expanded_mib is not None:
        args += ["--receive-max-input-mib", str(max(256, pack_max_expanded_mib)), "--receive-max-expanded-mib", str(max(256, pack_max_expanded_mib))]
    if transport == "http":
        args += ["--processing-timeout-secs", "300"]

    with out_path.open("wb") as out, err_path.open("wb") as err:
        proc = subprocess.Popen(
            args, env=BASE_ENV, stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, start_new_session=True,
        )
    with OWNED_LOCK:
        OWNED.add(proc)

    url = None
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        require(
            proc.poll() is None,
            f"server {label} exited early ({proc.returncode}): {err_path.read_text(errors='replace')[-4000:]}",
        )
        for row in records(out_path):
            if row.get("type") == ready_type:
                url = row["url"] if transport == "http" else f"git://{row['address']}/{repo}.git"
                break
        if url:
            break
        time.sleep(0.02)
    require(url is not None, f"server {label} timed out before readiness")
    parsed = urlsplit(url)
    require(parsed.hostname == "127.0.0.1" and parsed.port is not None, f"unexpected endpoint {url}")
    return proc, stop, url, remote_env, out_path, err_path, drain_type


def stop_server(proc: subprocess.Popen, stop: Path, out_path: Path, drain_type: str) -> dict:
    try:
        private_file(stop, "done\n")
        proc.wait(timeout=30)
        receipts = [r for r in records(out_path) if r.get("type") == drain_type]
        require(proc.returncode == 0 and len(receipts) == 1, f"unclean server drain (exit={proc.returncode})")
        return receipts[0]
    finally:
        kill_owned(proc)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        with OWNED_LOCK:
            OWNED.discard(proc)


def stage_parity(fg: str, root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    runner = Runner(root / "logs")
    summary = {"checks": {}, "cases": {}, "passed": False}
    result_path = root / "result.json"

    def record_check(name: str, ok: bool, detail: str) -> None:
        summary["checks"][name] = {"ok": bool(ok), "detail": detail}
        result_path.write_text(json.dumps(summary, indent=2) + "\n")
        require(ok, f"{name}: {detail}")

    for fmt in ("sha1", "sha256"):
        src = root / f"src-{fmt}"
        make_evolutionary_repo(runner, src, fmt, commits=12, files=6, lines_per_file=200)
        src_refs = runner.git("-C", str(src), "for-each-ref", "--format=%(objectname) %(refname)")
        src_objs = sorted(runner.git("-C", str(src), "rev-list", "--objects", "--all", "--no-object-names").splitlines())

        for transport in ("git", "http"):
            key = f"{transport}-{fmt}"
            cdir = root / key
            cdir.mkdir()
            storage = cdir / "storage"
            tenant = (TENANT_BASE if fmt == "sha1" else "e1") * 16
            repo = (REPO_BASE if transport == "git" else "e2") * 16
            runner.run([fg, "init", str(storage), tenant, repo, fmt])

            # Seed repository once
            proc, stop, url, renv, outp, _, drain = start_single_server(
                fg, storage, tenant, repo, cdir, "seed", transport, 0, allow_receive=True,
            )
            try:
                runner.git("-C", str(src), "push", "--no-thin", url, "refs/heads/main:refs/heads/main", env=renv)
            finally:
                stop_server(proc, stop, outp, drain)

            # 1) Disabled oracle (--pack-cache-mib 0)
            proc, stop, url, renv, outp, _, drain = start_single_server(
                fg, storage, tenant, repo, cdir, "disabled", transport, 0,
            )
            try:
                m_dis = cdir / "disabled.git"
                runner.git("clone", "--mirror", url, str(m_dis), env=renv)
                oracle_sha, oracle_bytes = pack_digest_and_bytes(m_dis)
                runner.git("-C", str(m_dis), "fsck", "--strict")
            finally:
                stop_server(proc, stop, outp, drain)

            # 2) Cold + Warm + Incremental Fetch (--pack-cache-mib 64)
            proc, stop, url, renv, outp, _, drain = start_single_server(
                fg, storage, tenant, repo, cdir, "warm64", transport, 64, allow_receive=True,
            )
            try:
                m_cold = cdir / "cold.git"
                m_warm = cdir / "warm.git"
                runner.git("clone", "--mirror", url, str(m_cold), env=renv)
                cold_sha, cold_bytes = pack_digest_and_bytes(m_cold)
                runner.git("clone", "--mirror", url, str(m_warm), env=renv)
                warm_sha, warm_bytes = pack_digest_and_bytes(m_warm)
                runner.git("-C", str(m_cold), "fsck", "--strict")
                runner.git("-C", str(m_warm), "fsck", "--strict")
                cold_refs = runner.git("-C", str(m_cold), "for-each-ref", "--format=%(objectname) %(refname)")
                warm_objs = sorted(runner.git("-C", str(m_warm), "rev-list", "--objects", "--all", "--no-object-names").splitlines())
                record_check(
                    f"{key}-cold-warm-exact",
                    cold_sha == oracle_sha and warm_sha == oracle_sha and cold_refs == src_refs and warm_objs == src_objs,
                    f"oracle={oracle_sha[:16]} cold={cold_sha[:16]} warm={warm_sha[:16]} bytes={oracle_bytes}",
                )

                # Push one incremental commit and fetch into warm mirror
                src_inc = cdir / "src-inc"
                shutil.copytree(src, src_inc)
                (src_inc / "mod_00.rs").write_text((src_inc / "mod_00.rs").read_text() + "// incremental\n")
                env_inc = BASE_ENV.copy()
                env_inc["GIT_AUTHOR_DATE"] = env_inc["GIT_COMMITTER_DATE"] = "946699999 +0000"
                runner.git("-C", str(src_inc), "add", "mod_00.rs")
                runner.git("-C", str(src_inc), "commit", "-q", "-m", "incremental", env=env_inc)
                runner.git("-C", str(src_inc), "push", url, "refs/heads/main:refs/heads/main", env=renv)
                runner.git("-C", str(m_warm), "fetch", "--prune", "origin", env=renv)
                runner.git("-C", str(m_warm), "fsck", "--strict")
                inc_refs = runner.git("-C", str(src_inc), "for-each-ref", "--format=%(objectname) %(refname)")
                fetched_refs = runner.git("-C", str(m_warm), "for-each-ref", "--format=%(objectname) %(refname)")
                record_check(f"{key}-incremental-fetch", fetched_refs == inc_refs, "warm incremental fetch matches tip")
            finally:
                stop_server(proc, stop, outp, drain)

            # 3) Evicting cache (--pack-cache-mib 1) matches disabled post-increment oracle
            proc, stop, url, renv, outp, _, drain = start_single_server(
                fg, storage, tenant, repo, cdir, "post-dis", transport, 0,
            )
            try:
                m_post_dis = cdir / "post-dis.git"
                runner.git("clone", "--mirror", url, str(m_post_dis), env=renv)
                post_oracle_sha, _ = pack_digest_and_bytes(m_post_dis)
            finally:
                stop_server(proc, stop, outp, drain)

            proc, stop, url, renv, outp, _, drain = start_single_server(
                fg, storage, tenant, repo, cdir, "evict1", transport, 1,
            )
            try:
                m_ev0 = cdir / "evict0.git"
                m_ev1 = cdir / "evict1.git"
                runner.git("clone", "--mirror", url, str(m_ev0), env=renv)
                runner.git("clone", "--mirror", url, str(m_ev1), env=renv)
                ev0_sha, _ = pack_digest_and_bytes(m_ev0)
                ev1_sha, _ = pack_digest_and_bytes(m_ev1)
                runner.git("-C", str(m_ev1), "fsck", "--strict")
                record_check(
                    f"{key}-evicted-exact",
                    ev0_sha == post_oracle_sha and ev1_sha == post_oracle_sha,
                    f"post_oracle={post_oracle_sha[:16]} ev0={ev0_sha[:16]} ev1={ev1_sha[:16]}",
                )
            finally:
                stop_server(proc, stop, outp, drain)

            summary["cases"][key] = {
                "oracle_sha": oracle_sha,
                "oracle_bytes": oracle_bytes,
                "post_oracle_sha": post_oracle_sha,
            }

    summary["passed"] = True
    result_path.write_text(json.dumps(summary, indent=2) + "\n")


def stage_perf(
    fg: str,
    root: Path,
    corpus_kind: str,
    random_mib: int,
    rounds: int,
    max_ratio: float,
    evo_commits: int = 20,
    evo_files: int = 48,
    evo_lines: int = 600,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    runner = Runner(root / "logs")
    src = root / "source"
    if corpus_kind == "evolutionary":
        make_evolutionary_repo(
            runner, src, "sha1", commits=evo_commits, files=evo_files, lines_per_file=evo_lines,
        )
        cache_mib = 128
        expanded_mib = 256
    elif corpus_kind == "random":
        make_random_repo(runner, src, "sha1", random_mib, tag="perf-rand")
        # Budget large enough to hold the whole random corpus so warm hits 100%
        cache_mib = max(64, random_mib + 64)
        expanded_mib = max(256, random_mib + 128)
    else:
        raise RuntimeError(f"unknown corpus kind {corpus_kind}")

    obj_count = len(runner.git("-C", str(src), "rev-list", "--objects", "--all").splitlines())
    storage = root / "storage"
    tenant, repo = "f1" * 16, "f2" * 16
    runner.run([fg, "init", str(storage), tenant, repo, "sha1"])

    proc, stop, url, renv, outp, _, drain = start_single_server(
        fg, storage, tenant, repo, root, "seed", "git", 0,
        allow_receive=True, pack_max_expanded_mib=expanded_mib,
    )
    try:
        runner.git("-C", str(src), "push", "--no-thin", url, "refs/heads/main:refs/heads/main", env=renv, timeout=600)
    finally:
        stop_server(proc, stop, outp, drain)

    samples = {"enabled": [], "disabled": []}
    seen_pack_shas: set[str] = set()
    pack_bytes = None

    # Alternated A-B schedule: (enabled, disabled) x rounds
    for r in range(rounds):
        for mode, budget in (("enabled", cache_mib), ("disabled", 0)):
            label = f"r{r}-{mode}"
            proc, stop, url, renv, outp, _, drain = start_single_server(
                fg, storage, tenant, repo, root, label, "git", budget,
                pack_max_expanded_mib=expanded_mib,
            )
            try:
                pair = []
                for idx in (0, 1):
                    dst = root / f"clone-{label}-{idx}.git"
                    c0 = proc_cpu_seconds(proc.pid)
                    t0 = time.monotonic()
                    runner.git("clone", "--mirror", url, str(dst), env=renv, timeout=600)
                    wall = time.monotonic() - t0
                    cpu = proc_cpu_seconds(proc.pid) - c0
                    rss = proc_rss_mib(proc.pid)
                    sha, pbytes = pack_digest_and_bytes(dst)
                    seen_pack_shas.add(sha)
                    pack_bytes = pbytes
                    if r == 0 and idx == 1:
                        runner.git("-C", str(dst), "fsck", "--strict")
                    shutil.rmtree(dst)
                    pair.append({"clone": idx, "wall_s": round(wall, 4), "srv_cpu_s": round(cpu, 4), "rss_mib": round(rss, 2), "pack_sha256": sha})
                ratio = (pair[1]["srv_cpu_s"] / pair[0]["srv_cpu_s"]) if pair[0]["srv_cpu_s"] > 0 else 1.0
                samples[mode].append({"round": r, "cold": pair[0], "warm": pair[1], "cpu_ratio": round(ratio, 4)})
            finally:
                stop_server(proc, stop, outp, drain)

    enabled_ratios = [s["cpu_ratio"] for s in samples["enabled"]]
    disabled_ratios = [s["cpu_ratio"] for s in samples["disabled"]]
    median_warm_ratio = statistics.median(enabled_ratios)
    median_aa_ratio = statistics.median(disabled_ratios)
    median_cold_cpu = statistics.median([s["cold"]["srv_cpu_s"] for s in samples["enabled"]])
    median_warm_cpu = statistics.median([s["warm"]["srv_cpu_s"] for s in samples["enabled"]])
    median_cold_wall = statistics.median([s["cold"]["wall_s"] for s in samples["enabled"]])
    median_warm_wall = statistics.median([s["warm"]["wall_s"] for s in samples["enabled"]])

    checks = {
        "bit-identical-packs": {
            "ok": len(seen_pack_shas) == 1,
            "detail": f"unique_packs={len(seen_pack_shas)} sha={next(iter(seen_pack_shas))[:16]} bytes={pack_bytes}",
        },
        "warm-cpu-under-target": {
            "ok": median_warm_ratio <= max_ratio,
            "detail": f"median warm/cold CPU={median_warm_ratio:.4f} ({median_warm_cpu:.3f}s / {median_cold_cpu:.3f}s), target<={max_ratio:.2f}",
        },
        "aa-control-stable": {
            "ok": 0.70 <= median_aa_ratio <= 1.30,
            "detail": f"median disabled A-A CPU ratio={median_aa_ratio:.4f}",
        },
    }
    report = {
        "corpus": corpus_kind,
        "object_count": obj_count,
        "pack_bytes": pack_bytes,
        "pack_sha256": next(iter(seen_pack_shas)),
        "cache_mib": cache_mib,
        "rounds": rounds,
        "median_cold_cpu_s": round(median_cold_cpu, 4),
        "median_warm_cpu_s": round(median_warm_cpu, 4),
        "median_cold_wall_s": round(median_cold_wall, 4),
        "median_warm_wall_s": round(median_warm_wall, 4),
        "median_warm_cpu_ratio": round(median_warm_ratio, 4),
        "median_aa_cpu_ratio": round(median_aa_ratio, 4),
        "samples": samples,
        "checks": checks,
        "passed": all(c["ok"] for c in checks.values()),
    }
    (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    for name, c in checks.items():
        require(c["ok"], f"{corpus_kind}/{name}: {c['detail']}")


def stage_soak(fg: str, root: Path, total_clones: int, cache_mib: int, workers: int) -> None:
    root.mkdir(parents=True, exist_ok=True)
    runner = Runner(root / "logs")
    # 4 mixed repositories served by ONE multi-repo fg serve-http listener:
    # - evo-sha1 (SHA-1 evolutionary source)
    # - evo-sha256 (SHA-256 evolutionary source)
    # - rand-sha1 (SHA-1 incompressible 3 MiB random blobs, exceeds per-repo budget when cache_mib=8)
    # - rand-sha256 (SHA-256 incompressible 3 MiB random blobs)
    specs = [
        ("evo-sha1", "sha1", "evo", "a1" * 16, "b1" * 16),
        ("evo-sha256", "sha256", "evo", "a2" * 16, "b2" * 16),
        ("rand-sha1", "sha1", "rand", "a3" * 16, "b3" * 16),
        ("rand-sha256", "sha256", "rand", "a4" * 16, "b4" * 16),
    ]
    token = secrets.token_hex(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    remote_env = BASE_ENV.copy()
    remote_env.update(
        GIT_CONFIG_COUNT="2",
        GIT_CONFIG_KEY_0="http.extraHeader",
        GIT_CONFIG_VALUE_0=f"Authorization: Bearer {token}",
        GIT_CONFIG_KEY_1="http.proxy",
        GIT_CONFIG_VALUE_1="",
    )

    catalog_lines = ["frankengit-http-repositories-v1"]
    repo_routes: list[tuple[str, str]] = []
    for name, fmt, kind, tenant, repo in specs:
        src = root / f"src-{name}"
        if kind == "evo":
            make_evolutionary_repo(runner, src, fmt, commits=8, files=4, lines_per_file=150)
        else:
            make_random_repo(runner, src, fmt, total_mib=3, tag=f"soak-{name}")
        storage = root / f"storage-{name}"
        runner.run([fg, "init", str(storage), tenant, repo, fmt])
        # Seed via one-shot git daemon
        proc, stop, url, senv, outp, _, drain = start_single_server(
            fg, storage, tenant, repo, root, f"seed-{name}", "git", 0, allow_receive=True,
        )
        try:
            runner.git("-C", str(src), "push", "--no-thin", url, "refs/heads/main:refs/heads/main", env=senv)
        finally:
            stop_server(proc, stop, outp, drain)
        header = runner.run([
            fg, "serve-http", str(storage), tenant, repo, "127.0.0.1:0",
            "--trusted-local", "--print-credentials-header",
        ])
        parts = header.split()
        require(len(parts) == 4 and parts[0] == "frankengit-http-credentials-v1", f"unexpected header: {header}")
        incarnation = parts[3]
        creds_path = root / f"creds-{name}"
        private_file(creds_path, f"{header}\n{token_hash} {PRINCIPAL} read\n")
        route = f"/mixed/{name}.git"
        catalog_lines.append(f"{route} {storage} {tenant} {repo} {incarnation} {creds_path} read-only -")
        repo_routes.append((name, route))

    catalog_path = root / "repositories"
    private_file(catalog_path, "\n".join(catalog_lines) + "\n")
    stop = root / "soak.stop"
    out_path = root / "soak.out"
    err_path = root / "soak.err"
    args = [
        fg, "serve-http", "127.0.0.1:0",
        "--trusted-local", "--repositories-file", str(catalog_path),
        "--continuous", "--stop-file", str(stop),
        "--max-in-flight", str(max(4, workers)),
        "--session-timeout-secs", "120",
        "--processing-timeout-secs", "120",
        "--received-pack-cache-mib", "0",
        "--pack-cache-mib", str(cache_mib),
    ]
    with out_path.open("wb") as out, err_path.open("wb") as err:
        proc = subprocess.Popen(
            args, env=BASE_ENV, stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, start_new_session=True,
        )
    with OWNED_LOCK:
        OWNED.add(proc)

    try:
        base_url = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            require(
                proc.poll() is None,
                f"multi-repo server exited early: {err_path.read_text(errors='replace')[-4000:]}",
            )
            for row in records(out_path):
                if row.get("type") == "smart_http_listening":
                    base_url = row["url"].rstrip("/") if "url" in row else f"http://{row['address']}"
                    break
            if base_url:
                break
            time.sleep(0.02)
        require(base_url is not None, "multi-repo server timed out before readiness")

        rss_before_warmup = proc_rss_mib(proc.pid)
        expected_pack_sha: dict[str, str] = {}
        clones_dir = root / "clones"
        clones_dir.mkdir()

        def do_clone(clone_id: int) -> tuple[str, str]:
            name, route = repo_routes[clone_id % len(repo_routes)]
            dst = clones_dir / f"c-{clone_id:05d}.git"
            try:
                runner.git("clone", "--mirror", f"{base_url}{route}", str(dst), env=remote_env, log_output=False)
                sha, _ = pack_digest_and_bytes(dst)
                return name, sha
            finally:
                shutil.rmtree(dst, ignore_errors=True)

        # Warmup pass: 1 clone per repository to establish post-warmup baseline
        for idx in range(len(repo_routes)):
            name, sha = do_clone(idx)
            expected_pack_sha[name] = sha
        baseline_rss = proc_rss_mib(proc.pid)
        rss_samples = [{"clone": len(repo_routes), "rss_mib": round(baseline_rss, 2)}]
        peak_rss = baseline_rss
        completed = len(repo_routes)
        remaining = max(0, total_clones - completed)
        sample_every = max(1, total_clones // 25)

        t_start = time.monotonic()
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(do_clone, i) for i in range(completed, total_clones)]
            for fut in as_completed(futs):
                name, sha = fut.result()
                require(sha == expected_pack_sha[name], f"pack digest drift for {name}: {sha} != {expected_pack_sha[name]}")
                completed += 1
                if completed % sample_every == 0 or completed == total_clones:
                    rss = proc_rss_mib(proc.pid)
                    if rss > peak_rss:
                        peak_rss = rss
                    rss_samples.append({"clone": completed, "rss_mib": round(rss, 2)})
        elapsed = time.monotonic() - t_start
        final_rss = proc_rss_mib(proc.pid)
        peak_rss = max(peak_rss, final_rss)
        mid_rss = rss_samples[len(rss_samples) // 2]["rss_mib"]

        # Bound: post-warmup baseline + configured cache_mib + generous fixed
        # allocator/in-flight headroom (64 MiB for concurrent worker buffers/glibc arenas),
        # AND second-half drift must remain bounded (no unbounded per-clone leak).
        allowed_peak = baseline_rss + cache_mib + 64.0
        second_half_growth = final_rss - mid_rss
        drain_receipt = stop_server(proc, stop, out_path, "smart_http_drained")

        checks = {
            "all-clones-completed": {
                "ok": completed == total_clones,
                "detail": f"completed={completed}/{total_clones} in {elapsed:.1f}s across {len(repo_routes)} mixed repos",
            },
            "rss-within-bound": {
                "ok": peak_rss <= allowed_peak,
                "detail": f"before={rss_before_warmup:.1f}MiB baseline={baseline_rss:.1f}MiB peak={peak_rss:.1f}MiB final={final_rss:.1f}MiB allowed={allowed_peak:.1f}MiB (cache={cache_mib}MiB)",
            },
            "no-unbounded-growth": {
                "ok": second_half_growth <= max(32.0, cache_mib * 2.0),
                "detail": f"mid={mid_rss:.1f}MiB final={final_rss:.1f}MiB growth={second_half_growth:+.1f}MiB",
            },
            "clean-drain": {
                "ok": drain_receipt.get("completed_transports", 0) >= total_clones,
                "detail": f"drain completed_transports={drain_receipt.get('completed_transports')}",
            },
        }
        report = {
            "total_clones": total_clones,
            "mixed_repos": [r[0] for r in repo_routes],
            "cache_mib": cache_mib,
            "workers": workers,
            "elapsed_s": round(elapsed, 2),
            "rss_before_warmup_mib": round(rss_before_warmup, 2),
            "baseline_rss_mib": round(baseline_rss, 2),
            "mid_rss_mib": round(mid_rss, 2),
            "final_rss_mib": round(final_rss, 2),
            "peak_rss_mib": round(peak_rss, 2),
            "allowed_peak_mib": round(allowed_peak, 2),
            "rss_samples": rss_samples,
            "checks": checks,
            "passed": all(c["ok"] for c in checks.values()),
        }
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        for name, c in checks.items():
            require(c["ok"], f"soak/{name}: {c['detail']}")
    finally:
        kill_owned(proc)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        with OWNED_LOCK:
            OWNED.discard(proc)


try:
    stage, fg_arg, stage_root, *extra = sys.argv[1:]
    fg_path = str(Path(fg_arg).resolve(strict=True))
    out_dir = Path(stage_root).resolve()
    if stage == "parity":
        stage_parity(fg_path, out_dir)
    elif stage == "perf":
        corpus_kind, random_mib_s, rounds_s, max_ratio_s, *evo_args = extra
        evo_commits = int(evo_args[0]) if len(evo_args) > 0 else 40
        evo_files = int(evo_args[1]) if len(evo_args) > 1 else 12
        evo_lines = int(evo_args[2]) if len(evo_args) > 2 else 800
        stage_perf(
            fg_path, out_dir, corpus_kind, int(random_mib_s), int(rounds_s), float(max_ratio_s),
            evo_commits=evo_commits, evo_files=evo_files, evo_lines=evo_lines,
        )
    elif stage == "soak":
        clones_s, cache_mib_s, workers_s = extra
        stage_soak(fg_path, out_dir, int(clones_s), int(cache_mib_s), int(workers_s))
    else:
        raise RuntimeError(f"unknown stage {stage}")
except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
    print(f"pack computation cache campaign failed: {err}", file=sys.stderr)
    raise SystemExit(1)
finally:
    with OWNED_LOCK:
        procs = tuple(OWNED)
    for child in procs:
        kill_owned(child)
        with contextlib.suppress(subprocess.TimeoutExpired):
            child.wait(timeout=5)
PY

assert_result_checks() {
  local prefix="$1"
  local result_json="$2"
  local rows
  rows=$(python3 - "$result_json" <<'PY'
import json, sys
try:
    checks = json.load(open(sys.argv[1]))["checks"]
except (OSError, ValueError, KeyError):
    checks = {}
for name, row in checks.items():
    ok = "true" if row.get("ok") is True else "false"
    detail = str(row.get("detail", "")).replace("\t", " ").replace("\n", " ")
    print(f"{name}\t{ok}\t{detail}")
PY
)
  [ -n "$rows" ] || { fge_assert_eq "${prefix}-report-present" true false "result.json missing checks"; return; }
  while IFS=$'\t' read -r cname cok cdetail; do
    fge_assert_eq "${prefix}-${cname}" true "$cok" "$cdetail"
  done <<< "$rows"
}

# Stage 1: Transport + hash-format parity (git:// and HTTP, SHA-1 and SHA-256)
fge_phase action
fge_note parity "bit-identical packs across disabled/cold/warm/evicted over git:// and HTTP in SHA-1 and SHA-256"
fge_capture parity timeout --kill-after=10s 300s python3 "$WORK/driver.py" parity "$FG_BIN" "$WORK/parity" || true
fge_assert_exit PCC-parity-run 0 "$FGE_LAST_EXIT" 'parity stage completed'
fge_phase assert
assert_result_checks PCC-parity "$WORK/parity/result.json"
[ -f "$WORK/parity/result.json" ] && fge_artifact "$WORK/parity/result.json" json

# Stage 2a: Alternated cold-vs-warm server CPU + A-A control (evolutionary delta corpus)
fge_phase action
fge_note perf-evolutionary "alternated cold vs warm server CPU with A-A control on evolutionary corpus"
fge_capture perf-evolutionary timeout --kill-after=10s 600s python3 "$WORK/driver.py" perf \
  "$FG_BIN" "$WORK/perf-evolutionary" evolutionary "$GRVL_RANDOM_MIB" "$GRVL_PERF_ROUNDS" "$GRVL_MAX_WARM_CPU_RATIO" \
  "$GRVL_EVO_COMMITS" "$GRVL_EVO_FILES" "$GRVL_EVO_LINES" || true
fge_assert_exit PCC-perf-evo-run 0 "$FGE_LAST_EXIT" 'evolutionary perf stage completed'
fge_phase assert
assert_result_checks PCC-perf-evo "$WORK/perf-evolutionary/result.json"
[ -f "$WORK/perf-evolutionary/result.json" ] && fge_artifact "$WORK/perf-evolutionary/result.json" json

# Stage 2b: Alternated cold-vs-warm server CPU + A-A control (random incompressible corpus)
fge_phase action
fge_note perf-random "alternated cold vs warm server CPU with A-A control on ${GRVL_RANDOM_MIB} MiB random corpus"
fge_capture perf-random timeout --kill-after=10s 1800s python3 "$WORK/driver.py" perf \
  "$FG_BIN" "$WORK/perf-random" random "$GRVL_RANDOM_MIB" "$GRVL_PERF_ROUNDS" "$GRVL_MAX_WARM_CPU_RATIO" || true
fge_assert_exit PCC-perf-rand-run 0 "$FGE_LAST_EXIT" 'random-corpus perf stage completed'
fge_phase assert
assert_result_checks PCC-perf-rand "$WORK/perf-random/result.json"
[ -f "$WORK/perf-random/result.json" ] && fge_artifact "$WORK/perf-random/result.json" json

# Stage 3: Bounded RSS across mixed repositories in one multi-repo HTTP listener
fge_phase action
fge_note rss-soak "${GRVL_SOAK_CLONES} clones across 4 mixed repositories under --pack-cache-mib ${GRVL_SOAK_CACHE_MIB}"
fge_capture rss-soak timeout --kill-after=10s 1800s python3 "$WORK/driver.py" soak \
  "$FG_BIN" "$WORK/soak" "$GRVL_SOAK_CLONES" "$GRVL_SOAK_CACHE_MIB" "$GRVL_SOAK_WORKERS" || true
fge_assert_exit PCC-soak-run 0 "$FGE_LAST_EXIT" 'mixed-repo bounded-RSS soak stage completed'
fge_phase assert
assert_result_checks PCC-soak "$WORK/soak/result.json"
[ -f "$WORK/soak/result.json" ] && fge_artifact "$WORK/soak/result.json" json

fge_phase teardown
