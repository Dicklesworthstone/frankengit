#!/usr/bin/env python3
"""Exercise many-ref import, atomic push, mirror push, --tags push, and bounds with stock Git.

The corpus mixes branches, lightweight tags and annotated tags. Every run uses
a fresh node, compares every resulting reference against BOTH the source
for-each-ref map AND a pinned upstream oracle `git daemon` `ls-remote` map,
measures fg wall/CPU/peak-RSS costs, and verifies retry idempotency.

Supported operations (--operations):
  - import: fg import of N mixed refs, verified against oracle daemon ls-remote
  - atomic: stock `git push --atomic --mirror` of N mixed refs
  - mirror: stock `git push --mirror` of N mixed refs
  - tags: stock `git push --tags` of --tag-count (default 500) mixed tags
  - atomic-bound: permitted twin at --atomic-limit (4,096) + refused over-bound (4,097)
  - non-atomic-over-bound: refused over-bound at --non-atomic-limit + 1 (16,385)
    paired with the permitted limit (16,384). A smaller --non-atomic-twin-count
    selects a diagnostic run that cannot establish the adjacent boundary.

Use `--counts 64,256,1024,4096 --aa-repeats 2` for the command-boundary cost
campaign (frankengit-p9b5). Timings are observations of the supplied binary
and host, not a release performance claim. Every spawned fg and oracle daemon
process is owned and drained on teardown.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from stock_transport_capabilities import (
    Git,
    PRINCIPAL,
    REPOSITORY,
    TENANT,
    free_port,
    ref_map,
    text,
    wait_listening,
)

DEFAULT_ATOMIC_LIMIT = 4096
DEFAULT_NON_ATOMIC_LIMIT = 16384
DEFAULT_TAG_COUNT = 500
DEFAULT_TIMEOUT = 600
SUPPORTED_OPERATIONS = (
    "import",
    "atomic",
    "mirror",
    "tags",
    "atomic-bound",
    "non-atomic-over-bound",
)
_VMHWM_RE = re.compile(r"^VmHWM:\s+(\d+)\s+kB$", re.MULTILINE)


@dataclasses.dataclass
class ProcessMetrics:
    cpu_seconds: float | None = None
    max_rss_kib: int | None = None
    wait_cpu_seconds: float | None = None
    wait_max_rss_kib: int | None = None


@dataclasses.dataclass
class ServedTarget:
    url: str
    env: dict[str, str]
    process: subprocess.Popen[bytes]
    metrics: ProcessMetrics


def expected_command_limit_refusal(limit: int) -> str:
    """Exact pre-admission refusal emitted by smart_http::command_limit."""
    return (
        "fatal: remote error: receive command count exceeded: "
        f"observed at least {limit + 1}; maximum {limit}; "
        f"split the push into batches of at most {limit} commands; "
        "this invocation stopped before admission"
    )


def strip_head_and_peeled(raw: dict[str, str]) -> dict[str, str]:
    """Return canonical ref entries excluding HEAD and peeled tag lines."""
    return {
        name: oid
        for name, oid in raw.items()
        if name != "HEAD" and not name.endswith("^{}")
    }


def peeled_tags(raw: dict[str, str]) -> dict[str, str]:
    """Return only peeled tag lines (`refs/tags/*^{}`) from ls-remote output."""
    return {name: oid for name, oid in raw.items() if name.endswith("^{}")}


def compare_ref_maps(
    fg_raw: dict[str, str],
    oracle_raw: dict[str, str],
    expected: dict[str, str],
) -> dict[str, object]:
    """Compare fg ls-remote against both expected refs and oracle daemon ls-remote."""
    fg_norm = strip_head_and_peeled(fg_raw)
    oracle_norm = strip_head_and_peeled(oracle_raw)
    fg_peeled = peeled_tags(fg_raw)
    oracle_peeled = peeled_tags(oracle_raw)
    refs_equal = fg_norm == expected
    oracle_refs_equal = fg_norm == oracle_norm
    oracle_peeled_equal = fg_peeled == oracle_peeled
    oracle_head_equal = fg_raw.get("HEAD") == oracle_raw.get("HEAD")
    discrepancy = ""
    if not refs_equal or not oracle_refs_equal or not oracle_peeled_equal or not oracle_head_equal:
        missing_expected = sorted(set(expected) - set(fg_norm))[:5]
        extra_fg = sorted(set(fg_norm) - set(expected))[:5]
        mismatched = sorted(
            name
            for name in set(expected) & set(fg_norm)
            if expected[name] != fg_norm[name]
        )[:5]
        oracle_diff = sorted(
            (set(oracle_norm) ^ set(fg_norm))
            | {
                name
                for name in set(oracle_norm) & set(fg_norm)
                if oracle_norm[name] != fg_norm[name]
            }
        )[:5]
        peeled_diff = sorted(
            (set(oracle_peeled) ^ set(fg_peeled))
            | {
                name
                for name in set(oracle_peeled) & set(fg_peeled)
                if oracle_peeled[name] != fg_peeled[name]
            }
        )[:5]
        discrepancy = (
            f"missing_expected={missing_expected} extra_fg={extra_fg} "
            f"mismatched={mismatched} oracle_diff={oracle_diff} "
            f"peeled_diff={peeled_diff} "
            f"head=({fg_raw.get('HEAD')!r}!={oracle_raw.get('HEAD')!r})"
        )
    return {
        "observed_refs": len(fg_norm),
        "oracle_refs": len(oracle_norm),
        "refs_equal": refs_equal,
        "oracle_refs_equal": oracle_refs_equal,
        "oracle_peeled_equal": oracle_peeled_equal,
        "oracle_head_equal": oracle_head_equal,
        "discrepancy": discrepancy,
    }


def parse_proc_stat_cpu_seconds(stat_text: str, clk_tck: int) -> float | None:
    """Parse utime + stime in seconds from Linux /proc/<pid>/stat text."""
    if clk_tck <= 0:
        return None
    rparen = stat_text.rfind(")")
    if rparen < 0:
        return None
    fields = stat_text[rparen + 1 :].split()
    # After `(comm)`, fields[0] is field 3 (state); utime is field 14 (idx 11),
    # stime is field 15 (idx 12).
    if len(fields) <= 12:
        return None
    try:
        utime = int(fields[11])
        stime = int(fields[12])
    except ValueError:
        return None
    if utime < 0 or stime < 0:
        return None
    return (utime + stime) / float(clk_tck)


def parse_proc_status_vmhwm_kib(status_text: str) -> int | None:
    """Parse VmHWM (peak RSS in KiB) from Linux /proc/<pid>/status text."""
    match = _VMHWM_RE.search(status_text)
    if not match:
        return None
    return int(match.group(1))


def read_proc_cpu_seconds(pid: int) -> float | None:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        clk_tck = int(os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError):
        return None
    return parse_proc_stat_cpu_seconds(stat_text, clk_tck)


def read_proc_vmhwm_kib(pid: int) -> int | None:
    try:
        status_text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return parse_proc_status_vmhwm_kib(status_text)


def wait_with_rusage(
    process: subprocess.Popen[bytes], timeout: float
) -> tuple[int, float | None, int | None, bool]:
    """Wait for a child process via os.wait4 to collect exact CPU and peak RSS."""
    timed_out = False

    def _kill() -> None:
        nonlocal timed_out
        timed_out = True
        with contextlib.suppress(OSError):
            process.kill()

    timer = threading.Timer(timeout, _kill)
    timer.daemon = True
    timer.start()
    try:
        _, status, rusage = os.wait4(process.pid, 0)
    finally:
        timer.cancel()
    returncode = os.waitstatus_to_exitcode(status)
    process.returncode = returncode
    cpu_seconds = float(rusage.ru_utime) + float(rusage.ru_stime)
    max_rss_kib = int(rusage.ru_maxrss)
    return returncode, cpu_seconds, max_rss_kib, timed_out


def run_command_measured(
    args: list[str],
    work_dir: Path,
    label: str,
    timeout: float,
) -> tuple[subprocess.CompletedProcess[bytes], float, ProcessMetrics]:
    """Run one subprocess while recording wall, CPU, and peak RSS via wait4."""
    out_path = work_dir / f"{label}.stdout"
    err_path = work_dir / f"{label}.stderr"
    with out_path.open("wb") as out_f, err_path.open("wb") as err_f:
        start = time.monotonic()
        proc = subprocess.Popen(args, stdout=out_f, stderr=err_f)
        rc, cpu_s, rss_kib, timed_out = wait_with_rusage(proc, timeout)
        elapsed = time.monotonic() - start
    stdout_bytes = out_path.read_bytes()
    stderr_bytes = err_path.read_bytes()
    if timed_out:
        raise subprocess.TimeoutExpired(args, timeout, output=stdout_bytes, stderr=stderr_bytes)
    completed = subprocess.CompletedProcess(args, rc, stdout_bytes, stderr_bytes)
    metrics = ProcessMetrics(
        cpu_seconds=cpu_s,
        max_rss_kib=rss_kib,
        wait_cpu_seconds=cpu_s,
        wait_max_rss_kib=rss_kib,
    )
    return completed, elapsed, metrics


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def current_loadavg() -> list[float] | None:
    try:
        return [round(v, 2) for v in os.getloadavg()]
    except OSError:
        return None


def corpus(git: Git, root: Path, fmt: str, count: int) -> tuple[Path, dict[str, str]]:
    """Build a deterministic repository with `count` mixed branches and tags."""
    source = root / f"source-{fmt}-{count}"
    if source.exists():
        actual = git.out("-C", source, "for-each-ref", "--format=%(refname) %(objectname)")
        refs = dict(line.split() for line in actual.splitlines() if line)
        if len(refs) == count:
            return source, refs
        shutil.rmtree(source)
    git.run("init", "-q", f"--object-format={fmt}", "-b", "main", source, check=True)
    (source / "README").write_text("many-ref admission corpus\n", encoding="utf-8")
    git.run("-C", source, "add", "README", check=True)
    git.run("-C", source, "commit", "-qm", "base", check=True)
    tip = git.out("-C", source, "rev-parse", "HEAD")
    tag = git.run(
        "-C",
        source,
        "mktag",
        check=True,
        input_bytes=(
            f"object {tip}\ntype commit\ntag annotated\n"
            "tagger Admission <admission@example.invalid> 0 +0000\n\n"
            "annotated tag body\n"
        ).encode(),
    ).stdout.decode().strip()
    refs = {"refs/heads/main": tip}
    for index in range(count - 1):
        kind = index % 3
        prefix = ("refs/heads/branch", "refs/tags/light", "refs/tags/annotated")[kind]
        refs[f"{prefix}-{index:05}"] = tag if kind == 2 else tip
    commands = "".join(f"update {name} {oid}\n" for name, oid in refs.items())
    git.run("-C", source, "update-ref", "--stdin", input_bytes=commands.encode(), check=True)
    actual = git.out("-C", source, "for-each-ref", "--format=%(refname) %(objectname)")
    assert dict(line.split() for line in actual.splitlines()) == refs
    return source, refs


def check_boundary_refs(permitted: dict[str, str], refused: dict[str, str],
                        count: int, limit: int) -> None:
    """Every shared command must have the same name and object in both pushes."""
    if (len(permitted) != count or len(refused) != limit + 1
            or any(refused.get(ref) != oid for ref, oid in permitted.items())):
        raise ValueError("push boundary corpora differ in command count or shared ref targets")


def corpus_tags(git: Git, root: Path, fmt: str, tag_count: int) -> tuple[Path, dict[str, str]]:
    """Build a repository with `refs/heads/main` plus `tag_count` lightweight/annotated tags."""
    source = root / f"source-tags-{fmt}-{tag_count}"
    if source.exists():
        actual = git.out("-C", source, "for-each-ref", "--format=%(refname) %(objectname)")
        all_refs = dict(line.split() for line in actual.splitlines() if line)
        tag_refs = {k: v for k, v in all_refs.items() if k.startswith("refs/tags/")}
        if len(tag_refs) == tag_count and "refs/heads/main" in all_refs:
            return source, tag_refs
        shutil.rmtree(source)
    git.run("init", "-q", f"--object-format={fmt}", "-b", "main", source, check=True)
    (source / "README").write_text("many-ref tags corpus\n", encoding="utf-8")
    git.run("-C", source, "add", "README", check=True)
    git.run("-C", source, "commit", "-qm", "base", check=True)
    tip = git.out("-C", source, "rev-parse", "HEAD")
    tag = git.run(
        "-C",
        source,
        "mktag",
        check=True,
        input_bytes=(
            f"object {tip}\ntype commit\ntag annotated-release\n"
            "tagger Admission <admission@example.invalid> 0 +0000\n\n"
            "annotated tag body\n"
        ).encode(),
    ).stdout.decode().strip()
    tag_refs: dict[str, str] = {}
    for index in range(tag_count):
        if index % 2 == 0:
            tag_refs[f"refs/tags/light-{index:05}"] = tip
        else:
            tag_refs[f"refs/tags/annotated-{index:05}"] = tag
    commands = "".join(f"update {name} {oid}\n" for name, oid in tag_refs.items())
    git.run("-C", source, "update-ref", "--stdin", input_bytes=commands.encode(), check=True)
    actual = git.out("-C", source, "for-each-ref", "--format=%(refname) %(objectname)")
    all_refs = dict(line.split() for line in actual.splitlines())
    assert {k: v for k, v in all_refs.items() if k.startswith("refs/tags/")} == tag_refs
    assert all_refs.get("refs/heads/main") == tip
    return source, tag_refs


@contextlib.contextmanager
def oracle_daemon(git: Git, root: Path, label: str, fmt: str):
    """Run an empty bare repo under pinned `git daemon --enable=receive-pack` on loopback."""
    base = root / f"oracle-{label}"
    repo = base / f"{REPOSITORY}.git"
    base.mkdir(parents=True, exist_ok=True)
    git.run("init", "-q", "--bare", "-b", "main", f"--object-format={fmt}", repo, check=True)
    (repo / "git-daemon-export-ok").write_bytes(b"")
    port = free_port()
    out_f = (root / f"oracle-{label}.out").open("wb")
    err_f = (root / f"oracle-{label}.err").open("wb")
    process = subprocess.Popen(
        [
            "git",
            "daemon",
            "--reuseaddr",
            "--listen=127.0.0.1",
            f"--port={port}",
            f"--base-path={base}",
            "--export-all",
            "--enable=receive-pack",
            str(base),
        ],
        env=git.env,
        stdout=out_f,
        stderr=err_f,
    )
    try:
        wait_listening(port, process)
        yield f"git://127.0.0.1:{port}/{REPOSITORY}.git"
    finally:
        with contextlib.suppress(OSError):
            process.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=15)
        if process.poll() is None:
            with contextlib.suppress(OSError):
                process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=15)
        out_f.close()
        err_f.close()


def oracle_ls_remote(
    git: Git,
    root: Path,
    label: str,
    fmt: str,
    source: Path,
    operation: str,
) -> dict[str, str]:
    """Push the same corpus to an upstream oracle git daemon and return its ls-remote."""
    with oracle_daemon(git, root, label, fmt) as url:
        args = ["-C", source, "push", "--porcelain"]
        if operation == "atomic":
            args.extend(["--atomic", "--mirror", url])
        elif operation == "tags":
            args.extend(["--tags", url])
        else:
            args.extend(["--mirror", url])
        git.run(*args, check=True)
        return ref_map(git, url, {})


@contextlib.contextmanager
def served_measured(
    fg: str,
    transport: str,
    node: Path,
    root: Path,
    timeout: float,
):
    """Yield a ServedTarget for one continuous fg service with CPU and peak-RSS tracking."""
    label = f"{transport}-{node.name}"
    stop = root / f"{label}.stop"
    out = (root / f"{label}.out").open("wb")
    err = (root / f"{label}.err").open("wb")
    common = ["--continuous", "--stop-file", str(stop), "--max-in-flight", "1"]
    extra_env: dict[str, str] = {}
    if transport == "http":
        header = subprocess.run(
            [
                fg,
                "serve-http",
                str(node),
                TENANT,
                REPOSITORY,
                "127.0.0.1:0",
                "--trusted-local",
                "--print-credentials-header",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        ).stdout.strip()
        token = secrets.token_hex(32)
        grants = root / f"{label}.grants"
        with os.fdopen(os.open(grants, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
            handle.write(f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read,receive\n")
        args = [
            fg,
            "serve-http",
            str(node),
            TENANT,
            REPOSITORY,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(grants),
            "--allow-receive",
            *common,
        ]
        extra_env = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {token}",
        }
    elif transport == "git":
        port = free_port()
        args = [
            fg,
            "serve",
            str(node),
            TENANT,
            REPOSITORY,
            f"127.0.0.1:{port}",
            "--receive-principal",
            PRINCIPAL,
            *common,
        ]
    else:
        port = free_port()
        key = root / f"{label}-key"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-C", "admission", "-q"],
            check=True,
            timeout=timeout,
        )
        public = base64.b64decode(Path(f"{key}.pub").read_text().split()[1])[-32:].hex()
        deploy = root / f"{label}.deploy"
        deploy.write_text(f"{public} {PRINCIPAL} read,write\n", encoding="utf-8")
        deploy.chmod(0o600)
        host = root / f"{label}.host"
        host.write_text(secrets.token_hex(32), encoding="utf-8")
        args = [
            fg,
            "serve-ssh",
            str(node),
            TENANT,
            REPOSITORY,
            f"127.0.0.1:{port}",
            "--host-key-file",
            str(host),
            "--deploy-keys-file",
            str(deploy),
            "--unowned-repositories",
            "--allow-receive",
            *common,
        ]
        extra_env = {
            "GIT_SSH_COMMAND": (
                f"ssh -p {port} -i {key} -o StrictHostKeyChecking=no "
                "-o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR"
            )
        }
    metrics = ProcessMetrics()
    process = subprocess.Popen([str(a) for a in args], stdout=out, stderr=err)
    try:
        if transport == "http":
            url = None
            started = time.monotonic()
            while url is None and time.monotonic() - started < 60:
                if process.poll() is not None:
                    raise RuntimeError("serve-http exited before readiness")
                for line in (root / f"{label}.out").read_text(errors="replace").splitlines():
                    with contextlib.suppress(json.JSONDecodeError):
                        value = json.loads(line)
                        if value.get("type") == "smart_http_listening":
                            url = value["url"]
                time.sleep(0.05)
            if url is None:
                raise RuntimeError("serve-http never reported readiness")
        else:
            wait_listening(port, process)
            scheme = "git" if transport == "git" else "ssh"
            user = "" if transport == "git" else "git@"
            url = f"{scheme}://{user}127.0.0.1:{port}/{REPOSITORY}.git"
        yield ServedTarget(url=url, env=extra_env, process=process, metrics=metrics)
    finally:
        stop.touch()
        _, wait_cpu, wait_rss, timed_out = wait_with_rusage(process, timeout=120)
        if timed_out and process.poll() is None:
            with contextlib.suppress(OSError):
                process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=30)
        metrics.wait_cpu_seconds = wait_cpu
        metrics.wait_max_rss_kib = wait_rss
        out.close()
        err.close()


def run_git_with_timeout(
    git: Git, *args, env: dict[str, str] | None = None, timeout: float = DEFAULT_TIMEOUT
) -> subprocess.CompletedProcess[bytes]:
    merged = dict(git.env, **(env or {}))
    return subprocess.run(
        ["git", *map(str, args)],
        env=merged,
        capture_output=True,
        timeout=timeout,
    )


def run_positive_case(
    fg: str,
    git: Git,
    root: Path,
    fmt: str,
    count: int,
    operation: str,
    transport: str,
    source: Path,
    expected: dict[str, str],
    oracle_raw: dict[str, str],
    repeat: int,
    timeout: float,
    case_suffix: str = "",
) -> dict[str, object]:
    """Execute one permitted import/push case and verify against expected + oracle daemon."""
    suffix = f"-{case_suffix}" if case_suffix else ""
    label = f"{fmt}-{count}-{operation}{suffix}-{transport}-r{repeat}"
    node = root / f"node-{label}"
    subprocess.run(
        [fg, "init", str(node), TENANT, REPOSITORY, fmt],
        check=True,
        capture_output=True,
        timeout=timeout,
    )
    load_before = current_loadavg()
    elapsed: float | None = None
    fg_cpu: float | None = None
    fg_rss_kib: int | None = None
    import_retry = None
    result: subprocess.CompletedProcess[bytes] | None = None

    if operation == "import":
        result, elapsed, proc_metrics = run_command_measured(
            [
                fg,
                "import",
                str(node),
                TENANT,
                REPOSITORY,
                PRINCIPAL,
                f"import-{label}",
                str(source / ".git"),
            ],
            root,
            label,
            timeout,
        )
        fg_cpu = proc_metrics.cpu_seconds
        fg_rss_kib = proc_metrics.max_rss_kib
        if result.returncode == 0:
            import_retry = subprocess.run(
                [
                    fg,
                    "import",
                    str(node),
                    TENANT,
                    REPOSITORY,
                    PRINCIPAL,
                    f"import-{label}",
                    str(source / ".git"),
                ],
                capture_output=True,
                timeout=timeout,
            )

    with served_measured(fg, transport, node, root, timeout) as target:
        push_args: list[object] = []
        if operation != "import":
            push_args = ["-C", source, "push", "--porcelain"]
            if operation == "atomic":
                push_args.extend(["--atomic", "--mirror", target.url])
            elif operation == "tags":
                push_args.extend(["--tags", target.url])
            else:
                push_args.extend(["--mirror", target.url])
            cpu_before = read_proc_cpu_seconds(target.process.pid)
            start = time.monotonic()
            result = run_git_with_timeout(git, *push_args, env=target.env, timeout=timeout)
            elapsed = time.monotonic() - start
            cpu_after = read_proc_cpu_seconds(target.process.pid)
            if cpu_before is not None and cpu_after is not None:
                fg_cpu = max(0.0, cpu_after - cpu_before)
            fg_rss_kib = read_proc_vmhwm_kib(target.process.pid)
        assert result is not None
        fg_raw = ref_map(git, target.url, target.env)
        cmp = compare_ref_maps(fg_raw, oracle_raw, expected)
        retry_ok = False
        if (
            result.returncode == 0
            and cmp["refs_equal"]
            and cmp["oracle_refs_equal"]
            and cmp["oracle_peeled_equal"]
            and cmp["oracle_head_equal"]
        ):
            if operation == "import":
                assert import_retry is not None
                retry = import_retry
            else:
                retry = run_git_with_timeout(git, *push_args, env=target.env, timeout=timeout)
            again_raw = ref_map(git, target.url, target.env)
            again_cmp = compare_ref_maps(again_raw, oracle_raw, expected)
            retry_ok = bool(
                retry.returncode == 0
                and again_cmp["refs_equal"]
                and again_cmp["oracle_refs_equal"]
                and again_cmp["oracle_peeled_equal"]
                and again_cmp["oracle_head_equal"]
            )
    load_after = current_loadavg()
    if fg_rss_kib is None and target.metrics.wait_max_rss_kib is not None:
        fg_rss_kib = target.metrics.wait_max_rss_kib
    ok = bool(
        result.returncode == 0
        and cmp["refs_equal"]
        and cmp["oracle_refs_equal"]
        and cmp["oracle_peeled_equal"]
        and cmp["oracle_head_equal"]
        and retry_ok
    )
    detail = text(result)[-1200:]
    if cmp["discrepancy"]:
        detail = f"{cmp['discrepancy']} | {detail}"[-1200:]
    return {
        "id": label,
        "ok": ok,
        "kind": "permitted",
        "format": fmt,
        "commands": count,
        "operation": operation,
        "transport": transport,
        "repeat": repeat,
        "seconds": round(elapsed, 6) if elapsed is not None else None,
        "fg_cpu_seconds": round(fg_cpu, 6) if fg_cpu is not None else None,
        "fg_max_rss_kib": fg_rss_kib,
        "loadavg_before": load_before,
        "loadavg_after": load_after,
        "exit": result.returncode,
        "expected_refs": len(expected),
        "observed_refs": cmp["observed_refs"],
        "oracle_refs": cmp["oracle_refs"],
        "refs_equal": cmp["refs_equal"],
        "oracle_refs_equal": cmp["oracle_refs_equal"],
        "oracle_peeled_equal": cmp["oracle_peeled_equal"],
        "oracle_head_equal": cmp["oracle_head_equal"],
        "retry_ok": retry_ok,
        "detail": detail,
    }


def run_over_bound_refusal_case(
    fg: str,
    git: Git,
    root: Path,
    fmt: str,
    limit: int,
    atomic: bool,
    transport: str,
    source: Path,
    repeat: int,
    timeout: float,
) -> dict[str, object]:
    """Push `limit + 1` commands and assert a typed pre-admission refusal with zero refs published."""
    count = limit + 1
    mode = "atomic-over-bound" if atomic else "non-atomic-over-bound"
    label = f"{fmt}-{count}-{mode}-{transport}-r{repeat}"
    node = root / f"node-{label}"
    subprocess.run(
        [fg, "init", str(node), TENANT, REPOSITORY, fmt],
        check=True,
        capture_output=True,
        timeout=timeout,
    )
    expected_msg = expected_command_limit_refusal(limit)
    load_before = current_loadavg()
    fg_cpu: float | None = None
    fg_rss_kib: int | None = None
    with served_measured(fg, transport, node, root, timeout) as target:
        push_args: list[object] = ["-C", source, "push", "--porcelain"]
        if atomic:
            push_args.append("--atomic")
        push_args.extend(["--mirror", target.url])
        cpu_before = read_proc_cpu_seconds(target.process.pid)
        start = time.monotonic()
        result = run_git_with_timeout(git, *push_args, env=target.env, timeout=timeout)
        elapsed = time.monotonic() - start
        cpu_after = read_proc_cpu_seconds(target.process.pid)
        if cpu_before is not None and cpu_after is not None:
            fg_cpu = max(0.0, cpu_after - cpu_before)
        fg_rss_kib = read_proc_vmhwm_kib(target.process.pid)
        remote_after = strip_head_and_peeled(ref_map(git, target.url, target.env))
    load_after = current_loadavg()
    if fg_rss_kib is None and target.metrics.wait_max_rss_kib is not None:
        fg_rss_kib = target.metrics.wait_max_rss_kib
    combined = text(result)
    typed_refusal = expected_msg in combined
    zero_published = len(remote_after) == 0
    ok = result.returncode != 0 and typed_refusal and zero_published
    return {
        "id": label,
        "ok": ok,
        "kind": "refused_over_bound",
        "format": fmt,
        "commands": count,
        "limit": limit,
        "operation": mode,
        "transport": transport,
        "repeat": repeat,
        "seconds": round(elapsed, 6),
        "fg_cpu_seconds": round(fg_cpu, 6) if fg_cpu is not None else None,
        "fg_max_rss_kib": fg_rss_kib,
        "loadavg_before": load_before,
        "loadavg_after": load_after,
        "exit": result.returncode,
        "expected_refusal": expected_msg,
        "typed_refusal": typed_refusal,
        "observed_refs": len(remote_after),
        "zero_published": zero_published,
        "detail": combined[-1200:],
    }


def summarize_aa_control(cases: list[dict[str, object]]) -> list[dict[str, object]]:
    """Group A/A repeats by (format, commands, operation, transport) for clean reporting."""
    grouped: dict[tuple[object, ...], list[dict[str, object]]] = {}
    for row in cases:
        key = (row.get("format"), row.get("commands"), row.get("operation"), row.get("transport"))
        grouped.setdefault(key, []).append(row)
    summary_rows: list[dict[str, object]] = []
    for (fmt, commands, operation, transport), rows in grouped.items():
        if len(rows) < 2:
            continue
        summary_rows.append(
            {
                "format": fmt,
                "commands": commands,
                "operation": operation,
                "transport": transport,
                "repeats": len(rows),
                "all_ok": all(bool(r.get("ok")) for r in rows),
                "seconds": [r.get("seconds") for r in rows],
                "fg_cpu_seconds": [r.get("fg_cpu_seconds") for r in rows],
                "fg_max_rss_kib": [r.get("fg_max_rss_kib") for r in rows],
            }
        )
    return summary_rows


def validate_options(
    counts: list[int],
    formats: list[str],
    transports: list[str],
    operations: list[str],
    tag_count: int,
    atomic_limit: int,
    non_atomic_limit: int,
    non_atomic_twin_count: int,
    aa_repeats: int,
    timeout: int,
) -> str | None:
    if not counts or any(count < 1 or count > DEFAULT_ATOMIC_LIMIT for count in counts):
        return f"counts must be between 1 and {DEFAULT_ATOMIC_LIMIT}"
    if not formats or not set(formats) <= {"sha1", "sha256"}:
        return "formats must be a non-empty subset of sha1,sha256"
    if not transports or not set(transports) <= {"git", "http", "ssh"}:
        return "transports must be a non-empty subset of git,http,ssh"
    if not operations or not set(operations) <= set(SUPPORTED_OPERATIONS):
        return f"operations must be a non-empty subset of {','.join(SUPPORTED_OPERATIONS)}"
    if tag_count < 1 or tag_count > DEFAULT_ATOMIC_LIMIT:
        return f"tag-count must be between 1 and {DEFAULT_ATOMIC_LIMIT}"
    if atomic_limit < 1 or atomic_limit > DEFAULT_ATOMIC_LIMIT:
        return f"atomic-limit must be between 1 and {DEFAULT_ATOMIC_LIMIT}"
    if non_atomic_limit < 1 or non_atomic_limit > DEFAULT_NON_ATOMIC_LIMIT:
        return f"non-atomic-limit must be between 1 and {DEFAULT_NON_ATOMIC_LIMIT}"
    if non_atomic_twin_count < 1 or non_atomic_twin_count > non_atomic_limit:
        return f"non-atomic-twin-count must be between 1 and {non_atomic_limit}"
    if aa_repeats < 1 or aa_repeats > 10:
        return "aa-repeats must be between 1 and 10"
    if timeout < 10 or timeout > 7200:
        return "timeout must be between 10 and 7200"
    return None


def parse_options(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--counts", default="1000")
    parser.add_argument("--formats", default="sha1,sha256")
    parser.add_argument("--transports", default="git,http,ssh")
    parser.add_argument("--operations", default="import,atomic,mirror")
    parser.add_argument("--tag-count", type=int, default=DEFAULT_TAG_COUNT)
    parser.add_argument("--atomic-limit", type=int, default=DEFAULT_ATOMIC_LIMIT)
    parser.add_argument("--non-atomic-limit", type=int, default=DEFAULT_NON_ATOMIC_LIMIT)
    parser.add_argument(
        "--non-atomic-twin-count", type=int,
        help="permitted commands (defaults to --non-atomic-limit, smaller counts are diagnostic)",
    )
    parser.add_argument("--aa-repeats", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--git-bin")
    parser.add_argument("--git-exec-path")
    options = parser.parse_args(argv)
    if options.non_atomic_twin_count is None:
        options.non_atomic_twin_count = options.non_atomic_limit
    try:
        options.counts = [int(value) for value in options.counts.split(",") if value]
    except ValueError:
        parser.error("counts must be comma-separated integers")
    options.formats = [value for value in options.formats.split(",") if value]
    options.transports = [value for value in options.transports.split(",") if value]
    options.operations = [value for value in options.operations.split(",") if value]
    err = validate_options(
        options.counts,
        options.formats,
        options.transports,
        options.operations,
        options.tag_count,
        options.atomic_limit,
        options.non_atomic_limit,
        options.non_atomic_twin_count,
        options.aa_repeats,
        options.timeout,
    )
    if err is not None:
        parser.error(err)
    return options


def main() -> int:
    options = parse_options()
    counts, formats = options.counts, options.formats
    transports, operations = options.transports, options.operations
    fg_path = Path(options.fg).resolve()
    options.summary.parent.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="fg-many-ref-admission-"))
    git = Git(root / "git-home", options.git_bin, options.git_exec_path)
    summary: dict[str, object] = {
        "type": "many_ref_admission",
        "artifacts": str(root),
        "fg": str(fg_path),
        "fg_sha256": sha256_file(fg_path),
        "git": git.out("--version"),
        "git_pinned": bool(options.git_bin),
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "aa_repeats": options.aa_repeats,
        "cases": [],
        "aa_summary": [],
    }
    cases: list[dict[str, object]] = summary["cases"]  # type: ignore[assignment]

    def record(row: dict[str, object]) -> None:
        cases.append(row)
        summary["aa_summary"] = summarize_aa_control(cases)
        print(json.dumps(row, sort_keys=True), flush=True)
        options.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    try:
        for fmt in formats:
            # 1. Core count-indexed operations: import, atomic, mirror
            core_ops = [op for op in operations if op in ("import", "atomic", "mirror")]
            for count in counts:
                if not core_ops:
                    break
                source, expected = corpus(git, root, fmt, count)
                oracle_cache: dict[str, dict[str, str]] = {}
                for operation in core_ops:
                    oracle_key = "atomic" if operation == "atomic" else "mirror"
                    if oracle_key not in oracle_cache:
                        oracle_cache[oracle_key] = oracle_ls_remote(
                            git, root, f"{fmt}-{count}-{oracle_key}", fmt, source, oracle_key
                        )
                    selected = transports[:1] if operation == "import" else transports
                    for transport in selected:
                        for repeat in range(1, options.aa_repeats + 1):
                            try:
                                row = run_positive_case(
                                    str(fg_path),
                                    git,
                                    root,
                                    fmt,
                                    count,
                                    operation,
                                    transport,
                                    source,
                                    expected,
                                    oracle_cache[oracle_key],
                                    repeat,
                                    options.timeout,
                                )
                            except Exception as error:
                                row = {
                                    "id": f"{fmt}-{count}-{operation}-{transport}-r{repeat}",
                                    "ok": False,
                                    "format": fmt,
                                    "commands": count,
                                    "operation": operation,
                                    "transport": transport,
                                    "repeat": repeat,
                                    "detail": f"{type(error).__name__}: {error}",
                                }
                            record(row)

            # 2. `git push --tags` with --tag-count tags across all selected transports
            if "tags" in operations:
                tag_source, expected_tags = corpus_tags(git, root, fmt, options.tag_count)
                oracle_tags = oracle_ls_remote(
                    git, root, f"{fmt}-{options.tag_count}-tags", fmt, tag_source, "tags"
                )
                for transport in transports:
                    for repeat in range(1, options.aa_repeats + 1):
                        try:
                            row = run_positive_case(
                                str(fg_path),
                                git,
                                root,
                                fmt,
                                options.tag_count,
                                "tags",
                                transport,
                                tag_source,
                                expected_tags,
                                oracle_tags,
                                repeat,
                                options.timeout,
                            )
                        except Exception as error:
                            row = {
                                "id": f"{fmt}-{options.tag_count}-tags-{transport}-r{repeat}",
                                "ok": False,
                                "format": fmt,
                                "commands": options.tag_count,
                                "operation": "tags",
                                "transport": transport,
                                "repeat": repeat,
                                "detail": f"{type(error).__name__}: {error}",
                            }
                        record(row)

            # 3. Atomic boundary: permitted twin (atomic_limit) + refused over-bound (atomic_limit + 1)
            if "atomic-bound" in operations:
                perm_src, perm_expected = corpus(git, root, fmt, options.atomic_limit)
                over_src, over_expected = corpus(git, root, fmt, options.atomic_limit + 1)
                check_boundary_refs(perm_expected, over_expected, options.atomic_limit, options.atomic_limit)
                oracle_bound = oracle_ls_remote(
                    git,
                    root,
                    f"{fmt}-{options.atomic_limit}-atomic-bound",
                    fmt,
                    perm_src,
                    "atomic",
                )
                for transport in transports:
                    for repeat in range(1, options.aa_repeats + 1):
                        try:
                            perm_row = run_positive_case(
                                str(fg_path),
                                git,
                                root,
                                fmt,
                                options.atomic_limit,
                                "atomic",
                                transport,
                                perm_src,
                                perm_expected,
                                oracle_bound,
                                repeat,
                                options.timeout,
                                case_suffix="bound-twin",
                            )
                        except Exception as error:
                            perm_row = {
                                "id": f"{fmt}-{options.atomic_limit}-atomic-bound-twin-{transport}-r{repeat}",
                                "ok": False,
                                "format": fmt,
                                "commands": options.atomic_limit,
                                "operation": "atomic",
                                "transport": transport,
                                "repeat": repeat,
                                "detail": f"{type(error).__name__}: {error}",
                            }
                        record(perm_row)
                        try:
                            ref_row = run_over_bound_refusal_case(
                                str(fg_path),
                                git,
                                root,
                                fmt,
                                options.atomic_limit,
                                True,
                                transport,
                                over_src,
                                repeat,
                                options.timeout,
                            )
                        except Exception as error:
                            ref_row = {
                                "id": f"{fmt}-{options.atomic_limit + 1}-atomic-over-bound-{transport}-r{repeat}",
                                "ok": False,
                                "format": fmt,
                                "commands": options.atomic_limit + 1,
                                "operation": "atomic-over-bound",
                                "transport": transport,
                                "repeat": repeat,
                                "detail": f"{type(error).__name__}: {error}",
                            }
                        record(ref_row)

            # 4. Non-atomic over-bound (non_atomic_limit + 1) paired with permitted twin
            if "non-atomic-over-bound" in operations:
                twin_src, twin_expected = corpus(git, root, fmt, options.non_atomic_twin_count)
                over_src, over_expected = corpus(git, root, fmt, options.non_atomic_limit + 1)
                check_boundary_refs(twin_expected, over_expected, options.non_atomic_twin_count,
                                    options.non_atomic_limit)
                summary["non_atomic_pair"] = {
                    "permitted_commands": options.non_atomic_twin_count,
                    "refused_commands": options.non_atomic_limit + 1,
                    "adjacent": options.non_atomic_twin_count == options.non_atomic_limit,
                }
                oracle_twin = oracle_ls_remote(
                    git,
                    root,
                    f"{fmt}-{options.non_atomic_twin_count}-non-atomic-twin",
                    fmt,
                    twin_src,
                    "mirror",
                )
                for transport in transports:
                    for repeat in range(1, options.aa_repeats + 1):
                        try:
                            twin_row = run_positive_case(
                                str(fg_path),
                                git,
                                root,
                                fmt,
                                options.non_atomic_twin_count,
                                "mirror",
                                transport,
                                twin_src,
                                twin_expected,
                                oracle_twin,
                                repeat,
                                options.timeout,
                                case_suffix="non-atomic-twin",
                            )
                        except Exception as error:
                            twin_row = {
                                "id": f"{fmt}-{options.non_atomic_twin_count}-mirror-non-atomic-twin-{transport}-r{repeat}",
                                "ok": False,
                                "format": fmt,
                                "commands": options.non_atomic_twin_count,
                                "operation": "mirror",
                                "transport": transport,
                                "repeat": repeat,
                                "detail": f"{type(error).__name__}: {error}",
                            }
                        record(twin_row)
                        try:
                            ref_row = run_over_bound_refusal_case(
                                str(fg_path),
                                git,
                                root,
                                fmt,
                                options.non_atomic_limit,
                                False,
                                transport,
                                over_src,
                                repeat,
                                options.timeout,
                            )
                        except Exception as error:
                            ref_row = {
                                "id": f"{fmt}-{options.non_atomic_limit + 1}-non-atomic-over-bound-{transport}-r{repeat}",
                                "ok": False,
                                "format": fmt,
                                "commands": options.non_atomic_limit + 1,
                                "operation": "non-atomic-over-bound",
                                "transport": transport,
                                "repeat": repeat,
                                "detail": f"{type(error).__name__}: {error}",
                            }
                        record(ref_row)
    finally:
        summary["aa_summary"] = summarize_aa_control(cases)
        options.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return 0 if cases and all(bool(row.get("ok")) for row in cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
