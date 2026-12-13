"""Time disjoint receive sessions. Set WRITER_SYNC_COUNTS=1 for Linux strace.

The push wave includes Git process startup. CPU includes the server through
drain and its Git clients. Optional sync counts cover the entire writing
server, including startup/drain. Compare only runs with the same tracing mode.
WRITER_COMPARE=1 also reads back the decision batches after each trial.
The single connection changes Git startup, pack transfer and publication
together. Its elapsed time cannot isolate a cross-session batching effect.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import selectors
import shutil
import subprocess
import sys
import tempfile
import threading
import time

TENANT, REPO, OWNER = "11" * 16, "22" * 16, "44" * 16
TIMEOUT = 300
# The guarded daemon permits 16 simultaneous sessions. Larger waves keep
# all client processes concurrent and exercise the real listener backlog.
MAX_IN_FLIGHT = 16
# fgit_admission::microbatch::MAX_BATCH_DECISIONS. These small independent
# creations fit the byte ceiling and have no duplicate or refused commands.
BATCH_LIMIT = 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sync_counts(path):
    # strace -c columns begin with %time, seconds, usecs/call and calls.
    counts = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if fields and fields[-1] in ("fsync", "fdatasync"):
            assert len(fields) == 5, line  # a sixth column would indicate errors
            counts[fields[-1]] = int(fields[3])
    assert counts, "no server sync calls observed"
    return counts


@contextmanager
def serve(fg, env, node, writers, trace, record, requests=1):
    phase = "write" if writers else "reopen"
    stop = node.parent / (phase + ".stop")
    sync = node.parent / "sync.txt"
    cmd = [fg, "serve", node, TENANT, REPO, "127.0.0.1:0", "--continuous",
           "--stop-file", stop, "--no-upload-visibility-warmup"]
    if writers:
        cmd += ["--receive-principal", OWNER, "--max-in-flight", str(min(writers, MAX_IN_FLIGHT))]
        if trace:
            cmd = ["strace", "-f", "-q", "-c", "-e", "trace=fsync,fdatasync", "-o", sync, *cmd]
    else:
        # Force the restarted clone to read canonical objects. A retained
        # receive pack could otherwise hide a missing durable placement.
        cmd += ["--received-pack-cache-mib", "0", "--pack-cache-mib", "0"]
    with subprocess.Popen(cmd, cwd=node.parent, env=env, stdout=subprocess.PIPE, start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                assert poll.select(90), "listener startup timed out"
            ready = json.loads(proc.stdout.readline())
            assert ready["type"] == "git_daemon_listening" and ready["address"].startswith("127.0.0.1:")
            assert ready["receive_enabled"] == bool(writers)
            yield f"git://{ready['address']}/{REPO}.git"
        finally:
            stop.touch(exist_ok=False)
            try:
                output = proc.communicate(timeout=90)[0]
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, 9)
                proc.communicate()
                raise
            assert proc.returncode == 0, (phase, proc.returncode)
            row = json.loads(output.splitlines()[0])
            assert row["type"] == "git_daemon_drained"
            record(event="drain", phase=phase, accepted=row["accepted"],
                   completed=row["completed_transports"], refused=row["refused_transports"],
                   sync_calls=sync_counts(sync) if trace and writers else None)
            assert row["accepted"] == row["completed_transports"] == requests and not row["refused_transports"]


def corpus(writers):
    # Each client sends a separate commit, tree and blob over the same base.
    data = bytearray()
    for i in range(writers + 1):
        ref = f"worker-{i:03}" if i else "main"
        data.extend(f"commit refs/heads/{ref}\nmark :{i+1}\n".encode())
        data.extend(f"committer Test <fixture@example.invalid> {1700000000 + i} +0000\ndata 1\nm\n".encode())
        if i:
            data.extend(b"from :1\n")
        data.extend(f"M 100644 inline {ref}.txt\ndata {len(ref)}\n{ref}\n\n".encode())
    return bytes(data + b"done\n")


def parse_batch(raw, position, end):
    header, *lines = raw.decode("ascii").splitlines()
    assert 0 < len(lines) <= end
    assert header == f"evidence at {position} ({len(lines)} decisions):", header
    txs = []
    for seq, line in enumerate(lines, end - len(lines) + 1):
        match = re.fullmatch(
            rf"  seq={seq} tx=(frankengit/ref-txn/v2/v1\.0/alg:2/[0-9a-f]{{64}})"
            rf" outcome=committed principal={OWNER} auth=operator_assertion policy_profile=evaluated_ref_v1_1",
            line)
        assert match, f"unexpected decision evidence at {position} for sequence {seq}"
        txs.append(match[1])
    return txs


def check_history(run, fg, node, count, mode, record):
    # A historical read selects a head, so step back by its actual batch
    # size. The initial import owns decision 1 in its own publication.
    end = count + 1
    seen = set()
    sizes = []
    while end:
        position = "latest" if end == count + 1 else f"decision:{end}"
        raw = run(fg, "at", node, TENANT, REPO, position, "evidence")
        txs = parse_batch(raw, position, end)
        record(event="batch", last_sequence=end, decisions=len(txs), evidence_sha256=sha(raw))
        seen.update(txs)
        sizes.append(len(txs))
        end -= len(txs)
    assert len(seen) == count + 1 and sizes.pop() == 1, "duplicate transaction or unexpected seed"
    sizes.reverse()
    record(event="history", unique_transactions=len(seen), push_batch_sizes=sizes)
    if mode == "serial":
        assert sizes == [1] * count
    if mode == "multi-ref":
        full, tail = divmod(count, BATCH_LIMIT)
        assert sizes == [BATCH_LIMIT] * full + ([tail] if tail else []), sizes


def check_placement(node, seed, objects, mode, record):
    # Each separate push adds three tiny objects. The single-transport
    # corpus always fits one receive group (at most 129 * 3 new objects).
    bulk = mode == "multi-ref" and len(objects - seed) >= 64
    loose = list((node / "objects").glob("*/*/*"))
    segments = list((node / "segments").glob("*/*.seg"))
    residue = list((node / "staging").iterdir())
    record(event="placement", loose=len(loose), segments=len(segments),
           segment_bytes=sum(path.stat().st_size for path in segments),
           staged=len(residue), expected_segments=int(bulk))
    assert not residue, "private staging survived writer drain"
    assert len(segments) == int(bulk), "unexpected number of durable receive segments"
    assert all(path.is_file() and path.stat().st_size for path in segments)
    expected = seed if bulk else objects
    assert sorted(path.name for path in loose) == sorted(expected), "unexpected loose object inventory"


def created_refs(stdout, requested):
    status = [line.split(b"\t") for line in stdout.splitlines() if b"\t" in line]
    return (len(status) == len(requested)
            and all(len(row) == 3 and row[0] == b"*" for row in status)
            and sorted(row[1] for row in status) == sorted(f"{ref}:{ref}".encode() for ref in requested))


def trial(fg, git, root, fmt, count, trace, record, mode, compare):
    env = dict(HOME=str(root), LC_ALL="C", PATH="/usr/bin:/bin", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="git",
               GIT_EXEC_PATH=str(git.parents[1] / "libexec/git-core"))
    source, node, mirror = root / "src", root / "node", root / "mirror"

    def run(*args, data=None):
        return subprocess.check_output(args, input=data, cwd=root, env=env, timeout=TIMEOUT)

    def inventory(path):
        run(git, "-C", path, "fsck", "--strict", "--no-dangling")
        objects = sorted(run(git, "-C", path, "rev-list", "--objects", "--all").splitlines())
        stored = run(git, "-C", path, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)")
        assert len(objects) == 3 * (count + 1)
        assert sorted(stored.splitlines()) == sorted(row.split()[0] for row in objects)
        return run(git, "-C", path, "show-ref"), objects

    run(git, "init", "--quiet", "--bare", "--template=", "-b", "main", "--object-format=" + fmt, source)
    run(git, "-C", source, "fast-import", "--quiet", "--done", data=corpus(count))
    expected = inventory(source)
    refs = [row.split()[1].decode() for row in expected[0].splitlines()]
    assert len(refs) == count + 1 and refs.pop(0) == "refs/heads/main"
    run(fg, "init", node, TENANT, REPO, fmt)
    # Import only the common parent. Never give the server any of the
    # independent children or their objects until the timed push wave.
    seed = root / "seed"
    run(git, "init", "--quiet", "--bare", "--template=", "-b", "main", "--object-format=" + fmt, seed)
    run(git, "-C", seed, "fast-import", "--quiet", "--done", data=corpus(0))
    run(fg, "import", node, TENANT, REPO, OWNER, "base", seed)
    if compare:
        base = set(run(git, "-C", seed, "cat-file", "--batch-all-objects",
                       "--batch-check=%(objectname)").decode("ascii").splitlines())
        assert len(base) == 3

    # Start the wave when the last worker arrives. Thread creation belongs
    # to setup, while launching each Git process is part of its sample.
    started = None

    def start_wave():
        nonlocal started
        started = time.monotonic_ns()

    barrier = threading.Barrier(count, action=start_wave, timeout=60)

    def push(requested):
        if mode == "parallel":
            barrier.wait()
        start = time.monotonic_ns()
        result = subprocess.run([git, "-C", source, "push", "--porcelain", "--no-progress", "--no-atomic",
                                 target, *(f"{ref}:{ref}" for ref in requested)],
                                cwd=root, env=env, stdout=subprocess.PIPE, timeout=TIMEOUT)
        end = time.monotonic_ns()
        return dict(ref=requested[0] if len(requested) == 1 else requested, commands=len(requested),
                    elapsed_ns=end-start, offset_ns=start-started, end_ns=end, exit=result.returncode,
                    created=created_refs(result.stdout, requested), stdout_sha256=sha(result.stdout))

    requests = [refs] if mode == "multi-ref" else [[ref] for ref in refs]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    with serve(fg, env, node, count, trace, record, len(requests)) as target:
        if mode == "parallel":
            with ThreadPoolExecutor(count) as pool:
                samples = list(pool.map(push, requests))
        else:
            start_wave()
            samples = [push(request) for request in requests]
        elapsed = max(row.pop("end_ns") for row in samples) - started
        for row in samples:
            record(event="push", **row)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    ordered = sorted(row["elapsed_ns"] for row in samples)
    accepted = sum(row["commands"] for row in samples if row["exit"] == 0 and row["created"])
    record(event="wave", requests=len(samples), accepted=accepted, elapsed_ns=elapsed, accepted_per_s=accepted*1e9/elapsed,
           p50_ns=ordered[math.ceil(len(samples)*.50)-1], p99_ns=ordered[math.ceil(len(samples)*.99)-1],
           user_s=after.ru_utime-before.ru_utime, system_s=after.ru_stime-before.ru_stime)
    with serve(fg, env, node, 0, False, record) as target:
        run(git, "clone", "--quiet", "--mirror", "--template=", target, mirror)
    actual = inventory(mirror)
    record(event="oracle", expected_refs=sha(expected[0]), actual_refs=sha(actual[0]),
           objects=len(actual[1]), expected_objects=sha(b"\n".join(expected[1])),
           actual_objects=sha(b"\n".join(actual[1])))
    assert accepted == count and actual == expected, "push result or restarted refs and objects differ"
    if compare:
        check_history(run, fg, node, count, mode, record)
        check_placement(node, base, {row.split()[0].decode("ascii") for row in actual[1]}, mode, record)
    return actual


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Python assertions required")
    binary, oracle, directory, workers, tracing, comparison = sys.argv[1:]
    n = int(workers)
    assert 1 <= n <= 64 and tracing in ("0", "1") and comparison in ("0", "1")
    compare = comparison == "1"
    if tracing == "1" and not shutil.which("strace", path="/usr/bin:/bin"):
        raise SystemExit("WRITER_SYNC_COUNTS=1 requires strace")
    trials = [("A", "parallel", n), ("A-repeat", "parallel", n)]
    if compare:
        trials.insert(0, ("serial", "serial", n))
        trials.append(("multi-ref", "multi-ref", n))
        if n == BATCH_LIMIT:
            # Keep the same listener ceiling. Only the number of commands
            # in one transport changes. Keep these out of the matched A/A.
            # 21 and 22 commands place 63 and 66 new objects respectively.
            for count in (21, 22, n - 1, n + 1, 2 * n + 1):
                trials.append((f"boundary-{count}", "multi-ref", count))
    with (Path(directory) / "trials.ndjson").open("x") as log:
        for algorithm in ("sha1", "sha256"):
            baseline = None
            for attempt, mode, count in trials:

                def emit(**fields):
                    print(json.dumps(dict(format=algorithm, attempt=attempt, mode=mode, **fields), sort_keys=True),
                          file=log, flush=True)

                emit(event="begin", writers=count, server_max_in_flight=min(count, MAX_IN_FLIGHT),
                     input_sha256=sha(corpus(count)), traced=tracing == "1")
                with tempfile.TemporaryDirectory(dir=directory) as tmp:
                    result = trial(Path(binary).resolve(strict=True), Path(oracle).resolve(strict=True),
                                   Path(tmp).resolve(), algorithm, count, tracing == "1", emit, mode, compare)
                    if count == n:
                        if baseline is None:
                            baseline = result
                        else:
                            assert result == baseline, "mirror inventory differs across trials"
                assert not Path(tmp).exists()
                emit(event="complete", private_nodes_removed=True)
