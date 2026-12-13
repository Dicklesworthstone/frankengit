"""Native multi-segment batch import boundaries, exact payloads, cold reopen and process death."""
import hashlib
import json
import pathlib
import shutil
import signal
import subprocess
import sys
import time
import zlib

fg, root = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
root.mkdir(parents=True, exist_ok=True)
tenant, repository, principal = '11' * 16, '22' * 16, '33' * 16
sequence, cases = 0, []
KIND_BY_WIRE = {1: 'commit', 2: 'tree', 3: 'blob', 4: 'tag'}
ALG_BY_FMT = {'sha1': (1, 20), 'sha256': (2, 32)}


def invoke(label, args, expected=0):
    global sequence
    sequence += 1
    result = subprocess.run([fg, '--timeout-secs', '300', *map(str, args)], capture_output=True, timeout=330)
    (root / f'{sequence:03d}-{label}.out').write_bytes(result.stdout)
    (root / f'{sequence:03d}-{label}.err').write_bytes(result.stderr)
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
        sys.stderr.buffer.flush()
    assert result.returncode == expected, (label, result.returncode, result.stdout, result.stderr)
    return result.stdout


def deterministic_blob(index, length):
    # Deterministic incompressible payload so >12 MiB forces multiple pc9g batch segments.
    out = bytearray()
    seed = f'pc9g-batch-{index:04d}'.encode()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.blake2b(seed + counter.to_bytes(4, 'big'), digest_size=64).digest())
        counter += 1
    return bytes(out[:length])


def fixture(source, fmt, count=110, blob_len=131_072):
    # 110 commits = 330 objects (>= SEGMENT_BATCH_MIN_OBJECTS=64) and ~13.75 MiB raw
    # payloads (> BATCH_SEGMENT_MAX_PAYLOAD_BYTES=12 MiB), guaranteeing >= 2 batch segments!
    bodies = {}
    def obj(kind, body):
        raw = kind.encode() + b' ' + str(len(body)).encode() + b'\0' + body
        oid = hashlib.new(fmt, raw).hexdigest()
        path = source / 'objects' / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(raw, level=1))
        bodies[oid] = (kind, body)
        return oid
    parent = None
    for index in range(count):
        blob = obj('blob', b'' if index == 0 else deterministic_blob(index, blob_len))
        tree = obj('tree', b'100644 file\0' + bytes.fromhex(blob))
        body = f'tree {tree}\n' + (f'parent {parent}\n' if parent else '')
        body += f'author Fixture <fixture@example.invalid> {index + 1} +0000\ncommitter Fixture <fixture@example.invalid> {index + 1} +0000\n\ncommit {index}\n'
        parent = obj('commit', body.encode())
    (source / 'refs/heads').mkdir(parents=True)
    (source / 'refs/heads/main').write_text(parent + '\n')
    (source / 'HEAD').write_text('ref: refs/heads/main\n')
    (source / 'config').write_text(
        '[core]\nbare=true\nrepositoryformatversion='
        + ('0\n' if fmt == 'sha1' else '1\n[extensions]\nobjectformat=sha256\n')
    )
    return parent, bodies


def scan_immutable(node, expected, fmt):
    expected_alg, oid_len = ALG_BY_FMT[fmt]
    found_oids = set()
    physical = {}
    seg_count = 0

    objects_root = node / 'objects'
    if objects_root.exists():
        for path in sorted(objects_root.rglob('*')):
            if not path.is_file():
                continue
            raw = path.read_bytes()
            assert raw[:4] == b'FGOB', path
            offset = 8 + int.from_bytes(raw[4:8], 'big')
            assert path.name in expected and raw[offset:] == expected[path.name][1]
            assert path.name not in found_oids
            found_oids.add(path.name)
            physical[str(path.relative_to(node))] = hashlib.sha256(raw).hexdigest()

    segments_root = node / 'segments'
    if segments_root.exists():
        for path in sorted(segments_root.rglob('*.seg')):
            if not path.is_file():
                continue
            seg_count += 1
            raw = path.read_bytes()
            assert len(raw) >= 12 + 92 and raw[:4] == b'FGMS', path
            assert int.from_bytes(raw[4:6], 'big') == 1
            ns_len = int.from_bytes(raw[6:8], 'big')
            pos = 8 + ns_len
            record_count = int.from_bytes(raw[pos:pos + 4], 'big')
            pos += 4
            for _ in range(record_count):
                body_len = int.from_bytes(raw[pos:pos + 4], 'big')
                env_len = int.from_bytes(raw[pos + 4:pos + 8], 'big')
                pos += 8
                env = raw[pos:pos + env_len]
                pos += env_len
                payload_len = int.from_bytes(raw[pos:pos + 8], 'big')
                pos += 8
                assert body_len == 4 + env_len + 8 + payload_len
                payload = raw[pos:pos + payload_len]
                pos += payload_len
                assert env[:4] == b'FGEN' and int.from_bytes(env[4:6], 'big') == 1
                ep = 8 + int.from_bytes(env[6:8], 'big')
                assert int.from_bytes(env[ep:ep + 2], 'big') == expected_alg
                ep += 2
                oid = env[ep:ep + oid_len].hex()
                ep += oid_len
                kind = KIND_BY_WIRE[env[ep]]
                assert oid in expected and oid not in found_oids
                assert expected[oid] == (kind, payload)
                found_oids.add(oid)
            assert raw[pos:pos + 4] == b'FGIX'
            footer = raw[-92:]
            assert footer[:4] == b'FGFT' and int.from_bytes(footer[8:12], 'big') == record_count
            physical[str(path.relative_to(node))] = hashlib.sha256(raw).hexdigest()

    return found_oids, physical, seg_count


strace_bin = shutil.which('strace')
for fmt in ('sha1', 'sha256'):
    source, node = root / (fmt + '-source'), root / (fmt + '-node')
    tip, bodies = fixture(source, fmt)
    scope = [node, tenant, repository]
    invoke(fmt + '-init', ['init', *scope, fmt])
    args = ['import', *scope, principal, fmt + '-batch', source, '--json']
    listing = ['at', *scope, 'latest', 'refs']
    before = invoke(fmt + '-genesis', listing)
    out = root / (fmt + '-crash.out')
    err = root / (fmt + '-crash.err')
    trace = root / (fmt + '-crash.strace')

    with out.open('wb') as stdout, err.open('wb') as stderr:
        if strace_bin is not None:
            # Deterministically SIGKILL on entry to the 2nd batch segment hard-link
            # (after the 1st batch segment is already durably linked and fsynced).
            cmd = [
                strace_bin, '-f', '-yy', '--always-show-pid', '--kill-on-exit',
                '-e', 'trace=linkat', '--inject=linkat:signal=SIGKILL:when=2',
                '-o', str(trace),
                fg, '--timeout-secs', '300', *map(str, args),
            ]
            child = subprocess.Popen(cmd, stdout=stdout, stderr=stderr)
            try:
                child.wait(timeout=120)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=10)
            assert child.returncode == -signal.SIGKILL, (fmt, child.returncode)
        else:
            child = subprocess.Popen([fg, '--timeout-secs', '300', *map(str, args)], stdout=stdout, stderr=stderr)
            deadline = time.monotonic() + 30
            try:
                while time.monotonic() < deadline:
                    segs = list((node / 'segments').rglob('*.seg')) if (node / 'segments').exists() else []
                    if len(segs) >= 1:
                        child.send_signal(signal.SIGKILL)
                        break
                    assert child.poll() is None, 'import finished before the planted process-death boundary'
                    time.sleep(0.001)
                else:
                    raise AssertionError('no partial immutable segment placement observed')
                child.wait(timeout=10)
                assert child.returncode == -signal.SIGKILL
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=10)

    if err.read_bytes():
        sys.stderr.buffer.write(err.read_bytes())

    partial_oids, _, partial_segs = scan_immutable(node, bodies, fmt)
    assert partial_segs >= 1, f'{fmt}: expected >= 1 linked .seg at crash, saw {partial_segs}'
    assert 0 < len(partial_oids) < len(bodies), (
        f'{fmt}: expected partial closure at crash, saw {len(partial_oids)} / {len(bodies)}'
    )
    assert invoke(fmt + '-after-crash', listing) == before, 'partial segment placements must not publish refs'

    invoke(fmt + '-resume-exact-import', args)
    retained_oids, retained_phys, final_segs = scan_immutable(node, bodies, fmt)
    assert len(retained_oids) == len(bodies), (len(retained_oids), len(bodies))
    assert final_segs >= 2, f'{fmt}: multi-segment batch fixture must produce >= 2 .seg files, saw {final_segs}'
    published = invoke(fmt + '-cold-refs', listing)
    assert tip.encode() in published

    invoke(fmt + '-repeat-exact-import', args)
    repeat_oids, repeat_phys, repeat_segs = scan_immutable(node, bodies, fmt)
    assert repeat_oids == retained_oids and repeat_phys == retained_phys and repeat_segs == final_segs
    assert invoke(fmt + '-repeat-refs', listing) == published

    cases.append({
        'format': fmt,
        'objects': len(bodies),
        'observed_partial_objects': len(partial_oids),
        'observed_partial_segments': partial_segs,
        'final_segments': final_segs,
        'crash_left_refs_unchanged': True,
        'exact_payloads': True,
        'retry_did_not_replace_objects': True,
    })
    print(json.dumps(cases[-1]), flush=True)

(root / 'results.json').write_text(json.dumps({'cases': cases, 'commands': sequence}, indent=2) + '\n')
