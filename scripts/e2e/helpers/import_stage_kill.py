"""Real Linux syscall-boundary SIGKILLs across segment publication + head CAS."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import zlib

STAGES = [
    ('body-write', 'write'),
    ('body-sync', 'fsync'),
    ('immutable-link', 'linkat'),
    ('directory-sync', 'fsync'),
    ('stage-cleanup', 'unlink'),
    ('head-cas-write', 'pwrite64'),
    ('head-cas-sync', 'fsync'),
    ('lost-response', 'write'),
]
TENANT, REPOSITORY, PRINCIPAL = '11' * 16, '22' * 16, '33' * 16
KIND_BY_WIRE = {1: 'commit', 2: 'tree', 3: 'blob', 4: 'tag'}
ALG_BY_FMT = {'sha1': (1, 20), 'sha256': (2, 32)}


def require(test, message):
    if not test:
        raise AssertionError(message)


def cold_refs(raw):
    lines = raw.decode('utf-8', errors='strict').splitlines()
    require(bool(lines), 'cold ref output absent')
    header = re.fullmatch(r'references at latest \((\d+) total\):', lines[0])
    require(header is not None, 'unexpected cold ref output header')
    refs = {}
    for line in lines[1:]:
        match = re.fullmatch(r'  (refs/\S+) -> ([0-9a-f]{40}|[0-9a-f]{64})', line)
        require(match is not None, 'unexpected cold ref row')
        name, oid = match.groups()
        require(name not in refs, 'duplicate cold ref row')
        refs[name] = oid
    require(len(refs) == int(header[1]), 'cold ref count mismatch')
    return refs


def exact_target(line, path):
    return ('<' + str(path) + '>') in line or ('"' + str(path) + '"') in line


def cold_head(raw):
    text = raw.decode('utf-8', errors='strict')
    summaries = list(re.finditer(r'^snapshot at latest \(head (alg:[0-9]+:[0-9a-f]{64}), decision Some\(([0-9]+)\)\):', text, re.M))
    details = list(re.finditer(r'^  Head: frankengit/authority-head/v1/v1\.0/alg:([0-9]+)/([0-9a-f]{64}) \(gen ([1-9][0-9]*)\)$', text, re.M))
    sequences = list(re.finditer(r'^  Decision Sequence: ([0-9]+)$', text, re.M))
    require(len(summaries) == len(details) == len(sequences) == 1,
            'cold authority witness absent, malformed or duplicated')
    summary, detail, sequence = summaries[0], details[0], sequences[0]
    require(summary[1] == 'alg:' + detail[1] + ':' + detail[2] and summary[2] == sequence[1],
            'cold authority witness disagrees')
    return {'head_id': summary[1], 'decision_sequence': int(summary[2]), 'generation': int(detail[3])}


def syscall_lines(trace):
    """Pair strace's interleaved lines by exact tracee PID and syscall.

    Missing, duplicate or wrong-PID/syscall resumes invalidate the trace.
    """
    pending, complete = {}, []
    for line in trace.splitlines():
        entry = re.match(r'^(\d+)\s+(write|pwrite64|fsync|fdatasync|linkat|unlink)\(', line)
        resumed = re.match(r'^(\d+)\s+<\.\.\. (write|pwrite64|fsync|fdatasync|linkat|unlink) resumed>(.*)$', line)
        if entry:
            key = entry.groups()
            require(not any(prior[0] == key[0] for prior in pending),
                    'second tracked syscall entry for a TID before matching resume')
            if line.endswith(' <unfinished ...>'):
                pending[key] = line[:-len(' <unfinished ...>')]
            else:
                complete.append(line)
        elif resumed:
            pid, syscall, tail = resumed.groups()
            key = (pid, syscall)
            require(key in pending, 'syscall resume has no exact PID/syscall entry')
            complete.append(pending.pop(key) + tail)
    require(not pending, 'unfinished syscall has no exact matching resume')
    return complete


def fixture(root, fmt, count, branch='main'):
    bodies = {}
    def store(kind, body):
        raw = f'{kind} {len(body)}\0'.encode() + body
        oid = hashlib.new(fmt, raw).hexdigest()
        path = root / 'objects' / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(raw))
        bodies[oid] = (kind, body)
        return oid
    parent = None
    for n in range(count):
        blob = store('blob', f'entry {n}\n'.encode())
        tree = store('tree', b'100644 file\0' + bytes.fromhex(blob))
        text = f'tree {tree}\n' + (f'parent {parent}\n' if parent else '')
        text += f'author Fixture <fixture@example.invalid> {n + 1} +0000\ncommitter Fixture <fixture@example.invalid> {n + 1} +0000\n\ncommit {n}\n'
        parent = store('commit', text.encode())
    (root / 'refs/heads').mkdir(parents=True)
    (root / ('refs/heads/' + branch)).write_text(parent + '\n')
    (root / 'HEAD').write_text('ref: refs/heads/' + branch + '\n')
    (root / 'config').write_text('[core]\nbare=true\nrepositoryformatversion=' +
                               ('0\n' if fmt == 'sha1' else '1\n[extensions]\nobjectformat=sha256\n'))
    return parent, bodies


def parse_segment(path, expected, fmt):
    raw = path.read_bytes()
    require(len(raw) >= 12 + 92 and raw[:4] == b'FGMS', 'segment must start with FGMS')
    require(int.from_bytes(raw[4:6], 'big') == 1, 'unsupported FGMS version')
    ns_len = int.from_bytes(raw[6:8], 'big')
    pos = 8 + ns_len
    require(pos + 4 <= len(raw) - 92, 'truncated FGMS header')
    record_count = int.from_bytes(raw[pos:pos + 4], 'big')
    pos += 4
    expected_alg, oid_len = ALG_BY_FMT[fmt]
    records = {}
    for _ in range(record_count):
        require(pos + 8 <= len(raw) - 92, 'truncated FGMS record header')
        body_len = int.from_bytes(raw[pos:pos + 4], 'big')
        env_len = int.from_bytes(raw[pos + 4:pos + 8], 'big')
        pos += 8
        require(pos + env_len + 8 <= len(raw) - 92, 'truncated FGMS envelope')
        env = raw[pos:pos + env_len]
        pos += env_len
        payload_len = int.from_bytes(raw[pos:pos + 8], 'big')
        pos += 8
        require(body_len == 4 + env_len + 8 + payload_len, 'FGMS record body_len mismatch')
        require(pos + payload_len <= len(raw) - 92, 'truncated FGMS payload')
        payload = raw[pos:pos + payload_len]
        pos += payload_len

        require(len(env) >= 8 and env[:4] == b'FGEN', 'envelope must start with FGEN')
        require(int.from_bytes(env[4:6], 'big') == 1, 'unsupported FGEN version')
        env_ns_len = int.from_bytes(env[6:8], 'big')
        ep = 8 + env_ns_len
        alg_cp = int.from_bytes(env[ep:ep + 2], 'big')
        ep += 2
        require(alg_cp == expected_alg, 'unexpected hash algorithm in segment envelope')
        oid = env[ep:ep + oid_len].hex()
        ep += oid_len
        kind = KIND_BY_WIRE.get(env[ep])
        ep += 1
        declared_len = int.from_bytes(env[ep:ep + 8], 'big')
        require(kind is not None and declared_len == payload_len, 'malformed FGEN kind/length')
        require(oid in expected and oid not in records, 'unexpected/duplicate segment object identity')
        exp_kind, exp_body = expected[oid]
        require(kind == exp_kind and payload == exp_body, 'segment payload differs from independent fixture')
        require(hashlib.new(fmt, f'{kind} {len(payload)}\0'.encode() + payload).hexdigest() == oid,
                'segment native identity differs')
        records[oid] = {'path': str(path), 'storage': 'segment'}

    require(raw[pos:pos + 4] == b'FGIX', 'missing FGIX segment index')
    require(int.from_bytes(raw[pos + 4:pos + 8], 'big') == record_count, 'FGIX record_count mismatch')
    footer = raw[-92:]
    require(footer[:4] == b'FGFT', 'missing FGFT segment footer')
    require(int.from_bytes(footer[4:6], 'big') == 1, 'unsupported FGFT version')
    require(int.from_bytes(footer[8:12], 'big') == record_count, 'FGFT record_count mismatch')
    idx_off = int.from_bytes(footer[12:20], 'big')
    idx_len = int.from_bytes(footer[20:28], 'big')
    require(idx_off == pos and idx_off + idx_len == len(raw) - 92, 'FGFT index offset/length mismatch')
    return records, hashlib.sha256(raw).hexdigest()


def immutable_files(node, expected, fmt):
    found = {}
    physical = {}
    objects_root = node / 'objects'
    if objects_root.exists():
        for path in sorted(objects_root.rglob('*')):
            if not path.is_file():
                continue
            oid = path.name
            require(oid in expected and oid not in found, 'unexpected/duplicate loose immutable object name')
            raw = path.read_bytes()
            require(len(raw) >= 8 and raw[:4] == b'FGOB', 'actual immutable target must be complete FGOB')
            start = 8 + int.from_bytes(raw[4:8], 'big')
            require(start <= len(raw), 'partial immutable envelope')
            kind, body = expected[oid]
            require(raw[start:] == body, 'immutable payload differs from independent fixture')
            require(hashlib.new(fmt, f'{kind} {len(body)}\0'.encode() + raw[start:]).hexdigest() == oid,
                    'immutable native identity differs')
            digest = hashlib.sha256(raw).hexdigest()
            found[oid] = {'path': str(path), 'storage': 'loose', 'sha256': digest}
            physical[str(path.relative_to(node))] = digest

    segments_root = node / 'segments'
    if segments_root.exists():
        for path in sorted(segments_root.rglob('*.seg')):
            if not path.is_file():
                continue
            records, seg_digest = parse_segment(path, expected, fmt)
            for oid, meta in records.items():
                require(oid not in found, 'duplicate immutable object across loose and segment stores')
                found[oid] = {**meta, 'sha256': seg_digest}
            physical[str(path.relative_to(node))] = seg_digest

    return found, physical


class Campaign:
    def __init__(self, fg, root, source_cut, expected_hash, twins_only=False, workload_seconds=840):
        self.fg, self.root, self.sequence = str(fg), root, 0
        require(0 < workload_seconds <= 840, 'workload budget exceeds cleanup reserve')
        self.workload_deadline = time.monotonic() + workload_seconds
        self.twins_only = twins_only
        require(hashlib.sha256(fg.read_bytes()).hexdigest() == expected_hash, 'fg hash changed')
        self.strace = shutil.which('strace')
        require(sys.platform == 'linux' and self.strace is not None, 'Linux with strace required')
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.results, self.calls = [], []
        self.plan = {
            'source_cut': source_cut,
            'fg_sha256': expected_hash,
            'strace_version': subprocess.check_output([self.strace, '--version'], text=True).splitlines()[0],
            'strace_path': self.strace,
            'strace_sha256': hashlib.sha256(Path(self.strace).read_bytes()).hexdigest(),
            'python_path': sys.executable,
            'python_version': sys.version,
            'kernel': list(os.uname()),
            'load_at_start': list(os.getloadavg()),
            'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'formats': ['sha1', 'sha256'],
            'stages': [x[0] for x in STAGES],
            'fixture': '91 linear commits/273 objects on new main (pc9g batch segment >=64 objects); existing seed ref at 1 commit/3 loose objects; import adds 90 commits/270 objects in immutable .seg and preserves seed',
            'cells_per_format': {'unfiltered_calibration': 1, 'no_kill': len(STAGES),
                                 'sigkill': 0 if twins_only else len(STAGES)},
            'per_command_timeout_seconds': 180,
            'overall_workload_budget_seconds': workload_seconds,
            'outer_guard_seconds': 900,
            'cleanup_reserve_seconds': 60,
            'permission_probe': 'real traced Python writes and native import; no ptrace fallback',
            'nonclaims': [
                'no power loss',
                'no complete CAS/SQLite instruction-boundary matrix',
                'no throughput or pinned-Git differential claim',
                'Python verifies physical FGOB/FGMS framing, payload, and native identity; native import retry revalidates full commitments',
            ],
            'partial_staging_allowed': True,
            'immutable_partial_bodies_forbidden': True,
        }
        (root / 'plan.json').write_text(json.dumps(self.plan, indent=2) + '\n')

    def invoke(self, label, args, expected=0, traced=None, selected=None, injection=None,
               executable=None, timeout_seconds=180):
        self.sequence += 1
        base = self.root / f'{self.sequence:03d}-{label}'
        out, err, trace = base.with_suffix('.out'), base.with_suffix('.err'), base.with_suffix('.strace')
        command = [executable or self.fg, *map(str, args)]
        if traced:
            prefix = [self.strace, '-f', '-yy', '--always-show-pid', '--kill-on-exit', '-s', '160',
                      '-e', 'trace=write,pwrite64,fsync,fdatasync,linkat,unlink', '-o', str(trace)]
            if selected:
                prefix += ['-P', str(out if selected == 'stdout' else selected)]
            if injection:
                prefix += ['--inject=' + injection]
            command = prefix + command
        started = time.monotonic()
        row = {
            'label': label,
            'command': command,
            'exit': None,
            'expected': expected,
            'started_unix_ns': time.time_ns(),
            'pid': None,
            'owned_process_group_quiescent': False,
            'owned_process_group_reaped': False,
            'containment': 'not_started',
            'stdout': str(out),
            'stderr': str(err),
            'trace': str(trace) if traced else None,
        }
        self.calls.append(row)

        def checkpoint():
            base.with_suffix('.command.json').write_text(json.dumps(row, indent=2) + '\n')
            (self.root / 'commands.json').write_text(json.dumps(self.calls, indent=2) + '\n')

        process = None
        try:
            with out.open('wb') as stdout, err.open('wb') as stderr:
                remaining = self.workload_deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, 0, stderr='overall workload deadline exhausted')
                process = subprocess.Popen(command, stdout=stdout, stderr=stderr, start_new_session=True)
                row['pid'] = process.pid
                row['spawned_unix_ns'] = time.time_ns()
                row['containment'] = 'pending'
                checkpoint()
                row['exit'] = process.wait(timeout=min(timeout_seconds, remaining))
        except BaseException as error:
            row['error'] = type(error).__name__ + ': ' + str(error)
            raise
        finally:
            try:
                if process is not None:
                    try:
                        os.killpg(process.pid, 0)
                    except ProcessLookupError:
                        row['owned_process_group_quiescent'] = True
                    else:
                        row['owned_process_group_quiescent'] = False
                        row['cleanup_sent_sigkill'] = True
                        row['containment'] = 'cleanup_pending'
                        checkpoint()
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        row['cleanup_signal_sent_unix_ns'] = time.time_ns()
                        checkpoint()
                        process.wait(timeout=10)
                    row['exit'] = process.returncode
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            os.killpg(process.pid, 0)
                        except ProcessLookupError:
                            row['owned_process_group_reaped'] = True
                            row['containment'] = 'reaped'
                            break
                        if time.monotonic() >= deadline:
                            row['owned_process_group_reaped'] = False
                            row['containment'] = 'unresolved'
                            break
                        time.sleep(0.01)
            except BaseException as error:
                row['cleanup_error'] = type(error).__name__ + ': ' + str(error)
                raise
            finally:
                row['elapsed'] = time.monotonic() - started
                for name, path in [('stdout', out), ('stderr', err), ('trace', trace)]:
                    if path.exists():
                        row[name + '_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
                checkpoint()
                if err.exists() and err.stat().st_size:
                    sys.stderr.buffer.write(err.read_bytes())
                    sys.stderr.buffer.flush()
        require(row['owned_process_group_quiescent'], 'owned process group not quiescent')
        require(row['owned_process_group_reaped'], 'owned process group not reaped')
        require(row['exit'] == expected, f'{label}: exit {row["exit"]}, expected {expected}')
        return row, out.read_bytes(), trace.read_text() if traced else ''

    def calibrate_strace_ordinals(self):
        # Two unselected writes precede two selected writes. when=1 must kill
        # the first selected call; when=3 must not fire. Reject other semantics.
        toy = ('import os,sys; '
               'a=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT,0o600);'
               'os.write(a,b"A");os.write(a,b"A");'
               'b=os.open(sys.argv[2],os.O_WRONLY|os.O_CREAT,0o600);'
               'os.write(b,b"B");os.write(b,b"B")')
        observed = []
        for ordinal in [0, 1, 3]:
            a, b = self.root / f'ordinal-a-{ordinal}', self.root / f'ordinal-b-{ordinal}'
            row, _, trace = self.invoke(
                f'ordinal-{ordinal}',
                ['-c', toy, a, b],
                executable=sys.executable,
                traced=True,
                selected=b,
                injection=f'write:signal=SIGKILL:when={ordinal}' if ordinal else None,
                expected=-signal.SIGKILL if ordinal == 1 else 0,
            )
            require(a.read_bytes() == b'AA', 'unselected writes changed by filtered ordinal injection')
            require(b.read_bytes() == (b'' if ordinal == 1 else b'BB'), 'unsupported strace -P ordinal semantics')
            entries = [line for line in trace.splitlines() if
                       re.match(r'^\d+\s+write\(', line) and exact_target(line, b)]
            require(len(entries) == (1 if ordinal == 1 else 2), 'ordinal calibration trace count mismatch')
            if ordinal == 1:
                require(entries[-1].endswith('= ?') and 'killed by SIGKILL' in trace,
                        'ordinal calibration did not kill exact selected entry')
            observed.append({'ordinal': ordinal, 'command_label': row['label'],
                             'selected_bytes': b.read_bytes().hex(), 'entries': entries})
        (self.root / 'ordinal-calibration.json').write_text(json.dumps(observed, indent=2) + '\n')

    def node(self, fmt, name, baseline, baseline_objects):
        node = self.root / name
        scope = [node, TENANT, REPOSITORY]
        self.invoke(name + '-init', ['init', *scope, fmt])
        self.invoke(name + '-seed', ['import', *scope, PRINCIPAL, 'baseline', baseline, '--json'])
        _, before, _ = self.invoke(name + '-before', ['at', *scope, 'latest', 'refs'])
        _, before_head, _ = self.invoke(name + '-before-head', ['at', *scope, 'latest'])
        require(cold_refs(before) == {'refs/heads/seed': next(oid for oid, (kind, _) in
                baseline_objects.items() if kind == 'commit')}, 'baseline must select exactly seed')
        existing, _ = immutable_files(node, baseline_objects, fmt)
        require(len(existing) == 3, 'baseline must store exactly 3 loose objects')
        ns_hexes = {Path(x['path']).parent.parent.name for x in existing.values()}
        require(len(ns_hexes) == 1, 'fixture must have one actual physical namespace hex')
        return node, scope, before, cold_head(before_head), ns_hexes.pop()

    def match_stage_line(self, name, line, node, seg_dir, head_cas_write_path, head_cas_sync_path, stdout_path):
        staging_prefix = str(node / 'staging') + '/'
        seg_prefix = str(seg_dir) + '/'
        if name in ('body-write', 'body-sync'):
            return ('<' + staging_prefix) in line and '.stage>' in line
        if name == 'stage-cleanup':
            return ('"' + staging_prefix) in line and '.stage"' in line
        if name == 'immutable-link':
            return ('"' + seg_prefix) in line and '.seg"' in line
        if name == 'directory-sync':
            return exact_target(line, seg_dir)
        if name == 'head-cas-write':
            return exact_target(line, head_cas_write_path)
        if name == 'head-cas-sync':
            return exact_target(line, head_cas_sync_path)
        if name == 'lost-response':
            return exact_target(line, stdout_path)
        raise AssertionError(f'unknown stage {name}')

    def run_format(self, fmt):
        baseline, source = self.root / (fmt + '-baseline'), self.root / (fmt + '-source')
        base_tip, baseline_objects = fixture(baseline, fmt, 1, branch='seed')
        tip, objects = fixture(source, fmt, 91)
        (self.root / (fmt + '-inputs.json')).write_text(json.dumps({oid:
            {'kind': kind, 'bytes': len(body), 'payload_sha256': hashlib.sha256(body).hexdigest()}
            for oid, (kind, body) in sorted(objects.items())}, indent=2) + '\n')
        require(len(objects) == 273 and len(baseline_objects) == 3, 'fixture denominator changed')
        require(set(baseline_objects) <= set(objects), 'source must extend baseline')

        node, scope, before, before_head, ns_hex = self.node(fmt, fmt + '-calibration', baseline, baseline_objects)
        seg_dir = node / 'segments' / ns_hex
        args = ['import', *scope, PRINCIPAL, 'target', source, '--json']
        row, result, trace = self.invoke(fmt + '-calibration-import', args, traced=True)
        receipt = json.loads(result)
        require(receipt['state'] == 'committed' and receipt['node_closed'], 'calibration must really commit')
        cal_objects, cal_phys = immutable_files(node, objects, fmt)
        require(len(cal_objects) == 273, 'calibration closure incomplete')
        cal_segs = [p for p in cal_phys if p.startswith('segments/') and p.endswith('.seg')]
        require(len(cal_segs) == 1, f'bulk import must publish 1 batch .seg, saw {cal_segs}')

        lines = syscall_lines(trace)
        # Locate head-cas write & sync targets after stage-cleanup:
        head_cas_write_rel = None
        head_cas_sync_rel = None
        stage_cleanup_idx = None
        for idx, line in enumerate(lines):
            if re.match(r'^\d+\s+unlink\(', line) and ('"' + str(node / 'staging') + '/') in line and '.stage"' in line:
                stage_cleanup_idx = idx
                break
        require(stage_cleanup_idx is not None, 'calibration trace missing stage-cleanup unlink')
        for rel in ('authority.fsqlite-wal', 'authority.fsqlite'):
            cand = node / rel
            if any(re.match(r'^\d+\s+pwrite64\(', ln) and exact_target(ln, cand) for ln in lines[stage_cleanup_idx + 1:]):
                head_cas_write_rel = rel
                break
        require(head_cas_write_rel is not None, 'calibration trace missing post-placement authority pwrite64 for head-cas-write')
        for rel in ('authority.fsqlite-wal-cert-head', 'authority.fsqlite-wal', 'authority.fsqlite'):
            cand = node / rel
            if any(re.match(r'^\d+\s+fsync\(', ln) and exact_target(ln, cand) for ln in lines[stage_cleanup_idx + 1:]):
                head_cas_sync_rel = rel
                break
        require(head_cas_sync_rel is not None, 'calibration trace missing post-placement authority fsync for head-cas-sync')
        head_cas_write_path = node / head_cas_write_rel
        head_cas_sync_path = node / head_cas_sync_rel

        global_counts = {}
        filtered_counts = {name: 0 for name, _ in STAGES}
        candidates = {name: [] for name, _ in STAGES}
        for idx, line in enumerate(lines):
            match = re.match(r'^(\d+)\s+(write|pwrite64|fsync|fdatasync|linkat|unlink)\(', line)
            if not match:
                continue
            pid, syscall = match.groups()
            global_counts[syscall] = global_counts.get(syscall, 0) + 1
            for name, expected_call in STAGES:
                if syscall != expected_call:
                    continue
                if self.match_stage_line(
                    name, line, node, seg_dir, head_cas_write_path, head_cas_sync_path, row['stdout']
                ):
                    filtered_counts[name] += 1
                    candidates[name].append({
                        'trace_index': idx,
                        'filtered_ordinal': filtered_counts[name],
                        'global_ordinal': global_counts[syscall],
                        'pid': pid,
                        'line': line,
                    })

        calibrated = {}
        link_trace_idx = candidates['immutable-link'][0]['trace_index'] if candidates['immutable-link'] else -1
        for name, syscall in STAGES:
            if name == 'directory-sync':
                post_link = [c for c in candidates[name] if c['trace_index'] > link_trace_idx]
                require(bool(post_link), 'missing post-link directory-sync fsync on segments dir')
                chosen = post_link[0]
                use_filter = True
            elif name in ('head-cas-write', 'head-cas-sync'):
                post_clean = [c for c in candidates[name] if c['trace_index'] > stage_cleanup_idx]
                require(bool(post_clean), f'missing post-cleanup {name} on authority')
                chosen = post_clean[0]
                use_filter = True
            elif name == 'lost-response':
                require(bool(candidates[name]), 'missing lost-response stdout write')
                chosen = candidates[name][0]
                use_filter = True
            else:
                require(bool(candidates[name]), f'missing exact calibration stage {name}')
                chosen = candidates[name][0]
                use_filter = False
            calibrated[name] = {
                **chosen,
                'syscall': syscall,
                'use_path_filter': use_filter,
                'ordinal': chosen['filtered_ordinal'] if use_filter else chosen['global_ordinal'],
                'head_cas_rel': (
                    head_cas_write_rel if name == 'head-cas-write'
                    else head_cas_sync_rel if name == 'head-cas-sync'
                    else None
                ),
            }
        (self.root / (fmt + '-calibration.json')).write_text(json.dumps(calibrated, indent=2) + '\n')

        for killed in ([False] if self.twins_only else [False, True]):
            for name, syscall in STAGES:
                label = f'{fmt}-{name}-' + ('kill' if killed else 'twin')
                node, scope, before, before_head, ns_hex = self.node(fmt, label, baseline, baseline_objects)
                seg_dir = node / 'segments' / ns_hex
                head_cas_write_path = node / head_cas_write_rel
                head_cas_sync_path = node / head_cas_sync_rel
                if name == 'directory-sync':
                    selected = seg_dir
                elif name == 'head-cas-write':
                    selected = head_cas_write_path
                elif name == 'head-cas-sync':
                    selected = head_cas_sync_path
                elif name == 'lost-response':
                    selected = 'stdout'
                else:
                    selected = None
                injection = f'{syscall}:signal=SIGKILL:when={calibrated[name]["ordinal"]}' if killed else None
                args = ['import', *scope, PRINCIPAL, 'target', source, '--json']
                row, output, trace = self.invoke(
                    label + '-import',
                    args,
                    expected=-signal.SIGKILL if killed else 0,
                    traced=True,
                    selected=selected,
                    injection=injection,
                )
                traced_lines = syscall_lines(trace)
                matched = [
                    ln for ln in traced_lines
                    if re.match(r'^\d+\s+' + syscall + r'\(', ln)
                    and self.match_stage_line(
                        name, ln, node, seg_dir, head_cas_write_path, head_cas_sync_path, row['stdout']
                    )
                ]
                require(bool(matched), f'{label}: trace did not observe exact intended physical target for {name}')
                if killed:
                    require('killed by SIGKILL' in trace, f'{label}: SIGKILL marker absent')
                    # Verify the killed entry itself was our exact intended target!
                    killed_entries = [ln for ln in matched if ln.endswith('= ?')]
                    require(len(killed_entries) == 1,
                            f'{label}: SIGKILL did not strike exact intended {name} syscall; matched={matched[-3:]}')

                present, _ = immutable_files(node, objects, fmt)
                _, cold, _ = self.invoke(label + '-cold', ['at', *scope, 'latest', 'refs'])
                _, cold_summary, _ = self.invoke(label + '-cold-head', ['at', *scope, 'latest'])
                observed_head = cold_head(cold_summary)

                expected_complete_refs = {'refs/heads/main': tip, 'refs/heads/seed': base_tip}
                if not killed or name == 'lost-response':
                    complete = True
                    require(cold_refs(cold) == expected_complete_refs,
                            'committed main must select complete tip and preserve baseline seed')
                    require(len(present) == 273, 'committed closure incomplete')
                    require(observed_head['decision_sequence'] == before_head['decision_sequence'] + 1 and
                            observed_head['generation'] == before_head['generation'] + 1,
                            'completed import must publish exactly one authority transition')
                elif name in ('head-cas-write', 'head-cas-sync'):
                    # Killing inside the authority WAL write or durability fence MUST leave
                    # either zero published import (rolled back) OR a complete published
                    # import — never partial refs or torn authority!
                    require(len(present) == 273, f'segment closure must already be intact at {name}')
                    if cold == before:
                        complete = False
                        require(observed_head == before_head,
                                f'unchanged refs at {name} kill must match before_head')
                    else:
                        complete = True
                        require(cold_refs(cold) == expected_complete_refs,
                                f'{name} kill published partial refs')
                        require(observed_head['decision_sequence'] == before_head['decision_sequence'] + 1 and
                                observed_head['generation'] == before_head['generation'] + 1,
                                f'{name} kill authority transition must be atomic (+1)')
                else:
                    complete = False
                    require(cold == before, 'placement-stage SIGKILL changed canonical refs')
                    require(observed_head == before_head, 'placement-stage SIGKILL changed authenticated authority')
                    expected_count = 273 if name in ('directory-sync', 'stage-cleanup') else 3
                    require(len(present) == expected_count,
                            f'{label}: expected {expected_count} immutable objects at {name}, saw {len(present)}')

                staging = sorted(p.name for p in (node / 'staging').iterdir()) if (node / 'staging').exists() else []
                staging_details = {
                    s: {
                        'bytes': (node / 'staging' / s).stat().st_size,
                        'sha256': hashlib.sha256((node / 'staging' / s).read_bytes()).hexdigest(),
                    }
                    for s in staging
                    if (node / 'staging' / s).is_file()
                }
                _, retried, _ = self.invoke(label + '-retry', args)
                first = json.loads(retried)
                require(first['state'] == 'committed' and first['node_closed'], 'retry did not commit/close')
                retained, retained_phys = immutable_files(node, objects, fmt)
                require(len(retained) == 273, 'retry closure incomplete')
                _, after, _ = self.invoke(label + '-after', ['at', *scope, 'latest', 'refs'])
                require(cold_refs(after) == expected_complete_refs,
                        'retry must select exactly main and seed')
                _, after_summary, _ = self.invoke(label + '-after-head', ['at', *scope, 'latest'])
                after_head = cold_head(after_summary)
                require(after_head['decision_sequence'] == first['decision_sequence'],
                        'recovered terminal result must select actual latest decision')
                require(after_head['decision_sequence'] == before_head['decision_sequence'] + 1 and
                        after_head['generation'] == before_head['generation'] + 1,
                        'retry must settle exactly one import transition')
                if complete:
                    require(after_head == observed_head, 'completed import retry changed original authority transition')

                _, repeated, _ = self.invoke(label + '-repeat', args)
                require(json.loads(repeated) == first, 'same-key repeat changed original terminal result')
                repeat_objs, repeat_phys = immutable_files(node, objects, fmt)
                require(repeat_objs == retained and repeat_phys == retained_phys,
                        'same-key repeat replaced or duplicated immutable loose/.seg files')
                _, unchanged, _ = self.invoke(label + '-unchanged', ['at', *scope, 'latest', 'refs'])
                require(unchanged == after, 'same-key repeat republished canonical state')
                _, repeated_summary, _ = self.invoke(label + '-unchanged-head', ['at', *scope, 'latest'])
                require(cold_head(repeated_summary) == after_head, 'same-key repeat advanced authenticated authority')
                if not killed:
                    require(json.loads(output) == first, 'no-kill twin retry changed terminal result')

                self.results.append({
                    'format': fmt,
                    'stage': name,
                    'killed': killed,
                    'objects': 273,
                    'immutable_objects_at_kill': len(present),
                    'staging_residue_retained': staging,
                    'staging_residue_before_retry': staging_details,
                    'calibrated_syscall_ordinal': calibrated[name]['ordinal'],
                    'use_path_filter': calibrated[name]['use_path_filter'],
                    'cold_ref_complete': complete,
                    'all_closure_payloads_exact_after_retry': True,
                    'same_key_repeat_same_original_outcome': True,
                    'same_key_repeat_no_publication': True,
                    'authority_before': before_head,
                    'authority_at_kill': observed_head,
                    'authority_after_retry_and_repeat': after_head,
                })
                (self.root / 'results.json').write_text(json.dumps(self.results, indent=2) + '\n')
                print(json.dumps({
                    'format': fmt,
                    'stage': name,
                    'killed': killed,
                    'immutable_objects': len(present),
                    'retained_staging_files': len(staging),
                    'cold_ref_complete': complete,
                    'exact_refs_and_payloads_after_retry': True,
                    'same_key_repeat_original_result_and_no_publication': True,
                }), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('fg', type=Path)
    parser.add_argument('root', type=Path)
    parser.add_argument('--source-cut', required=True)
    parser.add_argument('--fg-sha256', required=True)
    parser.add_argument('--twins-only', action='store_true')
    parser.add_argument('--workload-seconds', type=int, default=840)
    args = parser.parse_args()
    campaign = Campaign(args.fg.resolve(), args.root.resolve(), args.source_cut,
                        args.fg_sha256, args.twins_only, args.workload_seconds)
    campaign.calibrate_strace_ordinals()
    for fmt in ('sha1', 'sha256'):
        campaign.run_format(fmt)
    expected_rows = 2 * (len(STAGES) if args.twins_only else 2 * len(STAGES))
    require(len(campaign.results) == expected_rows, 'incomplete campaign matrix')


if __name__ == '__main__':
    main()
