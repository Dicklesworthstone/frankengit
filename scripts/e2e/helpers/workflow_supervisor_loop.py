from contextlib import ExitStack, contextmanager
import hashlib, json, os, pathlib, shlex, shutil, signal, subprocess, sys, time, zlib

fg, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
repo_root = pathlib.Path(__file__).resolve().parents[3]
supervisor = repo_root / 'scripts/fg_workflow_supervisor.mjs'
publisher_cli = repo_root / 'scripts/fg_workflow_checks.mjs'
tenant, repository, principal = '1' * 32, '2' * 32, '3' * 32
commands, native_commands, operator_commands = 0, 0, 0
cases = []

def call(label, args, expected=0, native=False):
    global commands, native_commands, operator_commands
    commands += 1
    native_commands += int(native)
    operator_commands += int(not native)
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=180)
    (root / f'{commands:03d}-{label}.out').write_bytes(result.stdout)
    (root / f'{commands:03d}-{label}.err').write_bytes(result.stderr)
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
        sys.stderr.buffer.flush()
    assert result.returncode == expected, (label, result.returncode, expected, result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace'))
    return result.stdout

def object_file(source, fmt, kind, body):
    raw = kind.encode() + b' ' + str(len(body)).encode() + b'\0' + body
    oid = hashlib.new(fmt, raw).hexdigest()
    path = source / 'objects' / oid[:2] / oid[2:]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zlib.compress(raw))
    return oid

def source_tree(source, fmt, files):
    entries = {}
    for name, value in files.items():
        first, separator, rest = name.partition('/')
        if separator:
            entries.setdefault(first, {})[rest] = value
        else:
            entries[first] = value
    body = b''
    for name, value in sorted(entries.items(), key=lambda item: item[0] + ('/' if isinstance(item[1], dict) else '')):
        directory = isinstance(value, dict)
        oid = source_tree(source, fmt, value) if directory else object_file(source, fmt, 'blob', value)
        body += (b'40000' if directory else b'100644') + b' ' + name.encode() + b'\0' + bytes.fromhex(oid)
    return object_file(source, fmt, 'tree', body)

def private_json(path, value):
    path.write_text(json.dumps(value) + '\n')
    path.chmod(0o600)

def snapshot(directory):
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.rglob('*') if p.is_file()}

@contextmanager
def withhold_native(paths):
    with ExitStack() as restore:
        for path, hidden in paths:
            path.rename(hidden)
            restore.callback(hidden.rename, path)
        yield

def wait_for(predicate, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = predicate()
        if result:
            return result
        time.sleep(0.01)
    raise AssertionError('bounded native process condition did not arrive')

def first_cycle(path):
    line, separator, _ = path.read_bytes().partition(b'\n')
    return json.loads(line) if separator else None

def process_identity(pid):
    try:
        raw = pathlib.Path(f'/proc/{pid}/stat').read_bytes()
        fields = raw[raw.rfind(b')') + 2:].split()
        return fields[0], fields[19]
    except FileNotFoundError:
        return None

def active_dispatch(binary, store):
    for entry in pathlib.Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args = (entry / 'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if args[:4] == [os.fsencode(binary), b'workflow', b'dispatch', os.fsencode(store)]:
            identity = process_identity(int(entry.name))
            if identity and identity[0] not in (b'Z', b'X'):
                return int(entry.name), identity[1]
    return None

GOOD = '''name: real supervisor loop
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    strategy:
      fail-fast: false
      matrix:
        mode:
          - debug
          - release
    steps:
      - run: printf '%s' "$MODE"; test "$MODE" != never-fails
        env:
          MODE: '${{ matrix.mode }}'
  diagnostic:
    runs-on: fgit-trusted-local
    needs: build
    if: failure()
    steps:
      - run: printf DIAGNOSTIC
  package:
    runs-on: fgit-trusted-local
    needs: build
    steps:
      - run: printf PACKAGE
'''

binary = root / 'fg'
shutil.copyfile(fg, binary)
binary.chmod(0o700)
for fmt in ('sha1', 'sha256'):
    base = root / fmt
    base.mkdir(mode=0o700)
    source, store = base / 'source', base / 'node'
    for name in ['watch', 'publication', 'runs', 'supervisor']:
        (base / name).mkdir(mode=0o700)
    tip = None
    def import_revision(text, revision):
        global tip
        tree = source_tree(source, fmt, {'.github/workflows/ci.yml': text.encode(), 'src/input.txt': f'revision {revision}\n'.encode()})
        old_tip = tip
        parent = '' if old_tip is None else f'parent {old_tip}\n'
        body = f'tree {tree}\n{parent}author Fixture <fixture@example.invalid> {revision} +0000\ncommitter Fixture <fixture@example.invalid> {revision} +0000\n\nrevision {revision}\n'.encode()
        tip = object_file(source, fmt, 'commit', body)
        (source / 'refs/heads').mkdir(parents=True, exist_ok=True)
        # Import admits absent refs; updates use the native expected-tip API.
        # Only mutable fixture refs are replaced, never destination authority.
        for path in (source / 'refs/heads').iterdir():
            path.unlink()
        branch = 'main' if old_tip is None else f'revision-{revision}'
        (source / 'refs/heads' / branch).write_text(tip + '\n')
        (source / 'HEAD').write_text(f'ref: refs/heads/{branch}\n')
        outcome = json.loads(call(fmt + '-import-' + str(revision), [binary, 'import', store, tenant, repository, principal, f'{fmt}-import-{revision}', source, '--json'], native=True))
        assert outcome['state'] == 'committed'
        if old_tip is not None:
            call(fmt + '-advance-' + str(revision), [binary, 'branch', 'update', store, tenant, repository,
                '--trusted-local', '--principal', principal, '--idempotency-key', f'{fmt}-advance-{revision}',
                '--ref', 'refs/heads/main', '--expected-tip', old_tip, '--target', tip, '--object-format', fmt], native=True)
        return outcome['repository_incarnation_id']
    call(fmt + '-init', [binary, 'init', store, tenant, repository, fmt], native=True)
    incarnation = import_revision(GOOD, 1)
    drop_publish_reply = base / 'drop-publish-reply'
    pause_ref_lookup = base / 'pause-ref-lookup'
    lookup_ready = base / 'ref-lookup-ready'
    pause_history_read = base / 'pause-history-read'
    history_ready = base / 'history-read-ready'
    launcher = base / 'fg-publication-reply-fault'
    launcher.write_text(
        f"#!{pathlib.Path(sys.executable).resolve()}\n"
        "import os, sys, time\n"
        "def pause(ready_path):\n"
        "    with open(ready_path, 'w') as ready:\n"
        "        ready.write(str(os.getpid()))\n"
        "    time.sleep(2)\n"
        f"if sys.argv[1] == 'refs' and os.path.exists({str(pause_ref_lookup)!r}):\n"
        f"    pause({str(lookup_ready)!r})\n"
        f"if sys.argv[1:3] == ['workflow', 'recover'] and os.path.exists({str(pause_history_read)!r}):\n"
        f"    pause({str(history_ready)!r})\n"
        f"if sys.argv[1:3] == ['workflow', 'publish'] and os.path.exists({str(drop_publish_reply)!r}):\n"
        "    with open('/dev/full', 'wb') as sink:\n"
        "        os.dup2(sink.fileno(), 1)\n"
        f"os.execv({str(binary)!r}, [{str(binary)!r}, *sys.argv[1:]])\n"
    )
    launcher.chmod(0o700)
    watch = {'schema': 'frankengit-workflow-watch-v1', 'fg': str(launcher), 'storage_root': str(store),
             'tenant_id': tenant, 'repository_id': repository, 'repository_incarnation': incarnation, 'object_format': fmt,
             'ref_hex': b'refs/heads/main'.hex(), 'workflow_directory_hex': b'.github/workflows'.hex(),
             'input_prefixes_hex': [b'.github'.hex(), b'src'.hex()], 'event': 'push', 'state_directory': str(base / 'watch'),
             'run_parent': str(base / 'runs'), 'max_runs': 16, 'trust': 'selected-branch-host-execution'}
    publisher = {'schema': 'frankengit-workflow-check-publisher-v1', 'watch': watch,
                 'state_directory': str(base / 'publication'), 'principal_id': principal}
    config = {'schema': 'frankengit-workflow-supervisor-v1', 'state_directory': str(base / 'supervisor'),
              'lanes': [{'name': 'main', 'publisher': publisher}]}
    config_path = base / 'config.json'
    private_json(config_path, config)
    def operator(action='once', expected=0, extra=()):
        return json.loads(call(fmt + '-' + action, ['node', supervisor, action, '--config', config_path, '--trusted-local', *extra], expected))
    def stop_during_native_read(label, pause, ready, owner_directory):
        global commands, operator_commands
        pause.touch()
        output_path, error_path = base / f'{label}.out', base / f'{label}.err'
        commands += 1
        operator_commands += 1
        with output_path.open('wb') as output, error_path.open('wb') as errors:
            with subprocess.Popen(['node', str(supervisor), 'once', '--config', str(config_path), '--trusted-local'],
                                  stdout=output, stderr=errors) as owner:
                try:
                    wait_for(lambda: ready.exists() and ready.stat().st_size > 0)
                    children = pathlib.Path(f'/proc/{owner.pid}/task/{owner.pid}/children').read_text().split()
                    assert ready.read_text() in children
                    assert (base / owner_directory / 'owner.lock').is_dir()
                    owner.send_signal(signal.SIGTERM)
                    assert owner.wait(timeout=35) == 2, (fmt, output_path.read_text(), error_path.read_text())
                finally:
                    pause.unlink()
                    if owner.poll() is None:
                        owner.kill()
                        owner.wait(timeout=10)
        stopped = json.loads(output_path.read_bytes())
        assert stopped['stopped'] and not stopped['failed'] and not stopped['containment_unknown'], stopped
        assert not stopped['execution_retried']
        assert all(not (base / name / 'owner.lock').exists() for name in ('supervisor', 'watch', 'publication'))
        lane, = stopped['lanes']
        assert lane['blocked'] and 'error' not in lane
        return lane

    # Deliver the stop once the launcher occupies the native child slot, before
    # it execs fg. The stopped pass still waits for the original native read.
    authority_before_read_stop = call(fmt + '-pre-read-stop-authority', [binary, 'at', store, tenant, repository, 'latest'], native=True)
    lookup = stop_during_native_read('lookup-stop', pause_ref_lookup, lookup_ready, 'watch')
    assert 'execution' not in lookup and 'after' not in lookup
    assert set(snapshot(base / 'watch')) == {'binding.json'} and list((base / 'runs').iterdir()) == []
    assert call(fmt + '-post-read-stop-authority', [binary, 'at', store, tenant, repository, 'latest'], native=True) == authority_before_read_stop
    unpublished = snapshot(base / 'publication')
    history = stop_during_native_read('history-stop', pause_history_read, history_ready, 'publication')
    assert history['execution']['outcome'] == 'observed_succeeded' and history['execution']['commit'] == tip
    assert history['after']['stopped'] and history['after']['jobs'] == 0 and not history['after']['unknown']
    assert snapshot(base / 'publication') == unpublished
    assert call(fmt + '-post-history-stop-authority', [binary, 'at', store, tenant, repository, 'latest'], native=True) == authority_before_read_stop
    saved_run = (snapshot(base / 'watch'), snapshot(base / 'runs'))
    assert len(list((base / 'runs').glob('dispatch-*'))) == 1
    resumed_history = operator()
    assert resumed_history['lanes'][0]['execution']['reason'] == 'commit_already_observed'
    assert resumed_history['lanes'][0]['before']['committed'] == 4 and not resumed_history['pending']
    assert saved_run == (snapshot(base / 'watch'), snapshot(base / 'runs'))
    previous = (snapshot(base / 'watch'), snapshot(base / 'runs'), snapshot(base / 'publication'))
    idle = operator()
    assert idle['lanes'][0]['execution']['reason'] == 'commit_already_observed'
    assert previous == (snapshot(base / 'watch'), snapshot(base / 'runs'), snapshot(base / 'publication'))
    import_revision(GOOD.replace('!= never-fails', '!= release'), 2)
    # Withhold only the fixture's native state. The configured storage directory
    # still passes preflight, so the real fg refs read fails before any intent.
    withheld = base / 'node-withheld'
    store.rename(withheld)
    store.mkdir(mode=0o700)
    retry_stdout, retry_stderr = base / 'observation-retry.out', base / 'observation-retry.err'
    commands += 1
    operator_commands += 1
    process = None
    try:
        try:
            with retry_stdout.open('wb') as output, retry_stderr.open('wb') as errors:
                process = subprocess.Popen(['node', str(supervisor), 'serve', '--config', str(config_path),
                    '--trusted-local', '--interval-ms', '1000', '--max-cycles', '2'], stdout=output, stderr=errors)
            unavailable = wait_for(lambda: first_cycle(retry_stdout))
            assert unavailable['type'] == 'workflow_supervisor_cycle' and unavailable['cycle'] == 1
            lane = unavailable['lanes'][0]
            assert lane['blocked'] and 'execution' not in lane and 'after' not in lane
            assert lane['error']['stage'] == 'execution' and lane['error']['phase'] == 'observation'
            assert not lane['error']['containment_unknown']
            assert previous == (snapshot(base / 'watch'), snapshot(base / 'runs'), snapshot(base / 'publication'))
        finally:
            store.rename(base / 'node-observation-unavailable')
            withheld.rename(store)
        assert process.wait(timeout=90) == 1, (fmt, retry_stdout.read_text(), retry_stderr.read_text())
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
    observed = [json.loads(line) for line in retry_stdout.read_bytes().splitlines()]
    assert [row['type'] for row in observed] == [
        'workflow_supervisor_cycle', 'workflow_supervisor_cycle', 'workflow_supervisor_service'
    ], (fmt, observed)
    failed, service = observed[1:]
    assert service['cycles'] == 2 and service['quarantined'] == [] and not service['pending']
    assert service['failed'] and not service['execution_retried']
    assert failed['failed'] and not failed['pending']
    assert failed['lanes'][0]['execution']['outcome'] == 'observed_failed'
    assert failed['lanes'][0]['execution']['commit'] == tip
    assert failed['lanes'][0]['after']['committed'] == 8
    import_revision(GOOD, 3)
    limited = operator(expected=2, extra=['--max-publications', '1'])
    assert limited['lanes'][0]['after']['pending'] == 3
    executed = snapshot(base / 'runs')
    for remaining in [2, 1, 0]:
        progress = operator(expected=2 if remaining else 0, extra=['--max-publications', '1'])
        assert progress['lanes'][0]['before']['pending'] == remaining
        if remaining:
            assert 'execution' not in progress['lanes'][0]
        else:
            assert progress['lanes'][0]['execution']['reason'] == 'commit_already_observed'
        assert snapshot(base / 'runs') == executed
    assert operator()['lanes'][0]['execution']['reason'] == 'commit_already_observed'
    plans = sorted((base / 'publication').glob('plan-*.json'))
    assert len(plans) == 3
    checks = set()
    for path in plans:
        plan = json.loads(path.read_text())
        assert len(plan['jobs']) == 4
        dispatch = json.loads((base / 'runs' / ('dispatch-' + plan['watch_id'][:32]) / 'report.json').read_text())
        run = dispatch['runs'][0]
        jobs = {job['id']: job for job in run['execution']['jobs']}
        for index, job in enumerate(plan['jobs']):
            assert job['graph_root'] == run['execution']['workflow_graph'].split(':')[-1]
            assert job['source_commit'] == run['source_commit']
            terminal = json.loads((base / 'publication' / f'terminal-{plan["watch_id"]}-{index:03d}.json').read_text())
            assert terminal['outcome'] == 'committed'
            checks.add(terminal['check_id'])
            repeat = ['workflow', 'publish', store, tenant, repository, watch['ref_hex'], '--ref-hex', '--trusted-local',
                      '--run-directory', job['directory'], '--journal-id', job['journal_id'], '--minimum-pin', job['minimum_pin'],
                      '--batch', job['batch_sha256'], '--fact-index', job['fact_index'], '--principal-id', principal,
                      '--idempotency-key', job['key'], '--expected-incarnation', incarnation, '--object-format', fmt]
            receipt = json.loads(call(fmt + '-exact-publication-recovery', [binary, *repeat], native=True))
            for field in ['check_id', 'tx_id', 'decision_sequence', 'repository_commit_id']:
                assert receipt[field] == terminal[field]
            expected = {'succeeded': 'success', 'skipped': 'action_required', 'failed': 'failure'}[jobs[job['job']]['outcome']]
            assert receipt['conclusion'] == job['conclusion'] == expected
            assert receipt['evidence_sha256'] == job['evidence_sha256']
            assert not receipt['refs_changed'] and not receipt['execution_retried'] and not receipt['authoritative_check']
    assert len(checks) == 12
    # Kill only the supervisor we own after Rust has durably recorded a workflow
    # start. Its already admitted finite native workflow completes independently.
    prior_tip = tip
    import_revision(GOOD.replace("printf '%s'", "sleep 1; printf '%s'"), 4)
    opened = json.loads(call(fmt + '-open-recovered-run-pr', [
        binary, 'pr', 'open', store, tenant, repository, '7', '--trusted-local', '--principal', principal,
        '--idempotency-key', f'{fmt}-post-crash-pr', '--expected-version', '0', '--source-ref', 'refs/heads/main',
        '--target-ref', 'refs/heads/revision-3', '--expected-source', tip, '--expected-target', prior_tip,
        '--title', 'Recovered workflow run', '--body', 'Post-crash canonical check fixture', '--object-format', fmt
    ], native=True))
    assert opened['command_committed'] and opened['node_closed']
    def canonical_checks(label, number='7'):
        page = json.loads(call(fmt + '-' + label, [
            binary, 'pr', 'checks', store, tenant, repository, number, '--trusted-local', '--object-format', fmt
        ], native=True))
        assert page['found'] and page['complete'] and page['source_current'] and page['source_tip'] == tip
        assert page['repository_incarnation'] == incarnation
        return page
    def publish_recovered(label, action='once', expected=0, extra=()):
        return [json.loads(line) for line in call(fmt + '-' + label, [
            'node', publisher_cli, action, '--supervisor-config', config_path, '--lane', 'main', '--trusted-local', *extra
        ], expected=expected).splitlines()]
    before_crash = canonical_checks('before-supervisor-crash')
    assert before_crash['checks'] == []
    commands += 1
    operator_commands += 1
    process = subprocess.Popen(['node', str(supervisor), 'once', '--config', str(config_path), '--trusted-local'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        pid, started = wait_for(lambda: active_dispatch(binary, store))
        def underway():
            for directory in (base / 'runs').glob('dispatch-*'):
                if (directory / 'report.json').exists():
                    continue
                if list(directory.glob('workflow-*/attempt.json')):
                    return directory
            return None
        directory = wait_for(underway)
        process.kill()
        output, errors = process.communicate(timeout=10)
        assert process.returncode == -signal.SIGKILL
        (base / 'killed-supervisor.out').write_bytes(output)
        (base / 'killed-supervisor.err').write_bytes(errors)
        wait_for(lambda: (directory / 'report.json').exists())
        def settled():
            identity = process_identity(pid)
            return identity is None or identity[1] != started or identity[0] in (b'Z', b'X')
        wait_for(settled)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)
    unknown = operator('status', expected=2)
    assert unknown['owner_present'] and unknown['lanes'][0]['watcher']['execution_unknown'] == 1
    supervisor_lock, watcher_lock = base / 'supervisor/owner.lock', base / 'watch/owner.lock'
    original_locks = (supervisor_lock.stat().st_ino, watcher_lock.stat().st_ino)
    retained = snapshot(base / 'runs')
    publication_before = snapshot(base / 'publication')
    pending_publication, = publish_recovered('publication-before-reconciliation')
    assert pending_publication['publications'] == 0 and snapshot(base / 'publication') == publication_before
    assert canonical_checks('unreconciled-run-has-no-checks') == before_crash
    offline = [(source, base / 'source-offline'), (binary, base / 'fg-offline'), (store, base / 'node-offline')]
    finalization = directory / 'finalization.json'
    with withhold_native(offline):
        finalization.rename(base / 'retained-finalization.json')
        try:
            still_pending = operator('reconcile', expected=2)
            assert still_pending['lanes'][0]['watcher']['execution_unknown'] == 1
            assert still_pending['lanes'][0]['watcher']['owner_present']
        finally:
            (base / 'retained-finalization.json').rename(finalization)
        recovered = operator('reconcile', expected=2)
        assert not recovered['failed'] and recovered['pending'] and recovered['owner_present']
        assert recovered['lanes'][0]['watcher']['execution_unknown'] == 0
        assert recovered['lanes'][0]['watcher']['observed_succeeded'] == 3
        assert not recovered['publication_submitted'] and not recovered['execution_retried'] and not recovered['locks_removed']
        assert recovered['lanes'][0]['watcher']['owner_present']
        assert snapshot(base / 'runs') == retained and snapshot(base / 'publication') == publication_before
        watcher_after = snapshot(base / 'watch')
        assert operator('reconcile', expected=2) == recovered
        assert snapshot(base / 'watch') == watcher_after
    assert canonical_checks('reconciled-run-still-has-no-checks') == before_crash

    # Let native admission commit the first check, then lose its stdout. The
    # existing publisher start record must preserve exactly that request.
    drop_publish_reply.touch()
    try:
        rejected_reply = publish_recovered('lose-original-publication-reply', expected=3)
        assert rejected_reply == []
    finally:
        drop_publish_reply.unlink()
    lost_reply = canonical_checks('committed-check-without-reply')
    first_check, = lost_reply['checks']
    committed_head = call(fmt + '-authority-before-resume', [binary, 'at', store, tenant, repository, 'latest'], native=True)
    original_plan, = [path for path in (base / 'publication').glob('plan-*.json') if path.name not in publication_before]
    plan_bytes = original_plan.read_bytes()
    plan = json.loads(plan_bytes)
    assert directory.name == 'dispatch-' + plan['watch_id'][:32]
    first_job = plan['jobs'][0]
    assert first_check['job'] == first_job['job'] and first_check['publisher'] == principal
    pending = operator('status', expected=2)['lanes'][0]['publication']
    assert pending['committed'] == 12 and pending['pending'] == 4 and pending['unknown'] == 1
    start_path = base / 'publication' / f'started-{plan["watch_id"]}-000.json'
    start_bytes = start_path.read_bytes()
    assert not (base / 'publication' / f'terminal-{plan["watch_id"]}-000.json').exists()

    assert publish_recovered('once-refuses-unresolved-publication', expected=3) == []
    unresolved = snapshot(base / 'publication')
    publisher_lock = base / 'publication/owner.lock'
    publisher_lock.mkdir(mode=0o700)
    try:
        publisher_inode = publisher_lock.stat().st_ino
        with withhold_native(offline):
            local, = publish_recovered('bound-status-offline', 'status', expected=3)
            assert local['read_only'] and local['historical_observations']
            assert local['owner_present'] and not local['recovery_owner_present']
            assert not local['authoritative_check'] and not local['execution_retried']
            original, = [run for run in local['runs'] if run['id'] == plan['watch_id']]
            assert original == {'id': plan['watch_id'], 'jobs': 4, 'committed': 0,
                                'refused': 0, 'pending': 4, 'unknown': 1}
            selection = ['--watch-id', plan['watch_id']]
            detail, = publish_recovered('bound-job-status-offline', 'status', expected=3, extra=selection)
            assert detail['runs'] == local['runs'] and detail['owner_present']
            saved_jobs = detail['selected_run']['jobs']
            assert [job['publication'] for job in saved_jobs] == ['unknown', 'unsent', 'unsent', 'unsent']
            assert saved_jobs[0]['request_sha256'] == json.loads(start_bytes)['request_sha256']
            assert all(job['request_sha256'] is None for job in saved_jobs[1:])
            assert all(job['check_id'] is None and job['decision_sequence'] is None for job in saved_jobs)
            assert snapshot(base / 'publication') == unresolved and snapshot(base / 'runs') == retained
            assert snapshot(base / 'watch') == watcher_after
            assert (supervisor_lock.stat().st_ino, watcher_lock.stat().st_ino) == original_locks
        assert canonical_checks('bound-status-preserves-first-check') == lost_reply
        assert call(fmt + '-authority-after-bound-status', [binary, 'at', store, tenant, repository, 'latest'],
                    native=True) == committed_head
        assert publish_recovered('resume-refuses-held-publisher', 'resume', expected=2) == []
        assert publisher_lock.stat().st_ino == publisher_inode
        assert snapshot(base / 'publication') == unresolved
    finally:
        publisher_lock.rmdir()

    resumed, progress = publish_recovered('resume-original-publication', 'resume', expected=3,
                                         extra=['--max-publications', '1'])
    assert resumed['outcome'] == 'committed' and resumed['check_id'] == first_check['id']
    assert resumed['watch_id'] == plan['watch_id'] and resumed['job'] == first_job['job']
    assert progress['publications'] == 1 and progress['limit_reached']
    assert canonical_checks('exact-retry-preserves-first-check') == lost_reply
    assert call(fmt + '-authority-after-exact-retry', [binary, 'at', store, tenant, repository, 'latest'], native=True) == committed_head

    *observations, published = publish_recovered('resume-remaining-saved-jobs', 'resume')
    assert published['publications'] == len(observations) == 3
    assert sum(run['committed'] for run in published['runs']) == 16
    assert not published['execution_retried'] and all(row['outcome'] == 'committed' for row in observations)
    assert original_plan.read_bytes() == plan_bytes and start_path.read_bytes() == start_bytes
    original_report = json.loads((directory / 'report.json').read_bytes())
    original_run, = original_report['runs']
    job_outcomes = {job['id']: job['outcome'] for job in original_run['execution']['jobs']}
    run_directory = pathlib.Path(os.fsdecode(bytes.fromhex(original_run['run_directory_hex'])))
    assert run_directory == directory / ('workflow-' + original_run['run_id'])
    journal_id = hashlib.sha256((run_directory / 'attempt.json').read_bytes()).hexdigest()
    history = json.loads(call(fmt + '-recovered-native-journal', [
        binary, 'workflow', 'recover', run_directory, tenant, repository, '--journal-id', journal_id,
        '--limit', '128', '--page-bytes', '1048576', '--timeout-ms', '30000'
    ], native=True))
    assert history['next_after'] is None
    original_facts = {fact['job']: (batch, index, fact)
                      for batch in history['entries'] for index, fact in enumerate(batch['facts'])
                      if fact['status'] == 'completed'}
    page = canonical_checks('canonical-recovered-checks')
    by_job = {row['job']: row for row in page['checks']}
    assert len(page['checks']) == len(by_job) == len(job_outcomes) == 4
    assert set(by_job) == set(job_outcomes) == set(original_facts)
    original_check_ids = set()
    for index, job in enumerate(plan['jobs']):
        saved_terminal = json.loads((base / 'publication' / f'terminal-{plan["watch_id"]}-{index:03d}.json').read_bytes())
        row = by_job[job['job']]
        batch, fact_index, fact = original_facts[job['job']]
        assert job['directory'] == str(run_directory) and job['journal_id'] == journal_id and job['source_commit'] == tip
        assert job['batch_sha256'] == batch['batch_sha256'] and job['fact_index'] == fact_index
        assert job['run_id'] == batch['run_sha256'] and job['attempt_id'] == batch['attempt_sha256']
        assert job['evidence_sha256'] == fact['evidence_sha256'] and job['graph_root'] == batch['workflow_graph_sha256']
        assert row['id'] == saved_terminal['check_id'] and row['publisher'] == principal
        assert all(row[field] == job[field] for field in ['run_id', 'attempt_id', 'graph_root', 'evidence_sha256'])
        assert row['conclusion'] == {'succeeded': 'success', 'skipped': 'action_required', 'failed': 'failure'}[job_outcomes[row['job']]]
        original_check_ids.add(row['id'])
    assert len(original_check_ids) == 4 and original_check_ids.isdisjoint(checks)
    authority = call(fmt + '-post-crash-authority', [binary, 'at', store, tenant, repository, 'latest'], native=True)
    after_publication = snapshot(base / 'publication')
    settled_status, = publish_recovered('bound-status-after-recovery', 'status')
    assert settled_status['read_only'] and not settled_status['owner_present']
    assert settled_status['runs'] == published['runs']
    detail, = publish_recovered('bound-job-status-after-recovery', 'status', extra=selection)
    assert detail['selected_run']['object_format'] == fmt and detail['runs'] == published['runs']
    settled_jobs = detail['selected_run']['jobs']
    assert {job['check_id'] for job in settled_jobs} == original_check_ids
    for job, receipt in zip(settled_jobs, [resumed, *observations], strict=True):
        assert job['publication'] == 'committed' and job['decision_source'] == 'native_publication'
        assert job['planned_conclusion'] == receipt['conclusion'] and job['source_commit'] == tip
        assert all(job[field] == receipt[field] for field in ('job', 'request_sha256', 'tx_id', 'check_id', 'decision_sequence'))
    assert snapshot(base / 'publication') == after_publication
    repeated, = publish_recovered('repeat-recovered-publication')
    assert repeated['publications'] == 0
    assert sorted(repeated['runs'], key=lambda run: run['id']) == sorted(published['runs'], key=lambda run: run['id'])
    assert canonical_checks('repeat-preserves-canonical-checks') == page
    assert call(fmt + '-repeat-authority', [binary, 'at', store, tenant, repository, 'latest'], native=True) == authority
    assert snapshot(base / 'watch') == watcher_after and snapshot(base / 'runs') == retained
    assert snapshot(base / 'publication') == after_publication
    assert (supervisor_lock.stat().st_ino, watcher_lock.stat().st_ino) == original_locks
    assert not (base / 'publication/owner.lock').exists()
    blocked = call(fmt + '-retained-supervisor-fence', [
        'node', supervisor, 'once', '--config', config_path, '--trusted-local'
    ], expected=1)
    assert not blocked and snapshot(base / 'runs') == retained

    # The same supervisor code receives a native report after SIGTERM. The
    # native process saw the whole cancelled step end before it reported.
    control = base / 'containment'
    control.mkdir(mode=0o700)
    for name in ('watch', 'runs', 'publication', 'supervisor'):
        (control / name).mkdir(mode=0o700)
    selection = control / 'supervisor.json'
    selected_watch = dict(watch, state_directory=str(control / 'watch'), run_parent=str(control / 'runs'))
    selected_publisher = dict(publisher, watch=selected_watch, state_directory=str(control / 'publication'))
    selected = dict(config, state_directory=str(control / 'supervisor'),
                    lanes=[{'name': 'main', 'publisher': selected_publisher}])
    private_json(selection, selected)
    fences = [control / name / 'owner.lock' for name in ('watch', 'supervisor')]
    def containment_command(action):
        return ['node', supervisor, action, '--config', selection, '--trusted-local']
    def containment_status(action, expected):
        return json.loads(call(fmt + '-containment-' + action, containment_command(action), expected=expected))
    def script_with_step(command):
        return GOOD.replace("printf '%s' \"$MODE\"; test \"$MODE\" != never-fails", command, 1)
    def authority_head(label):
        return call(fmt + '-' + label, [binary, 'at', store, tenant, repository, 'latest'], native=True)
    def signalled_step(revision, signum):
        """One active step whose native dispatch receives the signal; returns the cycle and the step's own process."""
        global commands, operator_commands
        previous = tip
        pidfile = control / f'step-{revision}'
        import_revision(script_with_step(f'printf %s $$ > {shlex.quote(str(pidfile))}; exec sleep 45'), revision)
        opened = json.loads(call(f'{fmt}-open-containment-pr-{revision}', [
            binary, 'pr', 'open', store, tenant, repository, str(revision + 2), '--trusted-local', '--principal', principal,
            '--idempotency-key', f'{fmt}-containment-pr-{revision}', '--expected-version', '0', '--source-ref', 'refs/heads/main',
            '--target-ref', 'refs/heads/revision-3', '--expected-source', tip, '--expected-target', prior_tip,
            '--title', 'Interrupted workflow run', '--body', 'Original interrupted native execution', '--object-format', fmt
        ], native=True))
        assert opened['command_committed'] and previous != tip
        assert canonical_checks(f'before-signal-{revision}', str(revision + 2))['checks'] == []
        commands += 1
        operator_commands += 1
        out, err = control / f'signal-{revision}.out', control / f'signal-{revision}.err'
        with out.open('wb') as output, err.open('wb') as errors:
            with subprocess.Popen(list(map(str, containment_command('once'))), stdout=output, stderr=errors) as owner:
                wait_for(lambda: owner.poll() is not None or (pidfile.exists() and pidfile.read_text()))
                assert owner.poll() is None and pidfile.read_text()
                step = int(pidfile.read_text())
                step = step, process_identity(step)[1]
                pid, process_start = wait_for(lambda: active_dispatch(binary, store))
                fd = os.pidfd_open(pid)
                try:
                    children = pathlib.Path(f'/proc/{owner.pid}/task/{owner.pid}/children').read_text().split()
                    identity = process_identity(pid)
                    assert str(pid) in children and identity and identity[1] == process_start
                    signal.pidfd_send_signal(fd, signum)
                finally:
                    os.close(fd)
                assert owner.wait(timeout=15) == 1
        if err.read_bytes():
            sys.stderr.buffer.write(err.read_bytes())
        return json.loads(out.read_bytes()), step
    def still_runs(step):
        identity = process_identity(step[0])
        return identity is not None and identity[1] == step[1] and identity[0] not in (b'Z', b'X')

    import_revision(script_with_step('exec sleep 0.05'), 5)
    permitted = containment_status('once', 0)
    assert permitted['lanes'][0]['execution']['outcome'] == 'observed_succeeded'
    assert permitted['lanes'][0]['after']['committed'] == 4

    cycle, step = signalled_step(6, signal.SIGTERM)
    assert not still_runs(step), 'the native process reported before the cancelled step had ended'
    report_path, = [path for path in (control / 'runs').glob('dispatch-*/report.json')
                    if json.loads(path.read_bytes())['stop_reason'] is not None]
    report = json.loads(report_path.read_bytes())
    assert report['stop_reason'] == 'request_stopped' and not report['succeeded']
    run, = report['runs']
    first, *later = run['execution']['jobs']
    assert first['outcome'] == 'cancelled' and not run['workspaces_closed']
    cancelled, = first['steps']
    assert cancelled['outcome'] == 'cancelled' and cancelled['workspace_retained']
    assert len(later) == 3 and all(job['outcome'] == 'cancelled' and not job['steps'] for job in later)
    kept = report_path.parent / ('workflow-' + run['run_id'])
    assert list(kept.glob('job-*')), 'the workspace of a cancelled step is kept as evidence'
    seal = json.loads((report_path.parent / 'finalization.json').read_bytes())
    assert seal['node_closed'] and seal['report_sha256'] == hashlib.sha256(report_path.read_bytes()).hexdigest()
    lane = cycle['lanes'][0]
    assert cycle['failed'] and not cycle['containment_unknown'] and 'error' not in lane, cycle
    assert lane['execution']['outcome'] == 'observed_stopped'
    assert lane['after']['committed'] == 8 and not any(lock.exists() for lock in fences)
    page = canonical_checks('cancelled-run-is-not-green', '8')
    assert len(page['checks']) == 4 and all(check['conclusion'] == 'cancelled' for check in page['checks'])
    evidence = snapshot(kept)
    # Looking again runs and publishes nothing, and goes on calling this commit's result a failure.
    repeated_cycle = containment_status('once', 1)
    assert repeated_cycle['lanes'][0]['execution']['reason'] == 'commit_already_observed'
    assert repeated_cycle['failed'] and not repeated_cycle['containment_unknown'] and not repeated_cycle['pending']
    assert canonical_checks('cancelled-run-is-published-once', '8') == page
    # A later commit runs in a folder of its own and is not held back.
    import_revision(script_with_step('exec sleep 0.05'), 7)
    later_cycle = containment_status('once', 0)
    assert later_cycle['lanes'][0]['execution']['outcome'] == 'observed_succeeded'
    assert later_cycle['lanes'][0]['after']['committed'] == 12 and snapshot(kept) == evidence

    # A native process that is killed reports nothing, and its step goes on.
    # Then both owners keep their fences and nothing is run or published.
    cycle, step = signalled_step(8, signal.SIGKILL)
    try:
        assert still_runs(step), 'the fixture needs a step that outlives its native process'
        assert cycle['containment_unknown'] and cycle['lanes'][0]['error']['containment_unknown'], cycle
        assert cycle['lanes'][0]['error']['stage'] == 'execution'
        pending_page = canonical_checks('killed-run-has-no-checks', '10')
        pending_head = authority_head('after-killed-run')
        held = [lock.stat().st_ino for lock in fences]
        saved = snapshot(control)
        pending = containment_status('status', 2)
        assert pending['owner_present'] and pending['lanes'][0]['watcher']['owner_present']
        assert pending['lanes'][0]['watcher']['execution_unknown'] == 1
        unresolved = containment_status('reconcile', 2)
        assert unresolved['owner_present'] and unresolved['lanes'][0]['watcher']['execution_unknown'] == 1
        assert call(fmt + '-containment-fenced-restart', containment_command('once'), expected=1) == b''
        assert [lock.stat().st_ino for lock in fences] == held and snapshot(control) == saved
        assert canonical_checks('unproved-containment-published-no-checks', '10') == pending_page
        assert pending_page['checks'] == [] and authority_head('after-fenced-restart') == pending_head
    finally:
        if still_runs(step):
            os.kill(step[0], signal.SIGKILL)
    cases.append({'format': fmt, 'automatic_runs': 3, 'distinct_checks': len(checks), 'failed_matrix_published': True,
                  'drained_history_read_restarted_and_published_without_reexecution': True,
                  'drained_ref_lookup_restarted_and_published': True,
                  'read_only_observation_recovered': True,
                  'required_native_finalization_under_retained_owner': True,
                  'publication_backpressure': True, 'supervisor_sigkill_reconciled': True, 'source_and_binary_free': True,
                  'retained_owner_preserved': True, 'no_reexecution_or_republication_during_reconciliation': True,
                  'bound_resume_preserved_first_check_and_authority': True,
                  'bound_status_read_offline_pending_and_settled': True,
                  'stopped_run_settles_as_cancelled_and_later_commit_runs': True,
                  'unproved_containment_retains_supervisor_and_watcher': True,
                  'reconciled_checks_published_once': len(original_check_ids), 'repeat_publications': repeated['publications']})
(root / 'results.json').write_text(json.dumps({'top_level_commands': commands, 'direct_native_commands': native_commands,
    'operator_commands': operator_commands, 'cases': cases, 'native_peers_are_fixtures': False}, indent=2) + '\n')
