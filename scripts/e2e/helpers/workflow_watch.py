"""Real native latest-ref workflow polling and cancellation, no execution stand-in."""
from array import array
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import termios
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from workspace_tool_smoke import TENANT,REPOSITORY,PRINCIPAL,REF,write_object,tree,commit
fg,root=sys.argv[1],Path(sys.argv[2]).resolve()
root.mkdir(parents=True,exist_ok=True)
results=[]
sequence=0

def invoke(label,args,code=0):
    global sequence
    sequence+=1
    out,err=(root/f'{sequence:03d}-{label}.{s}' for s in ('out','err'))
    with out.open('wb') as stdout,err.open('wb') as stderr:
        done=subprocess.run([fg,*map(str,args)],stdout=stdout,stderr=stderr,timeout=40)
    text=err.read_bytes()
    if text:sys.stderr.buffer.write(text);sys.stderr.buffer.flush()
    assert done.returncode==code,(label,done.returncode,out.read_bytes(),text)
    return out.read_bytes()

def rows(path):
    return [json.loads(line)for line in Path(path).read_text().splitlines() if line.startswith('{')]

def wait_for(test,seconds=8):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if test():return
        time.sleep(.01)
    raise AssertionError('bounded wait expired')

def case(fmt,name,**extra):
    row={'format':fmt,'case':name,**extra};results.append(row);print(json.dumps(row),flush=True)

class Fixture:
    def __init__(self,fmt,label,tail='true',event='push'):
        self.fmt=fmt;self.home=root/f'{fmt}-{label}';self.home.mkdir()
        self.source=self.home/'source';self.node=self.home/'node';self.parent=self.home/'runs';self.parent.mkdir(mode=0o700)
        (self.source/'refs/heads').mkdir(parents=True);(self.source/'HEAD').write_text(f'ref: {REF}\n')
        (self.source/'config').write_text('[core]\nrepositoryformatversion=0\nbare=true\n' if fmt=='sha1' else '[core]\nrepositoryformatversion=1\nbare=true\n[extensions]\nobjectformat=sha256\n')
        self.effects=self.home/'effects';self.pids=self.home/'pids'
        workflow=f"name: native-watch\non: {event}\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf x >> '{self.effects}'; {tail.format(pids=self.pids)}\n"
        self.workflow_blob=write_object(self.source,fmt,'blob',workflow.encode())
        ci=write_object(self.source,fmt,'tree',tree([(b'100644',b'build.yml',self.workflow_blob)]))
        self.tree=write_object(self.source,fmt,'tree',tree([(b'40000',b'ci',ci)]))
        self.tip=None;self.revision=0;self.advance_files()
        self.scope=[self.node,TENANT,REPOSITORY]
        invoke('init',['init',*self.scope,fmt]);self.import_source()
    def advance_files(self):
        self.revision+=1;self.tip=write_object(self.source,self.fmt,'commit',commit(self.tree,self.tip,self.revision,b'next\n'))
        (self.source/REF).write_text(self.tip+'\n')
    def import_source(self):invoke('import',['import',*self.scope,PRINCIPAL,f'watch-import-{self.revision}-{len(list((self.source/"refs/heads").iterdir()))}',self.source])
    def advance(self):
        old=self.tip;self.advance_files()
        for path in (self.source/'refs/heads').iterdir():path.unlink()
        branch=f'future-{self.revision}'
        (self.source/'refs/heads'/branch).write_text(self.tip+'\n')
        (self.source/'HEAD').write_text(f'ref: refs/heads/{branch}\n')
        self.import_source()
        invoke('advance',['branch','update',*self.scope,'--trusted-local','--principal',PRINCIPAL,'--idempotency-key',f'advance-{self.revision}','--ref',REF,'--expected-tip',old,'--target',self.tip,'--object-format',self.fmt])
    def count(self):return self.effects.read_text()if self.effects.exists()else''
    def args(self,polls=1,interval=10):return ['workflow','watch',*self.scope,REF,'--trusted-local','--workflow','ci','--input','ci','--run-parent',self.parent,'--object-format',self.fmt,'--polls',polls,'--interval-ms',interval]
    def poll(self,code=0,polls=1):return [json.loads(l)for l in invoke('watch',self.args(polls),code).splitlines()]
    def started(self,mode,polls=1000,interval=30,*,args=None):
        out,err=self.home/f'{mode}.out',self.home/f'{mode}.err'
        command = self.args(polls,interval) if args is None else args
        with out.open('wb') as stdout, err.open('wb') as stderr:
            child = subprocess.Popen([fg, *map(str, command)], stdout=stdout, stderr=stderr)
        return child,out,err

def complete(child,out,err,expected):
    try:status=child.wait(timeout=8)
    finally:
        if child.poll()is None:child.kill();child.wait()
    diagnostic=err.read_bytes()
    if diagnostic:sys.stderr.buffer.write(diagnostic);sys.stderr.buffer.flush()
    assert status==expected,(status,out.read_bytes(),diagnostic)
    observed=rows(out);assert observed[-1]['type']=='workflow_watch_result' and observed[-1]['node_closed']
    return observed

def alive(pid):
    try:return Path(f'/proc/{pid}/stat').read_text().rsplit(') ',1)[1][0]not in 'ZX'
    except FileNotFoundError:return False

def stop_during_settled_output(fmt):
    # Keep the foreground CLI blocked while delivering the settled poll. The
    # workflow itself has already closed before the signal reaches the watch.
    f = Fixture(fmt, 'settled-output-stop', tail="printf '%08000d' 0")
    base_ref = 'refs/heads/base'
    base_tree = write_object(f.source, fmt, 'tree', b'')
    base = write_object(f.source, fmt, 'commit', commit(base_tree, None, 2, b'base\n'))
    (f.source / REF).unlink()
    (f.source / base_ref).write_text(base + '\n')
    (f.source / 'HEAD').write_text(f'ref: {base_ref}\n')
    invoke('import-base', ['import', *f.scope, PRINCIPAL, 'settled-output-base', f.source])
    credentials = invoke('read-incarnation', ['serve-http', *f.scope, '127.0.0.1:0', '--trusted-local',
                                               '--print-credentials-header']).decode().split()
    assert credentials[:3] == ['frankengit-http-credentials-v1', TENANT, REPOSITORY] and len(credentials) == 4
    invoke('open-pr', ['pr', 'open', *f.scope, '7', '--trusted-local', '--principal', PRINCIPAL,
                       '--idempotency-key', 'settled-output-pr', '--expected-version', '0', '--source-ref', REF,
                       '--target-ref', base_ref, '--expected-source', f.tip, '--expected-target', base,
                       '--title', 'Settled output stop', '--body', 'Check publication restart', '--object-format', fmt])

    def checks(label):
        result = invoke(label, ['pr', 'checks', *f.scope, '7', '--trusted-local', '--object-format', fmt])
        return json.loads(result)['checks']

    assert checks('before-settled-stop') == []
    watch = [*f.args(), '--publish-checks', '--principal-id', PRINCIPAL, '--expected-incarnation', credentials[-1]]
    out, err = f.home / 'settled-stop.out', f.home / 'settled-stop.err'
    with err.open('wb') as stderr:
        child = subprocess.Popen([fg, *map(str, watch)], stdout=subprocess.PIPE, stderr=stderr, pipesize=4096)
    try:
        def delivering_poll():
            available = array('i', [0])
            fcntl.ioctl(child.stdout.fileno(), termios.FIONREAD, available, True)
            assert child.poll() is None, err.read_bytes()
            return available[0] > 0 and any(f.parent.glob('watch-*/event-*/settled'))

        wait_for(delivering_poll, seconds=15)
        child.send_signal(signal.SIGTERM)
        time.sleep(.2)  # Keep stdout full while the owned signal observer runs.
        assert child.poll() is None
        output, _ = child.communicate(timeout=15)
        out.write_bytes(output)
        assert child.returncode == 1, (child.returncode, err.read_bytes())
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stdout.close()
    if diagnostic := err.read_bytes():
        sys.stderr.buffer.write(diagnostic)
        sys.stderr.buffer.flush()
    observations = rows(out)
    poll = next(row['poll'] for row in observations if row['type'] == 'workflow_watch_poll')
    terminal = observations[-1]
    assert poll['execution_settled'] and poll['dispatch']['succeeded'] and f.count() == 'x'
    assert terminal['node_closed'] and terminal['request_stopped'] and not terminal['non_green']
    assert not terminal['requires_reconciliation'], terminal
    assert terminal['committed_check_decisions'] == 0 and checks('before-settled-restart') == []

    restarted = [json.loads(line) for line in invoke('restart-settled-stop', watch).splitlines()]
    assert restarted[-1]['dispatched'] == 0 and restarted[-1]['committed_check_decisions'] == 1
    retained = checks('after-settled-restart')
    assert len(retained) == 1 and retained[0]['conclusion'] == 'success' and f.count() == 'x'
    repeated = json.loads(invoke('repeat-settled-stop', watch).splitlines()[-1])
    assert repeated['dispatched'] == repeated['committed_check_decisions'] == 0
    assert checks('after-settled-repeat') == retained and f.count() == 'x'
    f.advance()
    successor = [json.loads(line) for line in invoke('successor-after-settled-stop', watch).splitlines()]
    assert successor[-1]['dispatched'] == successor[-1]['committed_check_decisions'] == 1
    selected = next(row['poll'] for row in successor if row['type'] == 'workflow_watch_poll')
    assert selected['dispatch']['runs'][0]['source_commit'] == f.tip and f.count() == 'xx'
    case(fmt, 'settled-output-stop-recovers-one-check-and-resumes', event=poll['event']['event_id'],
         check=retained[0]['id'], successor=f.tip)
def advance_invalid_definition(f, symlink=False):
    bad_path = b'ci/z-invalid.yml'
    if symlink:
        mode, payload = b'120000', b'build.yml'
    else:
        mode = b'100644'
        payload = (b'name: invalid\non: push\njobs:\n  check:\n    runs-on: fgit-trusted-local\n'
                   b'    steps:\n      - uses: external/action@v1\n')
    bad_blob = write_object(f.source, f.fmt, 'blob', payload)
    bad_entries = tree([(b'100644', b'build.yml', f.workflow_blob),
                        (mode, b'z-invalid.yml', bad_blob)])
    bad_ci = write_object(f.source, f.fmt, 'tree', bad_entries)
    f.tree = write_object(f.source, f.fmt, 'tree', tree([(b'40000', b'ci', bad_ci)]))
    f.advance()
    return bad_path, bad_blob

def definition_refusal(fmt, ordered, symlink=False):
    profile = 'ordered' if ordered else 'latest'
    definition = 'symlink' if symlink else 'definition'
    f = Fixture(fmt, f'{profile}-{definition}-refusal')
    watch = f.args()
    if ordered:
        watch.append('--ordered-branch-updates')

    def poll(label, code=0):
        return [json.loads(line) for line in invoke(label, watch, code).splitlines()]

    def poll_observation(rows):
        return next(row['poll'] for row in rows if row['type'] == 'workflow_watch_poll')

    first = poll_observation(poll('valid-anchor'))
    watch.extend(['--publish-checks', '--principal-id', PRINCIPAL,
                  '--expected-incarnation', first['event']['repository_incarnation']])
    assert poll('publish-anchor')[-1]['committed_check_decisions'] == 1
    assert f.count() == 'x'
    good_tree = f.tree
    bad_path, bad_blob = advance_invalid_definition(f, symlink=symlink)
    rejected = f.tip
    if ordered:
        f.tree = good_tree
        f.advance()

    listing = ['pr', 'list', *f.scope, '--trusted-local', '--object-format', fmt]
    authority = invoke('authority-before-refusal', listing)
    observations = poll('reject-invalid-definition', 1)
    rejected_poll = poll_observation(observations)
    summary = observations[-1]
    dispatch = rejected_poll['dispatch']
    assert rejected_poll['event']['commit'] == rejected
    assert rejected_poll['execution_settled']
    assert dispatch['stop_reason'] == 'definition_refused'
    assert dispatch['executed_count'] == 0 and not dispatch['succeeded']
    assert dispatch['plan']['workflows'] == []
    refusal = dispatch['plan']['definition_refusal']
    expected_code = 'workflow_definition_symlink' if symlink else 'workflow_compile_refused'
    assert refusal['code'] == expected_code, refusal
    assert bytes.fromhex(refusal['path_hex']) == bad_path and refusal['blob'] == bad_blob
    assert bytes.fromhex(refusal['diagnostic_hex'])
    assert not summary['requires_reconciliation'] and summary['non_green']
    assert summary['committed_check_decisions'] == 0
    assert invoke('authority-after-refusal', listing) == authority and f.count() == 'x'
    case(fmt, f'{profile}-{definition}-refuses-before-any-job', rejected=rejected)

    event_dir = Path(os.fsdecode(bytes.fromhex(rejected_poll['event']['custody_directory_hex'])))
    dispatch_dir = Path(os.fsdecode(bytes.fromhex(dispatch['plan']['run_directory_hex'])))
    marker = event_dir / 'settled'
    plan = dispatch_dir / 'dispatch.json'
    original = plan.read_bytes()
    marker.unlink()
    plan.write_bytes(original + b' ')
    poll('reject-changed-refusal-plan', 2)
    assert not marker.exists() and f.count() == 'x'
    assert invoke('changed-plan-authority', listing) == authority
    plan.write_bytes(original)
    if not ordered:
        again = poll('recover-refusal-acknowledgement')
        assert poll_observation(again)['state'] == 'previously_settled' and marker.exists()
        assert again[-1]['committed_check_decisions'] == 0 and f.count() == 'x'
        f.tree = good_tree
        f.advance()
    repaired = poll('run-repaired-successor')
    assert poll_observation(repaired)['event']['commit'] == f.tip and marker.exists()
    assert repaired[-1]['committed_check_decisions'] == 1 and f.count() == 'xx'
    assert poll('suppress-repaired-repeat')[-1]['committed_check_decisions'] == 0
    assert f.count() == 'xx'
    repair_case = ('refusal-ack-recovery-and-successor' if not symlink
                   else 'symlink-refusal-ack-recovery-and-successor')
    case(fmt, f'{profile}-{repair_case}', repaired=f.tip)

def oversized_preflight(fmt, ordered):
    profile = 'ordered' if ordered else 'latest'
    f = Fixture(fmt, f'{profile}-oversized-preflight')
    watch = f.args() + (['--ordered-branch-updates'] if ordered else [])

    def poll(label, code=0):
        return [json.loads(line) for line in invoke(label, watch, code).splitlines()]

    anchor = poll('preflight-anchor')[0]['poll']
    watch.extend(['--publish-checks', '--principal-id', PRINCIPAL,
                  '--expected-incarnation', anchor['event']['repository_incarnation']])
    assert poll('publish-preflight-anchor')[-1]['committed_check_decisions'] == 1
    custody = Path(os.fsdecode(bytes.fromhex(anchor['event']['custody_directory_hex']))).parent
    before = set(custody.iterdir())

    idle_yaml = (b'name: idle\non: workflow_dispatch\njobs:\n  idle:\n'
                 b'    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n')
    idle_blob = write_object(f.source, fmt, 'blob', idle_yaml)
    files = [(b'100644', b'build.yml', f.workflow_blob)]
    files.extend((b'100644', f'idle-{index:02}.yml'.encode(), idle_blob) for index in range(32))

    def workflow_tree(entries):
        ci = write_object(f.source, fmt, 'tree', tree(entries))
        return write_object(f.source, fmt, 'tree', tree([(b'40000', b'ci', ci)]))

    f.tree = workflow_tree(files)
    f.advance()
    rejected = f.tip
    refs = ['refs', *f.scope, '--trusted-local', '--object-format', fmt]
    if not ordered:
        refused = poll('oversized-workflow-directory', 2)[-1]
        assert 'dispatch exceeds 32 workflow definitions' in refused['operation_error']
        assert not refused['requires_reconciliation'] and set(custody.iterdir()) == before
        assert refused['committed_check_decisions'] == 0 and f.count() == 'x'
        token = json.loads(invoke('oversized-explicit-basis', refs))['snapshot_token']
        direct_before = set(f.parent.iterdir())
        invoke('refuse-oversized-explicit-dispatch', [
            'workflow', 'dispatch', *f.scope, REF, '--trusted-local', '--event', 'push',
            '--workflow', 'ci', '--input', 'ci', '--run-parent', f.parent, '--run-id', '41' * 16,
            '--expected-head', token, '--expected-commit', rejected, '--object-format', fmt,
        ], 2)
        assert set(f.parent.iterdir()) == direct_before and f.count() == 'x'

    f.tree = workflow_tree(files[:-1])
    f.advance()
    if ordered:
        basis = invoke('oversized-ordered-basis', refs)
        observations = poll('settle-ordered-definition-limit', 1)
        refused = next(row['poll'] for row in observations if row['type'] == 'workflow_watch_poll')
        dispatch = refused['dispatch']
        assert refused['event']['commit'] == rejected and refused['execution_settled']
        assert refused['event']['profile'] == 'ordered-canonical-branch-update-v1'
        assert dispatch['stop_reason'] == 'workflow_definition_limit'
        assert dispatch['matched_count'] == dispatch['executed_count'] == 0
        assert not dispatch['succeeded'] and dispatch['plan']['workflows'] == []
        assert dispatch['plan']['dispatch_refusal'] == {
            'code': 'workflow_definition_limit', 'observed': 33, 'maximum': 32,
        }
        assert observations[-1]['non_green'] and not observations[-1]['requires_reconciliation']
        assert observations[-1]['committed_check_decisions'] == 0 and f.count() == 'x'
        assert invoke('oversized-ordered-authority', refs) == basis

        event_dir = Path(os.fsdecode(bytes.fromhex(refused['event']['custody_directory_hex'])))
        assert set(custody.iterdir()) == before | {event_dir}
        marker = event_dir / 'settled'
        dispatch_dir = Path(os.fsdecode(bytes.fromhex(dispatch['plan']['run_directory_hex'])))
        plan = dispatch_dir / 'dispatch.json'
        original = plan.read_bytes()
        changed = json.loads(original)
        marker.unlink()
        for observed in (32, 34):
            changed['dispatch_refusal']['observed'] = observed
            plan.write_text(json.dumps(changed))
            refused_recovery = poll(f'refuse-edited-definition-count-{observed}', 2)[-1]
            assert refused_recovery['requires_reconciliation'] and not marker.exists()
            assert f.count() == 'x' and invoke('oversized-tamper-authority', refs) == basis
        plan.write_bytes(original)
        extra_child = dispatch_dir / f'workflow-{"a" * 32}'
        extra_child.mkdir(mode=0o700)
        unknown_execution = poll('refuse-unexpected-definition-limit-child', 2)[-1]
        assert unknown_execution['requires_reconciliation'] and not marker.exists()
        assert f.count() == 'x' and invoke('oversized-extra-child-authority', refs) == basis
        extra_child.rmdir()

    next_rows = poll('after-oversized-workflow-directory')
    successor = next(row['poll'] for row in next_rows if row['type'] == 'workflow_watch_poll')
    assert successor['event']['commit'] == f.tip and successor['execution_settled']
    assert successor['dispatch']['matched_count'] == 1
    assert len(successor['dispatch']['plan']['workflows']) == 32
    assert next_rows[-1]['committed_check_decisions'] == 1 and f.count() == 'xx'
    if ordered:
        assert marker.read_text() == refused['event']['event_id'] and plan.read_bytes() == original
    assert poll('suppress-oversized-successor-repeat')[-1]['committed_check_decisions'] == 0
    assert f.count() == 'xx'
    case(fmt, f'{profile}-oversized-preflight-preserves-custody', rejected=rejected, successor=f.tip)

def interrupted_tag(fmt, *, cancel):
    label = 'tag-cancelled' if cancel else 'tag-interrupted'
    f = Fixture(fmt, label, tail="sleep 30 & echo $! > '{pids}'; wait")
    ref = 'refs/tags/v1'
    options = [*f.scope, '--trusted-local', '--object-format', fmt, '--ref', ref]
    mutation = [*options, '--principal', PRINCIPAL]
    watch = f.args()
    watch[watch.index(REF)] = ref
    if not cancel:
        watch.extend(['--workflow-step-timeout-secs', '1'])

    def annotate(version):
        message = f.home / f'annotation-{version}'
        message.write_text(f'Release annotation {version}\n')
        receipt = json.loads(invoke('annotate', [
            'tag', 'annotate', *mutation, '--idempotency-key', f'annotate-{version}',
            '--target', f.tip, '--target-kind', 'commit', '--timestamp', str(version),
            '--tagger', 'Release <release@example.invalid>', '--message-file', message,
        ]))
        assert receipt['command_committed'] and receipt['node_closed']
        tag = json.loads(invoke('read-tag', ['tag', 'show', *options]))
        assert tag['peeled'] == f.tip and tag['tip'] != f.tip
        return tag['tip']

    def poll(label, *, stop=False):
        if stop:
            child, out, err = f.started(label, args=watch)
            pid = None
            try:
                wait_for(lambda: f.pids.exists() and f.pids.read_text().strip().isdigit())
                pid = int(f.pids.read_text())
                assert alive(pid) and f.count() == 'x'
                child.send_signal(signal.SIGTERM)
                observed = complete(child, out, err, 1)
                assert observed[-1]['request_stopped']
                wait_for(lambda: not alive(pid), seconds=1)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                if pid and alive(pid):
                    os.kill(pid, signal.SIGKILL)
        else:
            observed = [json.loads(line) for line in invoke(label, watch, 1).splitlines()]
        summary = observed[-1]
        assert summary['non_green'] and not summary['requires_reconciliation'] and summary['node_closed'], summary
        assert summary['committed_check_decisions'] == 0 and summary['dispatched'] == 1
        result, = [row['poll'] for row in observed if row['type'] == 'workflow_watch_poll']
        assert result['state'] == 'dispatched' and result['execution_settled']
        return result

    first = annotate(1)
    stopped = poll('cancel-tag' if cancel else 'time-out-tag', stop=cancel)
    assert f.count() == 'x' and stopped['dispatch']['stop_reason'] == (
        'request_stopped' if cancel else 'workflow_timed_out')
    assert stopped['event']['tag_tip'] == first
    run, = stopped['dispatch']['runs']
    assert run['source_tag_tip'] == first and run['executed_commit'] == f.tip
    assert not run['workspaces_closed'] and not run['succeeded']
    step, = run['execution']['jobs'][0]['steps']
    assert step['outcome'] == ('cancelled' if cancel else 'timed_out') and step['workspace_retained'], step
    assert not alive(int(f.pids.read_text()))
    custody = Path(os.fsdecode(bytes.fromhex(stopped['event']['custody_directory_hex'])))
    for entry in ('event.json', 'settled', 'check-sources'):
        assert (custody / entry).is_file()
    kept = Path(os.fsdecode(bytes.fromhex(run['run_directory_hex'])))
    retained = {path: path.stat().st_mtime_ns for path in kept.rglob('*')}
    assert any(path.name.startswith('job-') for path in retained)
    deleted = json.loads(invoke('delete-tag', ['tag', 'delete', *mutation, '--expected-tip', first,
                                               '--idempotency-key', 'delete-first']))
    assert deleted['command_committed'] and deleted['node_closed']
    next_tip = annotate(2)
    assert first != next_tip
    # The interrupted run is settled and is never repeated. The new annotation
    # runs in a folder of its own beside the retained one.
    if cancel:
        watch.extend(['--workflow-step-timeout-secs', '1'])
    again = poll('run-reannotated-tag')
    assert again['event']['tag_tip'] == next_tip and f.count() == 'xx', again
    successor, = again['dispatch']['runs']
    assert successor['source_tag_tip'] == next_tip and successor['run_id'] != run['run_id']
    assert {path: path.stat().st_mtime_ns for path in kept.rglob('*')} == retained
    name = 'cancelled-tag-settles-before-new-annotation' if cancel else 'timed-out-tag-settles-before-new-annotation'
    case(fmt, name, original=first, successor=next_tip,
         peeled=f.tip, effects=2, step=step['outcome'])


def tag_definition_refusal(fmt):
    f = Fixture(fmt, 'tag-definition-refusal')
    ref = 'refs/tags/v1'
    tag_options = ['--trusted-local', '--object-format', fmt, '--ref', ref]
    read = ['tag', 'show', *f.scope, *tag_options]
    mutation = [*f.scope, *tag_options, '--principal', PRINCIPAL]
    watch = f.args()
    watch[watch.index(REF)] = ref
    message = f.home / 'annotation'
    message.write_bytes(b'Release v1\n')

    def annotate(label):
        receipt = json.loads(invoke(label, [
            'tag', 'annotate', *mutation, '--idempotency-key', label,
            '--target', f.tip, '--target-kind', 'commit',
            '--tagger', 'Release <release@example.invalid>', '--timestamp', str(f.revision),
            '--message-file', message,
        ]))
        assert receipt['command_committed'] and receipt['node_closed'], receipt

    def poll(label, code=0):
        observations = [json.loads(line) for line in invoke(label, watch, code).splitlines()]
        summary = observations[-1]
        assert summary['node_closed'] and summary['committed_check_decisions'] == 0, summary
        return next((row['poll'] for row in observations if row['type'] == 'workflow_watch_poll'),
                    None), summary

    good_tree = f.tree
    bad_path, bad_blob = advance_invalid_definition(f)
    annotate('annotate-invalid-release')
    original_tag = invoke('read-invalid-release', read)
    tag = json.loads(original_tag)
    raw = tag['tip']
    assert tag['peeled'] == f.tip and raw != f.tip, tag

    refused, summary = poll('reject-invalid-tag-definition', 1)
    assert refused['execution_settled'] and refused['event']['tag_tip'] == raw, refused
    assert refused['event']['commit'] == f.tip and summary['non_green'], summary
    assert not summary['requires_reconciliation'] and f.count() == ''
    dispatch = refused['dispatch']
    assert dispatch['stop_reason'] == 'definition_refused' and dispatch['executed_count'] == 0
    plan = dispatch['plan']
    assert plan['workflows'] == [] and plan['source_tag_tip'] == raw
    refusal = plan['definition_refusal']
    assert refusal['code'] == 'workflow_compile_refused', refusal
    assert bytes.fromhex(refusal['path_hex']) == bad_path and refusal['blob'] == bad_blob
    assert invoke('unchanged-invalid-tag', read) == original_tag
    case(fmt, 'tag-definition-refuses-before-any-job', raw=raw, peeled=f.tip)

    event = Path(os.fsdecode(bytes.fromhex(refused['event']['custody_directory_hex'])))
    dispatch_dir = Path(os.fsdecode(bytes.fromhex(plan['run_directory_hex'])))
    marker = event / 'settled'
    ack = marker.read_bytes()
    marker.unlink()
    handoff = (event / 'check-sources').read_bytes()
    for path, field in [(event / 'event.json', 'tag_tip'),
                        (dispatch_dir / 'dispatch.json', 'source_tag_tip')]:
        original = path.read_bytes()
        old = f'"{field}":"{raw}"'.encode()
        assert original.count(old) == 1
        path.write_bytes(original.replace(old, f'"{field}":"{f.tip}"'.encode()))
        poll('reject-peeled-in-place-of-tag-tip', 2)
        assert not marker.exists() and f.count() == ''
        path.write_bytes(original)
    child = dispatch_dir / ('workflow-' + 'f' * 32)
    child.mkdir(mode=0o700)
    poll('reject-unrecorded-tag-child', 2)
    assert not marker.exists() and f.count() == ''
    child.rmdir()
    recovered, summary = poll('recover-tag-refusal-acknowledgement')
    assert recovered['state'] == 'previously_settled' and not summary['requires_reconciliation']
    assert marker.read_bytes() == ack and (event / 'check-sources').read_bytes() == handoff
    assert invoke('unchanged-after-tag-recovery', read) == original_tag and f.count() == ''
    case(fmt, 'tag-refusal-acknowledgement-recovers-without-execution', raw=raw)

    f.tree = good_tree
    f.advance()
    invoke('delete-invalid-tag', ['tag', 'delete', *mutation, '--idempotency-key',
                                  'delete-invalid-tag', '--expected-tip', raw])
    annotate('annotate-corrected-release')
    corrected_tag = invoke('read-corrected-release', read)
    tag = json.loads(corrected_tag)
    assert tag['tip'] != raw and tag['peeled'] == f.tip
    allowed, _ = poll('run-corrected-release')
    assert allowed['execution_settled'] and allowed['event']['tag_tip'] == tag['tip']
    run, = allowed['dispatch']['runs']
    assert run['executed_commit'] == f.tip and run['source_tag_tip'] == tag['tip']
    assert run['succeeded'] and run['workspaces_closed'] and f.count() == 'x'
    repeated, _ = poll('suppress-corrected-tag-replay')
    assert repeated['state'] == 'previously_settled' and f.count() == 'x'
    assert invoke('unchanged-after-release', read) == corrected_tag
    case(fmt, 'corrected-release-runs-once', raw=tag['tip'], peeled=f.tip)

def failed_report(fmt, level):
    # Block a real job until the fixture occupies one report's name.
    # The execution journal and handoff remain writable.
    f = Fixture(fmt, f'{level}-report-failure',
                tail="printf ready > '{pids}'; while [ ! -f '{pids}.release' ]; do sleep .02; done")
    release = f.pids.with_suffix('.release')
    watcher, out, err = f.started('report-collision', polls=1)
    occupied = b'occupied batch report fixture\n'
    try:
        wait_for(lambda: f.pids.exists() and f.pids.read_bytes() == b'ready')
        assert watcher.poll() is None and f.count() == 'x'
        event, = f.parent.glob('watch-*/event-*')
        batch, = event.glob('dispatch-*')
        child, = batch.glob('workflow-*')
        assert (batch / 'dispatch.json').exists()
        blocked_report = (child if level == 'child' else batch) / 'report.json'
        with blocked_report.open('xb') as output:
            output.write(occupied)
        release.touch()
        failure = complete(watcher, out, err, 2)[-1]
    finally:
        release.touch()
        if watcher.poll() is None:
            watcher.terminate()
            watcher.wait(timeout=12)
    assert 'report durability failed' in failure['operation_error']
    assert blocked_report.read_bytes() == occupied
    handoff = event / 'check-sources'
    settled = event / 'settled'
    assert handoff.is_file() and settled.is_file(), 'closed run lost its original handoff'
    if level == 'child':
        execution, = json.loads((batch / 'report.json').read_bytes())['runs']
    else:
        execution = json.loads((child / 'report.json').read_bytes())
    assert execution['workspaces_closed'] and execution['executed_commit'] == f.tip
    case(fmt, f'late-{level}-report-failure-preserves-closed-execution', commit=f.tip)

    metadata = json.loads((event / 'event.json').read_bytes())
    original = f.tip
    auto = f.args() + ['--publish-checks', '--principal-id', PRINCIPAL,
                       '--expected-incarnation', metadata['repository_incarnation']]
    settled.unlink()
    captured = [json.loads(line) for line in invoke('recover-with-occupied-report', auto).splitlines()]
    decisions = [row for row in captured if row['type'] == 'workflow_check_set_decision']
    checks = [check for row in captured if row['type'] == 'workflow_check_set' for check in row['checks']]
    assert len(decisions) == len(checks) == 1
    assert decisions[0]['command_committed'] and checks[0]['source_commit'] == original
    assert checks[0]['conclusion'] == 'success' and settled.is_file()
    assert f.count() == 'x' and blocked_report.read_bytes() == occupied
    repeated = [json.loads(line) for line in invoke('repeat-after-report-failure', auto).splitlines()]
    assert repeated[-1]['committed_check_decisions'] == 0 and f.count() == 'x'
    case(fmt, 'recover-original-check-without-replaying-jobs-or-writing-report',
         blocked_report=level, commit=original)

    f.advance()
    successor = [json.loads(line) for line in invoke('run-after-report-failure', auto).splitlines()]
    poll = next(row['poll'] for row in successor if row['type'] == 'workflow_watch_poll')
    assert poll['event']['commit'] == f.tip and poll['execution_settled']
    assert successor[-1]['committed_check_decisions'] == 1 and f.count() == 'xx'
    directory = Path(os.fsdecode(bytes.fromhex(poll['dispatch']['plan']['run_directory_hex'])))
    assert json.loads((directory / 'report.json').read_bytes()) == poll['dispatch']
    case(fmt, 'report-failure-does-not-block-next-commit', blocked_report=level, commit=f.tip)

for fmt in ('sha1','sha256'):
    f=Fixture(fmt,'ordinary')
    first=f.poll(polls=2);assert [x['poll']['state']for x in first[:-1]]==['dispatched','previously_settled'] and f.count()=='x'
    assert first[-1]['polls']==2 and first[-1]['dispatched']==1
    f.poll();assert f.count()=='x';case(fmt,'restart-deduplication',effects=1)
    invoke('unrelated',['branch','create',*f.scope,'--trusted-local','--principal',PRINCIPAL,'--idempotency-key','unrelated','--ref','refs/heads/other','--target',f.tip,'--object-format',fmt])
    assert f.poll()[0]['poll']['state']=='previously_settled'and f.count()=='x';case(fmt,'unrelated-update-not-reexecuted')
    f.advance();again=f.poll(polls=2);assert again[0]['poll']['state']=='dispatched'and f.count()=='xx'
    assert again[0]['poll']['event']['event_id']!=first[0]['poll']['event']['event_id'];case(fmt,'new-ref-change',effects=2)
    child,out,err=f.started('observes-live-update')
    try:
        wait_for(lambda:bool(rows(out)))
        f.advance();wait_for(lambda:f.count()=='xxx')
        wait_for(lambda:any(x.get('poll',{}).get('state')=='dispatched'for x in rows(out)))
        child.send_signal(signal.SIGTERM)
        observed=complete(child,out,err,1);assert observed[-1]['request_stopped']
    finally:
        if child.poll()is None:child.kill();child.wait()
    assert f.count()=='xxx';case(fmt,'running-watch-observes-next-change',effects=3)
    child,out,err=f.started('idle-int',interval=60000)
    try:
        wait_for(lambda:bool(rows(out)));child.send_signal(signal.SIGINT)
        observed=complete(child,out,err,1);assert observed[-1]['request_stopped']and observed[-1]['dispatched']==0
    finally:
        if child.poll()is None:child.kill();child.wait()
    case(fmt,'idle-signal-drain')
    started=time.monotonic();bounded=[json.loads(l)for l in invoke('global-timeout',['--timeout-secs','2',*f.args(10,60000)],1).splitlines()]
    assert bounded[-1]['request_stopped']and bounded[-1]['polls']==1 and time.monotonic()-started<5;case(fmt,'whole-command-idle-budget')
    bad=Fixture(fmt,'failure',tail='exit 7');failed=bad.poll(code=1);assert failed[-1]['non_green']and not failed[-1]['requires_reconciliation']
    assert bad.poll()[0]['poll']['state']=='previously_settled'and bad.count()=='x';case(fmt,'ordinary-failure-settles-without-retry')
    skipped=Fixture(fmt,'unmatched',event='workflow_dispatch');no=skipped.poll();assert no[0]['poll']['dispatch']['matched_count']==0 and skipped.count()=='';case(fmt,'zero-matching-definitions-not-a-check')
    interrupted=Fixture(fmt,'active',tail="sleep 30 & echo $! > '{pids}'; wait")
    child,out,err=interrupted.started('active-term');pid=None
    try:
        wait_for(lambda:interrupted.pids.exists()and bool(interrupted.pids.read_text().strip()))
        pid=int(interrupted.pids.read_text());assert alive(pid)
        child.send_signal(signal.SIGTERM);time.sleep(.02)
        if child.poll()is None:child.send_signal(signal.SIGTERM)
        observed=complete(child,out,err,1);wait_for(lambda:not alive(pid),seconds=1)
        assert observed[-1]['non_green']and not observed[-1]['requires_reconciliation']and interrupted.count()=='x'
    finally:
        if child.poll()is None:child.kill();child.wait()
        if pid and alive(pid):os.kill(pid,signal.SIGKILL)
    assert interrupted.poll()[0]['poll']['state']=='previously_settled'and interrupted.count()=='x';case(fmt,'active-drain-settles-without-retry')
    interrupted.advance();limited=[*interrupted.args(),'--workflow-step-timeout-secs','1'];later=[json.loads(l)for l in invoke('after-active-drain',limited,1).splitlines()]
    assert later[0]['poll']['dispatch']['stop_reason']=='workflow_timed_out'and later[0]['poll']['execution_settled']and interrupted.count()=='xx';case(fmt,'active-drain-does-not-hold-back-later-events')
    old=f.count();invalid=f.args();invalid.extend(['--event','push']);invoke('reject-caller-event',invalid,2);assert f.count()==old;case(fmt,'caller-event-refused')
    definition_refusal(fmt, ordered=False)
    definition_refusal(fmt, ordered=True)
    definition_refusal(fmt, ordered=False, symlink=True)
    definition_refusal(fmt, ordered=True, symlink=True)
    oversized_preflight(fmt, ordered=False)
    oversized_preflight(fmt, ordered=True)
    tag_definition_refusal(fmt)
    interrupted_tag(fmt, cancel=False)
    interrupted_tag(fmt, cancel=True)
    failed_report(fmt, 'batch')
    failed_report(fmt, 'child')
    stop_during_settled_output(fmt)
(root/'results.json').write_text(json.dumps(results,indent=2))
