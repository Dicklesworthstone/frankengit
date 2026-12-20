// Real files, HTTP and CLI processes. Stored plans/native replies are explicit
// contract fixtures, not Rust evidence verification, admission or CAS proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once as eventOnce } from 'node:events';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm, lstat, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { Writable } from 'node:stream';
import { once as execute } from '../../scripts/operator/workflow_watch.mjs';
import { configuration, recover, status, once } from '../../scripts/operator/workflow_check_publish.mjs';
import { encode, sha256, jobKey } from '../../scripts/operator/workflow_check_protocol.mjs';
import { recoveryScope, recoveryRecord, recoveredTerminal } from '../../scripts/operator/workflow_check_outcome.mjs';
import { main } from '../../scripts/fg_workflow_checks.mjs';
const LINUX_WORKFLOW = { skip: process.platform !== 'linux' && 'requires explicit trusted-local Linux workflow profile' };

const token = 'a'.repeat(64), hex = text => Buffer.from(text).toString('hex');
const cli = new URL('../../scripts/fg_workflow_checks.mjs', import.meta.url).pathname;
const supervisorCli = new URL('../../scripts/fg_workflow_supervisor.mjs', import.meta.url).pathname;
const save = (path, value) => writeFile(path, encode(value), { mode: 0o600 });
const json = async path => JSON.parse(await readFile(path, 'utf8'));
async function fixture(t, format = 'sha1', count = 1) {
  const root = await mkdtemp(join(tmpdir(), 'fg-outcome-job-')); t.after(() => rm(root, { recursive: true, force: true }));
  for (const name of ['store', 'watch', 'runs', 'publication', 'credentials']) await mkdir(join(root, name), { mode: 0o700 });
  const fg = join(root, 'fg');
  await writeFile(fg, `#!${process.execPath}\nthrow new Error('No native execution is permitted by this recovery fixture');\n`, { mode: 0o700 });
  const config = configuration({ schema: 'frankengit-workflow-check-publisher-v1', principal_id: '5'.repeat(32), state_directory: join(root, 'publication'),
    watch: { schema: 'frankengit-workflow-watch-v1', fg, storage_root: join(root, 'store'), tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32),
      repository_incarnation: '3'.repeat(32), object_format: format, ref_hex: hex('refs/heads/main'), workflow_directory_hex: hex('.github/workflows'),
      input_prefixes_hex: [hex('.github')], event: 'push', state_directory: join(root, 'watch'), run_parent: join(root, 'runs'), max_runs: 16,
      trust: 'selected-branch-host-execution' } });
  const id = sha256(Buffer.from('original-watched-commit')), binding = sha256(encode(config));
  const jobs = Array.from({ length: count }, (_, index) => {
    const job = { directory: join(config.watch.run_parent, `dispatch-${id.slice(0, 32)}`, `workflow-${String(index + 1).padStart(32, '0')}`),
      journal_id: '6'.repeat(64), minimum_pin: `1024:${'7'.repeat(64)}`, batch_sha256: sha256(Buffer.from(`batch-${index}`)), fact_index: index,
      job: `job-${index}`, source_commit: 'b'.repeat(format === 'sha1' ? 40 : 64), run_id: '8'.repeat(64), attempt_id: '9'.repeat(64),
      graph_root: 'c'.repeat(64), evidence_sha256: sha256(Buffer.from(`evidence-${index}`)), conclusion: 'action_required' };
    job.key = jobKey(binding, id, job); return job;
  });
  const plan = { schema: 'frankengit-workflow-check-plan-v1', binding_sha256: binding, watch_id: id,
    intent_sha256: sha256(Buffer.from('original-intent')), report_sha256: sha256(Buffer.from('original-report')), jobs };
  const path = (kind, index = 0) => join(config.state_directory, `${kind}-${id}-${String(index).padStart(3, '0')}.json`);
  const planPath = join(config.state_directory, `plan-${id}.json`);
  await save(join(config.state_directory, 'binding.json'), config); await save(planPath, plan);
  for (let index = 0; index < count; index++) await save(path('started', index), { schema: 'frankengit-workflow-check-start-v1', request_sha256: sha256(encode(jobs[index])) });
  const watchFile = join(root, 'watch.json'), tokenFile = join(root, 'credentials/token');
  await save(watchFile, config.watch); await writeFile(tokenFile, `${token}\n`, { mode: 0o600 });
  return { root, config, id, jobs, plan, path, planPath, watchFile, tokenFile };
}
function outcome(f, job = f.jobs[0], state = 'committed') {
  const terminal = ['committed', 'refused'].includes(state), present = terminal || state === 'undecided';
  return { type: 'transaction_outcome', schema_version: 1, ...recoveryScope(f.config), selector: 'transaction', command_index: null,
    state, terminal, transaction: present ? { tx_id: `tx-${sha256(job.key)}`, seal_id: `seal-${sha256(job.key)}`, request_schema: 'receive-admission-v1',
      canonical_request_digest: { algorithm: 2, hex: sha256(encode(job)) } } : null,
    decision: !terminal ? null : state === 'committed' ? { kind: state, decision_sequence: '18446744073709551615', repository_commit_id: `rcr-${sha256(job.key)}` }
      : { kind: state, decision_sequence: '18446744073709551615', code: 'EvidenceStale', code_point: 1, refusal_record_id: `refusal-${sha256(job.key)}` },
    read_only: true, request_reexecuted: false, absence_proves_non_commit: false, session_completeness_established: false };
}
async function peer(t, f, handler = null) {
  const calls = [], sockets = new Set();
  const server = http.createServer((req, res) => {
    let body = ''; req.on('data', bytes => body += bytes);
    req.on('end', async () => {
      const job = f.jobs.find(job => job.key === req.headers['idempotency-key']);
      const call = { method: req.method, url: req.url, headers: req.headers, body, job }; calls.push(call);
      try {
        assert.ok(job); assert.equal(req.method, 'POST'); assert.equal(req.url, '/repo.git/api/v1/outcomes'); assert.equal(body, '');
        const value = handler ? await handler(call, res) : outcome(f, job);
        if (value === undefined) return;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(value).replaceAll('"decision_sequence":"18446744073709551615"', '"decision_sequence":18446744073709551615'));
      } catch (error) { res.destroy(error); }
    });
  });
  server.on('connection', socket => { sockets.add(socket); socket.once('close', () => sockets.delete(socket)); });
  server.listen(0, '127.0.0.1'); await eventOnce(server, 'listening');
  t.after(async () => { for (const socket of sockets) socket.destroy(); await new Promise(resolve => server.close(resolve)); });
  return { address: `http://127.0.0.1:${server.address().port}/repo.git`, calls };
}
const nativeTerminal = (f, index = 0, state = 'committed') => {
  const job = f.jobs[index], value = recoveredTerminal(recoveryRecord(outcome(f, job, state), f.config, job));
  const { observation_source, ...fields } = value;
  return { ...fields, schema: 'frankengit-workflow-check-terminal-v1', check_id: `check/${'0'.repeat(52)}` };
};
async function remoteBinding(f, address) {
  await save(join(f.config.state_directory, 'recovery-binding.json'), { schema: 'frankengit-workflow-check-recovery-binding-v1',
    publisher_binding_sha256: sha256(encode(f.config)), endpoint: address });
}
function argumentsFor(f, address, operation = 'recover', extras = []) {
  return [operation, '--watch-config', f.watchFile, '--state', f.config.state_directory, '--principal-id', f.config.principal_id,
    '--trusted-local', ...(operation === 'recover' ? ['--endpoint', address, '--token-file', f.tokenFile] : []), ...extras];
}
async function supervisorFixture(f, other) {
  const state = join(f.root, 'supervisor'), path = join(f.root, 'supervisor.json');
  await mkdir(state, { mode: 0o700 });
  const lanes = [{ name: 'selected', publisher: f.config }];
  if (other) lanes.unshift({ name: 'other', publisher: other.config });
  const config = { schema: 'frankengit-workflow-supervisor-v1', state_directory: state, lanes };
  await save(path, config);
  const args = (address, lane = 'selected') => ['recover', '--supervisor-config', path, '--lane', lane,
    '--trusted-local', '--endpoint', address, '--token-file', f.tokenFile];
  const bindingPath = join(state, 'binding.json');
  return { config, path, state, args, bindingPath, bind: () => save(bindingPath, config) };
}
function child(t, args, script = cli) {
  const processChild = spawn(process.execPath, [script, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = ''; processChild.stdout.on('data', b => stdout += b); processChild.stderr.on('data', b => stderr += b);
  const done = new Promise((resolve, reject) => { processChild.once('error', reject); processChild.once('close', (code, signal) => resolve({ code, signal, stdout, stderr })); });
  t.after(async () => { if (processChild.exitCode === null && processChild.signalCode === null) processChild.kill('SIGKILL'); await done; });
  return { process: processChild, done };
}

for (const format of ['sha1', 'sha256']) for (const state of ['committed', 'refused']) {
  test(`${format}: ${state} recovers without native files, executable or source and leaves the sender lock intact`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t, format), server = await peer(t, f, call => outcome(f, call.job, state));
    const plan = await readFile(f.planPath), started = await readFile(f.path('started'));
    await mkdir(join(f.config.state_directory, 'owner.lock'), { mode: 0o700 });
    const owner = await lstat(join(f.config.state_directory, 'owner.lock'));
    for (const path of [f.config.watch.fg, f.config.watch.run_parent, f.config.watch.storage_root, f.config.watch.state_directory]) await rm(path, { recursive: true, force: true });
    const events = [], result = await recover(f.config, server.address, token, { onObservation: event => events.push(event) });
    assert.equal(result.runs[0][state], 1); assert.equal(result.runs[0].unknown, 0);
    assert.equal(result.lookups, 1); assert.equal(result.process_containment_asserted, false); assert.equal(events[0].check_id, null);
    assert.equal(events[0].decision.decision_sequence, '18446744073709551615');
    assert.equal((await status(f.config)).owner_present, true);
    assert.equal((await lstat(join(f.config.state_directory, 'owner.lock'))).ino, owner.ino);
    assert.deepEqual(await readFile(f.planPath), plan); assert.deepEqual(await readFile(f.path('started')), started);
    assert.equal((await json(f.path('observed'))).reply.state, state);
    assert.equal((await recover(f.config, server.address, 'b'.repeat(64))).lookups, 0); assert.equal(server.calls.length, 1);
  });
}

test('a fresh resume skips a recovered request rather than invoking the native publisher', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f);
  await recover(f.config, server.address, token);
  const result = await once(f.config, { resume: true });
  assert.equal(result.publications, 0); assert.equal(result.runs[0].committed, 1);
});
for (const state of ['key_not_observed', 'seal_not_observed', 'undecided']) {
  test(`${state} retains unknown publication and never permits an automatic resend`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t), server = await peer(t, f, call => outcome(f, call.job, state));
    assert.equal((await recover(f.config, server.address, token)).runs[0].unknown, 1);
    await assert.rejects(once(f.config), /unresolved/);
    assert.equal(server.calls.length, 1); assert.ok((await readdir(f.config.state_directory)).includes(f.path('started').split('/').at(-1)));
  });
}
test('first transaction and terminal evidence survive restart as distinct create-only records', LINUX_WORKFLOW, async t => {
  const f = await fixture(t); let state = 'undecided'; const server = await peer(t, f, call => outcome(f, call.job, state));
  await recover(f.config, server.address, token); const first = await readFile(f.path('observed'));
  state = 'committed'; await recover(f.config, server.address, 'b'.repeat(64));
  assert.deepEqual(await readFile(f.path('observed')), first); assert.equal((await json(f.path('recovered'))).reply.state, state);
  assert.equal((await status(f.config)).runs[0].committed, 1);
  assert.equal(server.calls[1].headers.authorization, `Bearer ${'b'.repeat(64)}`);
  assert.equal(server.calls[0].headers['idempotency-key'], server.calls[1].headers['idempotency-key']);
});
for (const change of ['absent', 'transaction', 'seal', 'digest']) {
  test(`a later ${change} conflict cannot erase first-transaction evidence`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t); let changed = false;
    const server = await peer(t, f, call => {
      const value = outcome(f, call.job, !changed ? 'undecided' : change === 'absent' ? 'key_not_observed' : 'committed');
      if (changed && change !== 'absent') {
        if (change === 'transaction') value.transaction.tx_id = 'foreign-tx';
        if (change === 'seal') value.transaction.seal_id = 'foreign-seal';
        if (change === 'digest') value.transaction.canonical_request_digest.hex = 'd'.repeat(64);
      }
      return value;
    });
    await recover(f.config, server.address, token); const before = await readFile(f.path('observed')); changed = true;
    await assert.rejects(recover(f.config, server.address, token), /regressed|conflicted/);
    assert.deepEqual(await readFile(f.path('observed')), before); assert.equal((await status(f.config)).runs[0].unknown, 1);
  });
}
for (const name of ['tenant_id', 'repository_id', 'repository_incarnation', 'principal_id']) {
  test(`mismatched ${name} refuses and a valid later lookup still works`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t); let mismatch = true;
    const server = await peer(t, f, call => ({ ...outcome(f, call.job), ...(mismatch ? { [name]: 'f'.repeat(32) } : {}) }));
    await assert.rejects(recover(f.config, server.address, token), /scope_or_semantics/); assert.equal((await status(f.config)).runs[0].unknown, 1);
    mismatch = false; assert.equal((await recover(f.config, server.address, token)).runs[0].committed, 1);
  });
}
test('bounded multi-job recovery preserves all original keys across independent invocations', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha256', 3), server = await peer(t, f);
  const first = await recover(f.config, server.address, token, { maxLookups: 1 });
  assert.equal(first.lookups, 1); assert.equal(first.limit_reached, true); assert.equal(first.runs[0].unknown, 2);
  const second = await recover(f.config, server.address, token); assert.equal(second.lookups, 2); assert.equal(second.runs[0].committed, 3);
  assert.deepEqual(server.calls.map(call => call.headers['idempotency-key']), f.jobs.map(job => job.key));
});
test('a bound operator can inspect and resolve a later job when the first lookup stays undecided', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha256', 3), supervisor = await supervisorFixture(f);
  await supervisor.bind();
  const server = await peer(t, f, ({ job }) => outcome(f, job, job === f.jobs[0] ? 'undecided' : 'refused'));
  const args = [...supervisor.args(server.address), '--max-lookups', '1'];
  const inspect = ['status', '--supervisor-config', supervisor.path, '--lane', 'selected', '--trusted-local', '--watch-id', f.id];
  const pending = async argv => {
    const result = await child(t, argv).done;
    assert.equal(result.code, 3, result.stderr);
    assert.equal(result.stderr, '');
    assert.ok(![token, f.root, ...f.jobs.map(job => job.key)].some(secret => result.stdout.includes(secret)));
    return result.stdout.trim().split('\n').map(line => JSON.parse(line));
  };
  // Two bounded sweeps still leave the later jobs untouched.
  for (let i = 0; i < 2; i++) {
    const [event, report] = await pending(args);
    assert.equal(event.state, 'undecided'); assert.equal(report.lookups, 1); assert.equal(report.runs[0].unknown, 3);
  }
  const [before] = await pending(inspect);
  assert.equal(before.selected_run.id, f.id);
  assert.equal(before.selected_run.object_format, 'sha256');
  assert.equal(before.selected_run.jobs[0].tx_id, outcome(f).transaction.tx_id);
  assert.equal(before.selected_run.jobs[1].tx_id, null);
  const selector = sha256(encode(f.jobs[1]));
  assert.equal(before.selected_run.jobs[1].request_sha256, selector);
  const target = [...args, '--request-sha256', selector];
  const [event, partial] = await pending(target);
  assert.equal(event.job, f.jobs[1].job); assert.equal(event.state, 'refused');
  assert.equal(partial.lookups, 1); assert.equal(partial.limit_reached, false);
  assert.equal(partial.selected_request_sha256, selector);
  assert.equal(partial.runs[0].unknown, 2);
  const [after] = await pending(inspect);
  assert.deepEqual(after.selected_run.jobs.map(job => job.publication), ['unknown', 'refused', 'unknown']);
  const job = after.selected_run.jobs[1];
  assert.equal(job.decision_source, 'original_key_outcome'); assert.equal(job.check_id, null);
  assert.equal(job.decision_sequence, '18446744073709551615'); assert.equal(job.refusal_code, 'EvidenceStale');
  assert.equal(job.planned_conclusion, 'action_required');
  const [repeat] = await pending(target);
  assert.equal(repeat.lookups, 0);
  assert.deepEqual(server.calls.map(call => call.job), [f.jobs[0], f.jobs[0], f.jobs[1]]);
});

test('offline detail keeps unsent, unknown and published failure distinct without changing compact status', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 3);
  await rm(f.path('started', 2));
  const job = f.jobs[0];
  job.conclusion = 'failure';
  job.key = jobKey(f.plan.binding_sha256, f.id, job);
  await save(f.planPath, f.plan);
  await save(f.path('started'), { schema: 'frankengit-workflow-check-start-v1', request_sha256: sha256(encode(job)) });
  const receipt = nativeTerminal(f);
  await save(f.path('terminal'), receipt);
  const compact = await status(f.config);
  assert.ok(!Object.hasOwn(compact, 'selected_run'));
  const result = await child(t, argumentsFor(f, null, 'status', ['--watch-id', f.id])).done;
  assert.equal(result.code, 3, result.stderr);
  const { selected_run: detail, ...summary } = JSON.parse(result.stdout);
  assert.deepEqual(summary, compact);
  assert.deepEqual(detail.jobs.map(row => row.publication), ['committed', 'unknown', 'unsent']);
  assert.equal(detail.object_format, 'sha1');
  assert.equal(detail.jobs[0].planned_conclusion, 'failure');
  assert.equal(detail.jobs[0].check_id, receipt.check_id);
  assert.equal(detail.jobs[0].decision_source, 'native_publication');
  assert.equal(detail.jobs[0].source_commit, job.source_commit);
  assert.equal(detail.jobs[1].decision_source, null);
  assert.equal(detail.jobs[2].decision_sequence, null);
});

test('invalid selectors cannot bind an endpoint, broaden recovery, or launch publication', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f);
  await rm(f.path('started', 1));
  const before = (await readdir(f.config.state_directory)).sort();
  const target = ['--request-sha256', sha256(encode(f.jobs[0]))], view = ['--watch-id', f.id];
  for (const requestSha256 of [undefined, null, '', false, 'A'.repeat(64)]) {
    await assert.rejects(recover(f.config, server.address, token, { requestSha256 }), /Invalid SHA-256/);
  }
  for (const [operation, extra] of [
    ['recover', ['--request-sha256', '0'.repeat(64)]], ['recover', ['--request-sha256', sha256(encode(f.jobs[1]))]],
    ['recover', ['--request-sha256', f.jobs[0].key]], ['recover', [...target, ...target]], ['recover', view],
    ['status', target], ['status', ['--watch-id', '0'.repeat(64)]], ['status', [...view, ...view]],
    ['status', ['--watch-id', '../plan']], ['resume', target], ['once', view], ['serve', target],
  ]) {
    const result = await child(t, argumentsFor(f, server.address, operation, extra)).done;
    assert.equal(result.code, 2, result.stderr); assert.equal(result.stdout, '');
  }
  assert.deepEqual((await readdir(f.config.state_directory)).sort(), before);
  assert.equal(server.calls.length, 0);
});
test('a selected receipt survives cancellation and cannot bypass a damaged sibling start', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f);
  const requestSha256 = sha256(encode(f.jobs[1])), stop = new AbortController();
  const result = await recover(f.config, server.address, token, {
    requestSha256, signal: stop.signal, onObservation: () => stop.abort(),
  });
  assert.equal(result.stopped, true); assert.equal(result.runs[0].unknown, 1);
  assert.equal(result.recovered_terminals, 1); assert.equal(server.calls[0].job, f.jobs[1]);
  const receipt = await readFile(f.path('observed', 1));
  const repeat = await recover(f.config, server.address, token, { requestSha256 });
  assert.equal(repeat.lookups, 0); assert.deepEqual(await readFile(f.path('observed', 1)), receipt);
  await save(f.path('started'), await json(f.path('started', 1)));
  await assert.rejects(status(f.config, undefined, f.id), /start identity changed/);
  await assert.rejects(recover(f.config, server.address, token, { requestSha256 }), /start identity changed/);
  assert.equal(server.calls.length, 1);
});

test('a prepared but never-started job is not looked up or accidentally submitted', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f); await rm(f.path('started', 1));
  const result = await recover(f.config, server.address, token);
  assert.equal(result.lookups, 1); assert.equal(result.runs[0].pending, 1); assert.equal(result.runs[0].unknown, 0);
  assert.equal(server.calls[0].headers['idempotency-key'], f.jobs[0].key);
});
test('changing the retained endpoint refuses before sending credentials or keys', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), first = await peer(t, f, call => outcome(f, call.job, 'key_not_observed')), second = await peer(t, f);
  await recover(f.config, first.address, token);
  await assert.rejects(recover(f.config, second.address, token), /endpoint changed/); assert.equal(second.calls.length, 0);
});
test('tampered plans and orphaned receipts refuse before any network request', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f); const saved = await readFile(f.planPath);
  const changed = structuredClone(f.plan); changed.jobs[0].source_commit = 'f'.repeat(40); await save(f.planPath, changed);
  await assert.rejects(recover(f.config, server.address, token), /request changed/); assert.equal(server.calls.length, 0);
  await writeFile(f.planPath, saved);
  await remoteBinding(f, server.address); await save(f.path('observed'), recoveryRecord(outcome(f), f.config, f.jobs[0])); await rm(f.path('started'));
  await assert.rejects(recover(f.config, server.address, token), /start responsibility/); assert.equal(server.calls.length, 0);
});
test('retained native and recovered decisions must agree; no synthetic check-specific receipt is written', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f);
  await remoteBinding(f, server.address); await save(f.path('observed'), recoveryRecord(outcome(f), f.config, f.jobs[0]));
  const terminal = nativeTerminal(f); await save(f.path('terminal'), terminal);
  assert.equal((await status(f.config)).runs[0].committed, 1);
  terminal.repository_commit_id = 'conflicting-record'; await save(f.path('terminal'), terminal);
  await assert.rejects(status(f.config), /contradicts/); assert.equal(server.calls.length, 0);
});
test('a native terminal written during an outcome read is reconciled before persistence', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f, async call => { await save(f.path('terminal'), nativeTerminal(f)); return outcome(f, call.job); });
  assert.equal((await recover(f.config, server.address, token)).runs[0].committed, 1);
  assert.equal((await json(f.path('terminal'))).check_id, `check/${'0'.repeat(52)}`);
  assert.equal(Object.hasOwn((await json(f.path('observed'))).reply, 'check_id'), false);
});
test('a conflicting concurrent native terminal is preserved and reported, not overwritten', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), local = { ...nativeTerminal(f), tx_id: 'a-different-native-tx' };
  const server = await peer(t, f, async call => { await save(f.path('terminal'), local); return outcome(f, call.job); });
  await assert.rejects(recover(f.config, server.address, token), /contradicts/);
  assert.deepEqual(await json(f.path('terminal')), local);
  await assert.rejects(readFile(f.path('observed')), error => error.code === 'ENOENT');
});
test('failed output observer retains the completed job and next invocation reads only the remainder', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f);
  await assert.rejects(recover(f.config, server.address, token, { onObservation() { throw new Error('output lost'); } }), error => error.retained_terminal?.outcome === 'committed');
  assert.equal((await status(f.config)).runs[0].committed, 1);
  assert.equal((await recover(f.config, server.address, token)).lookups, 1); assert.equal(server.calls.length, 2);
});
test('receipt persistence failure still exposes the known terminal and never submits another key', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f, async call => { await mkdir(f.path('observed'), { mode: 0o700 }); return outcome(f, call.job); });
  await assert.rejects(recover(f.config, server.address, token), error => error.retained_terminal?.outcome === 'committed');
  assert.equal(server.calls.length, 1); assert.ok(await readFile(f.path('started')));
});
test('simultaneous recovery owners are excluded without touching the native sender lock', LINUX_WORKFLOW, async t => {
  const f = await fixture(t); let release, arrived;
  const seen = new Promise(resolve => arrived = resolve), held = new Promise(resolve => release = resolve);
  const server = await peer(t, f, async call => { arrived(); await held; return outcome(f, call.job); });
  await mkdir(join(f.config.state_directory, 'owner.lock'), { mode: 0o700 });
  const first = recover(f.config, server.address, token); await seen;
  await assert.rejects(recover(f.config, server.address, token), error => error.code === 'EEXIST');
  release(); await first; assert.equal(server.calls.length, 1); assert.equal((await status(f.config)).owner_present, true);
});
test('whole-operation timeout preserves the first terminal and leaves the second key pending', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f);
  const timeout = 30_000, now = performance.now.bind(performance);
  let elapsed = 0, errors = '';
  t.mock.method(performance, 'now', () => now() + elapsed);
  const stdout = new Writable({ write(chunk, _encoding, done) {
    if (JSON.parse(chunk.toString()).type === 'workflow_check_outcome_observed') elapsed += timeout;
    done();
  } });
  const stderr = new Writable({ write(chunk, _encoding, done) { errors += chunk; done(); } });
  const exit = await main(argumentsFor(f, server.address, 'recover', ['--timeout-ms', String(timeout)]), { stdout, stderr });
  assert.equal(exit, 3, errors);
  const diagnostic = JSON.parse(errors);
  assert.equal(diagnostic.message, 'outcome_timeout');
  assert.equal(diagnostic.publication_unknown, true);
  assert.equal(diagnostic.retained_recovery.runs[0].committed, 1);
  assert.equal(diagnostic.retained_recovery.runs[0].unknown, 1);
  assert.deepEqual(server.calls.map(call => call.headers['idempotency-key']), [f.jobs[0].key]);
  const saved = await readFile(f.path('observed'));
  const resumed = await recover(f.config, server.address, token);
  assert.equal(resumed.lookups, 1);
  assert.equal(resumed.runs[0].committed, 2);
  assert.deepEqual(await readFile(f.path('observed')), saved);
  assert.deepEqual(server.calls.map(call => call.headers['idempotency-key']), f.jobs.map(job => job.key));
});
test('whole-operation timeout after the last lookup reports and preserves the saved terminal', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f);
  const timeout = 30_000, now = performance.now.bind(performance);
  let elapsed = 0, errors = '';
  t.mock.method(performance, 'now', () => now() + elapsed);
  const stdout = new Writable({ write(chunk, _encoding, done) {
    if (JSON.parse(chunk.toString()).type === 'workflow_check_outcome_observed') elapsed += timeout;
    done();
  } });
  const stderr = new Writable({ write(chunk, _encoding, done) { errors += chunk; done(); } });
  const exit = await main(argumentsFor(f, server.address, 'recover', ['--timeout-ms', String(timeout)]), { stdout, stderr });
  assert.equal(exit, 3, errors);
  const diagnostic = JSON.parse(errors);
  assert.equal(diagnostic.message, 'outcome_timeout');
  assert.equal(diagnostic.retained_recovery.runs[0].committed, 1);
  assert.equal(diagnostic.retained_recovery.runs[0].unknown, 0);
  const saved = await readFile(f.path('observed'));
  const local = await status(f.config);
  assert.equal(local.runs[0].committed, 1);
  assert.equal(local.recovery_owner_present, false);
  assert.equal((await recover(f.config, server.address, token)).lookups, 0);
  assert.deepEqual(await readFile(f.path('observed')), saved);
  assert.deepEqual(server.calls.map(call => call.headers['idempotency-key']), [f.jobs[0].key]);
});
test('an expired deadline stops initial custody validation before reading a later plan', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f);
  const plan = structuredClone(f.plan);
  plan.jobs[0].source_commit = 'f'.repeat(40);
  await save(f.planPath, plan);
  const before = (await readdir(f.config.state_directory)).sort();
  let ticks = 0;
  t.mock.method(performance, 'now', () => ++ticks < 3 ? 0 : 30_001);
  await assert.rejects(recover(f.config, server.address, token, { timeoutMs: 30_000 }), error => error.code === 'outcome_timeout');
  assert.deepEqual((await readdir(f.config.state_directory)).sort(), before);
  assert.equal(server.calls.length, 0);
  await assert.rejects(status(f.config), /request changed/);
});
test('publication status shares its caller checkpoint during the custody scan', LINUX_WORKFLOW, async t => {
  const f = await fixture(t);
  const plan = structuredClone(f.plan);
  plan.jobs[0].source_commit = 'f'.repeat(40);
  await save(f.planPath, plan);
  const before = (await readdir(f.config.state_directory)).sort();
  const expired = new Error('shared publisher custody deadline');
  let checkpoints = 0;
  await assert.rejects(status(f.config, () => { if (++checkpoints > 1) throw expired; }), error => error === expired);
  assert.deepEqual((await readdir(f.config.state_directory)).sort(), before);
  await assert.rejects(status(f.config), /request changed/);
});
test('cancellation after a validated terminal saves it and stops before the next job', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 2), server = await peer(t, f), controller = new AbortController();
  const result = await recover(f.config, server.address, token, { signal: controller.signal, onObservation() { controller.abort(); } });
  assert.equal(result.stopped, true); assert.equal(result.runs[0].committed, 1); assert.equal(result.runs[0].unknown, 1);
  assert.equal(server.calls.length, 1);
});
test('cancellation after the last lookup skips reconciliation and leaves the saved terminal', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f), controller = new AbortController();
  const unrelated = join(f.config.state_directory, 'orphan-fixture');
  const result = await recover(f.config, server.address, token, { signal: controller.signal, async onObservation() {
    await writeFile(unrelated, '');
    controller.abort();
  } });
  assert.equal(result.stopped, true);
  assert.equal(result.runs[0].committed, 1);
  assert.equal(server.calls.length, 1);
  await assert.rejects(status(f.config), /Orphaned/);
  await rm(unrelated);
  const local = await status(f.config);
  assert.equal(local.runs[0].committed, 1);
  assert.equal(local.recovery_owner_present, false);
});
test('CLI recovery uses a private token file and exits with the native terminal state', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f); await rm(f.config.watch.fg);
  const result = await child(t, argumentsFor(f, server.address)).done;
  assert.equal(result.code, 0, result.stderr); assert.equal(result.signal, null);
  const lines = result.stdout.trim().split('\n').map(JSON.parse); assert.equal(lines.at(-1).runs[0].committed, 1);
  assert.equal(result.stdout.includes(token), false); assert.equal(result.stderr.includes(token), false); assert.equal(result.stdout.includes(f.jobs[0].key), false);
});
test('CLI recovers only the selected bound supervisor lane without separate watch configuration or native files', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha256'), other = await fixture(t), server = await peer(t, f);
  const supervisor = await supervisorFixture(f, other);
  await supervisor.bind();
  await mkdir(join(supervisor.state, 'owner.lock'), { mode: 0o700 });
  const lock = await lstat(join(supervisor.state, 'owner.lock'));
  const original = await readFile(supervisor.bindingPath), plan = await readFile(f.planPath);
  const untouched = (await readdir(other.config.state_directory)).sort();
  for (const path of [f.watchFile, f.config.watch.fg, f.config.watch.storage_root, f.config.watch.run_parent]) {
    await rm(path, { recursive: true, force: true });
  }
  const result = await child(t, supervisor.args(server.address)).done;
  assert.equal(result.code, 0, result.stderr);
  const lines = result.stdout.trim().split('\n').map(JSON.parse);
  assert.equal(lines.at(-1).type, 'workflow_check_recovery');
  assert.equal(lines.at(-1).runs[0].committed, 1);
  assert.equal((await status(f.config)).runs[0].committed, 1);
  assert.equal((await status(other.config)).runs[0].unknown, 1);
  assert.deepEqual((await readdir(other.config.state_directory)).sort(), untouched);
  assert.deepEqual(await readFile(supervisor.bindingPath), original);
  assert.deepEqual(await readFile(f.planPath), plan);
  assert.equal((await lstat(join(supervisor.state, 'owner.lock'))).ino, lock.ino);
  assert.deepEqual(server.calls.map(call => call.headers['idempotency-key']), [f.jobs[0].key]);
  assert.equal((await child(t, supervisor.args(server.address)).done).code, 0);
  assert.equal(server.calls.length, 1);
});
test('CLI refuses unbound, altered, unknown or ambiguous supervisor lane selection before HTTP', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), other = await fixture(t), server = await peer(t, f);
  const supervisor = await supervisorFixture(f, other), args = supervisor.args(server.address);
  const selection = ['--supervisor-config', supervisor.path, '--lane', 'selected', '--trusted-local'];
  const statusArgs = ['status', ...selection];
  const before = (await readdir(f.config.state_directory)).sort();
  const refused = async (argv, message) => {
    const result = await child(t, argv).done;
    assert.equal(result.code, 2, result.stderr);
    if (message) assert.match(JSON.parse(result.stderr).message, message);
  };
  await refused(args, /original saved supervisor binding/);
  await refused(statusArgs, /original saved supervisor binding/);
  assert.deepEqual(await readdir(supervisor.state), []);
  await supervisor.bind();
  await refused(supervisor.args(server.address, 'foreign'), /Unknown supervisor lane/);
  await refused(statusArgs.map(arg => arg === 'selected' ? 'foreign' : arg), /Unknown supervisor lane/);
  await refused([...args, '--principal-id', f.config.principal_id]);
  await refused([...args, '--watch-config', f.watchFile]);
  await refused([...args, '--state', f.config.state_directory]);
  for (const extra of [['--endpoint', server.address], ['--max-publications', '1'], ['--allow-ancestor'],
    ['--reconcile-completed'], ['--principal-id', f.config.principal_id], ['--watch-config', f.watchFile]]) {
    await refused([...statusArgs, ...extra]);
  }
  const selected = await child(t, statusArgs).done;
  assert.equal(selected.code, 3, selected.stderr);
  assert.deepEqual(JSON.parse(selected.stdout), await status(f.config));
  await refused(args.filter(arg => arg !== '--lane' && arg !== 'selected'));
  const changed = structuredClone(supervisor.config);
  changed.lanes[1].publisher.principal_id = 'f'.repeat(32);
  await save(supervisor.path, changed);
  await refused(args, /Supervisor configuration changed/);
  await refused(statusArgs, /Supervisor configuration changed/);
  assert.equal(server.calls.length, 0);
  assert.deepEqual((await readdir(f.config.state_directory)).sort(), before);
});
test('bound publication and resume respect their own lock and preserve held supervisor and watcher locks', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), other = await fixture(t);
  const supervisor = await supervisorFixture(f, other);
  const selection = ['--supervisor-config', supervisor.path, '--lane', 'selected', '--trusted-local', '--max-publications', '1'];
  const unbound = await child(t, ['resume', ...selection]).done;
  assert.equal(unbound.code, 2);
  assert.match(JSON.parse(unbound.stderr).message, /original saved supervisor binding/);
  await supervisor.bind();
  await save(f.path('terminal'), nativeTerminal(f));
  const supervisorLock = join(supervisor.state, 'owner.lock');
  const watcherLock = join(f.config.watch.state_directory, 'owner.lock');
  const publisherLock = join(f.config.state_directory, 'owner.lock');
  for (const lock of [supervisorLock, watcherLock, publisherLock]) await mkdir(lock, { mode: 0o700 });
  const supervisorInode = (await lstat(supervisorLock)).ino, watcherInode = (await lstat(watcherLock)).ino;
  for (const operation of ['once', 'resume']) {
    const held = await child(t, [operation, ...selection]).done;
    assert.equal(held.code, 2);
    assert.match(JSON.parse(held.stderr).message, /EEXIST/);
  }
  await rm(publisherLock, { recursive: true });
  for (const operation of ['once', 'resume']) {
    const settled = await child(t, [operation, ...selection]).done;
    assert.equal(settled.code, 0, settled.stderr);
    const result = JSON.parse(settled.stdout);
    assert.equal(result.publications, 0);
    assert.equal(result.runs[0].committed, 1);
  }
  assert.equal((await status(other.config)).runs[0].unknown, 1);
  assert.equal((await lstat(supervisorLock)).ino, supervisorInode);
  assert.equal((await lstat(watcherLock)).ino, watcherInode);
  assert.equal((await status(f.config)).owner_present, false);
  for (const invalid of [['once', ...selection, '--state', f.config.state_directory],
    ['once', ...selection, '--endpoint', 'http://127.0.0.1/repo.git'],
    ['resume', ...selection, '--principal-id', f.config.principal_id],
    ['resume', ...selection, '--reconcile-completed'], ['serve', ...selection]]) {
    assert.equal((await child(t, invalid).done).code, 2);
  }
  const changed = structuredClone(supervisor.config);
  changed.lanes.find(lane => lane.name === 'selected').publisher.principal_id = 'f'.repeat(32);
  await save(supervisor.path, changed);
  const mismatch = await child(t, ['resume', ...selection]).done;
  assert.equal(mismatch.code, 2);
  assert.match(JSON.parse(mismatch.stderr).message, /Supervisor configuration changed/);
});
for (const [state, expected] of [['refused', 1], ['committed', 0]]) {
  test(`supervisor status reflects the recovered ${state} publication`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t), server = await peer(t, f, ({ job }) => outcome(f, job, state));
    const supervisor = await supervisorFixture(f);
    await supervisor.bind();
    const statusArgs = ['status', '--config', supervisor.path];
    assert.equal((await child(t, statusArgs, supervisorCli).done).code, 2);
    const recovered = await child(t, supervisor.args(server.address)).done;
    assert.equal(recovered.code, expected, recovered.stderr);
    const local = await child(t, statusArgs, supervisorCli).done;
    const observed = JSON.parse(local.stdout);
    assert.equal(observed.read_only, true);
    assert.equal(observed.lanes[0].publication[state], 1);
    assert.equal(observed.lanes[0].publication.pending, 0);
    assert.equal(local.code, expected, local.stderr);
    assert.equal(server.calls.length, 1);
  });
}
test('CLI rejects publication flags, missing scopes, unsafe token files and malformed credentials before HTTP', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f);
  for (const args of [argumentsFor(f, server.address, 'recover', ['--max-publications', '1']),
    argumentsFor(f, server.address, 'recover', ['--key', 'new-key']), argumentsFor(f, server.address, 'resume', ['--endpoint', server.address])]) {
    assert.equal((await child(t, args).done).code, 2);
  }
  await chmod(f.tokenFile, 0o644); assert.equal((await child(t, argumentsFor(f, server.address)).done).code, 2);
  await chmod(f.tokenFile, 0o600); await writeFile(f.tokenFile, `${token} `); assert.equal((await child(t, argumentsFor(f, server.address)).done).code, 2);
  assert.equal(server.calls.length, 0);
});
test('SIGTERM cancels an active recovery socket and retains unknown work for a later original-key read', LINUX_WORKFLOW, async t => {
  const f = await fixture(t); let arrived, silent = true; const seen = new Promise(resolve => arrived = resolve);
  const server = await peer(t, f, call => { arrived(); return silent ? undefined : outcome(f, call.job); });
  const first = child(t, argumentsFor(f, server.address)); await seen; first.process.kill('SIGTERM');
  const stopped = await first.done; assert.equal(stopped.code, 3, stopped.stderr); assert.equal((await status(f.config)).runs[0].unknown, 1);
  silent = false; assert.equal((await child(t, argumentsFor(f, server.address)).done).code, 0); assert.equal(server.calls.length, 2);
});
test('SIGKILL retains only the recovery owner lock; offline status works and no lock is stolen', LINUX_WORKFLOW, async t => {
  const f = await fixture(t); let arrived; const seen = new Promise(resolve => arrived = resolve);
  const server = await peer(t, f, () => { arrived(); }); const first = child(t, argumentsFor(f, server.address));
  await seen; first.process.kill('SIGKILL'); assert.equal((await first.done).signal, 'SIGKILL');
  assert.ok((await lstat(join(f.config.state_directory, 'recovery.lock'))).isDirectory());
  assert.equal((await status(f.config)).runs[0].unknown, 1);
  assert.equal((await status(f.config)).recovery_owner_present, true);
  assert.notEqual((await child(t, argumentsFor(f, server.address)).done).code, 0); assert.equal(server.calls.length, 1);
});
test('CLI broken output after recovery does not turn a known commit into rollback', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f); let errors = '';
  const stdout = new Writable({ write(_chunk, _encoding, done) { done(new Error('broken stdout')); } });
  const stderr = new Writable({ write(chunk, _encoding, done) { errors += chunk; done(); } });
  const exit = await main(argumentsFor(f, server.address), { stdout, stderr });
  assert.equal(exit, 4); assert.equal((await status(f.config)).runs[0].committed, 1); assert.match(errors, /retained_terminal/);
});

for (const format of ['sha1', 'sha256']) test(`${format}: actual watcher/publisher custody with a lost reply recovers without its native files`, LINUX_WORKFLOW, async t => {
  const f = await fixture(t, format), watch = f.config.watch;
  // Start from empty publication custody, not the seeded plan used by unit cases.
  for (const name of await readdir(f.config.state_directory)) await rm(join(f.config.state_directory, name));
  const publisherPeer = new URL('./fixtures/workflow_check_native.mjs', import.meta.url).href;
  const watcherPeer = new URL('./fixtures/workflow_watch_native.mjs', import.meta.url).href;
  await writeFile(watch.fg, `#!${process.execPath}\nimport { handle } from ${JSON.stringify(publisherPeer)};\nif (!await handle(process.argv.slice(2))) await import(${JSON.stringify(watcherPeer)});\n`, { mode: 0o700 });
  const control = { tenant: watch.tenant_id, repository: watch.repository_id, incarnation: watch.repository_incarnation, format,
    ref_hex: watch.ref_hex, commit: 'a'.repeat(format === 'sha1' ? 40 : 64), source_head: 'fixture-head', snapshot: `alg:2:${'4'.repeat(64)}`, drop_publication: true };
  await save(join(watch.storage_root, 'control.json'), control);
  const runResult = await execute(watch), report = await json(join(runResult.native_directory, 'report.json'));
  const run = report.runs[0], directory = Buffer.from(run.run_directory_hex, 'hex').toString();
  const identity = Object.fromEntries(Object.entries(run).filter(([key]) => !['type', 'succeeded', 'workspaces_closed', 'request_interrupted', 'execution'].includes(key)));
  const marker = encode({ type: 'trusted_workflow_attempt', ...identity, state: 'started', execution_plan: { ...run.execution, succeeded: false, jobs: [] } });
  await writeFile(join(directory, 'attempt.json'), marker, { mode: 0o600 });
  const job = run.execution.jobs[0];
  const entry = { batch_sha256: sha256(encode([run.run_id, 0])), body_bytes: 256, ordinal: 0, delivery: 'pending', delivery_receipt_sha256: null,
    run_sha256: sha256(Buffer.from(run.run_id)), attempt_sha256: '6'.repeat(64), authority_basis_sha256: control.snapshot.slice(6),
    object_format: format, source_commit: run.executed_commit, workflow_graph_sha256: 'c'.repeat(64), trust_domain: 'trusted-local-owner',
    profile: { name: 'trusted-local-foreground-v1', source_sha256: 'b'.repeat(64), step_timeout_nanos: run.execution.step_timeout_millis * 1000000,
      run_timeout_nanos: run.execution.run_timeout_millis * 1000000, stream_bytes: run.execution.stream_bytes, total_output_bytes: run.execution.total_output_bytes },
    facts: [{ job: job.id, status: 'completed', conclusion: 'action_required', evidence_sha256: sha256(encode(job)), logical_millis: 0 }] };
  await save(join(directory, 'custody.json'), { store: watch.storage_root, incarnation: watch.repository_incarnation, ref_hex: watch.ref_hex,
    conclusions: { [job.id]: 'action_required' }, history: { type: 'workflow_custody_history', schema_version: 1,
      authoritative_check: false, execution_retried: false, execution_completion: 'not_asserted', evidence_payloads_included: false,
      scope: { tenant: watch.tenant_id, repository: watch.repository_id, journal_id: sha256(marker) }, snapshot: `1024:${'7'.repeat(64)}`,
      retained_batches: 1, pending_batches: 1, next_after: null, entries: [entry] } });
  await assert.rejects(once(f.config), error => error.publication_unknown);
  const planName = (await readdir(f.config.state_directory)).find(name => name.startsWith('plan-'));
  const planBytes = await readFile(join(f.config.state_directory, planName)), plan = JSON.parse(planBytes);
  f.jobs = plan.jobs;
  const original = await json(join(watch.storage_root, `decision-${sha256(f.jobs[0].key)}.json`));
  const calls = (await readFile(join(watch.storage_root, 'calls.ndjson'), 'utf8')).trim().split('\n').map(JSON.parse);
  assert.deepEqual(calls.map(args => args[0] === 'refs' ? 'refs' : args[1]), ['refs', 'dispatch', 'recover', 'publish']);
  const server = await peer(t, f, call => {
    const value = outcome(f, call.job, original.outcome);
    value.transaction.tx_id = original.tx_id; value.decision.repository_commit_id = original.repository_commit_id;
    return value;
  });
  for (const path of [watch.fg, watch.storage_root, watch.run_parent, watch.state_directory]) await rm(path, { recursive: true, force: true });
  await mkdir(join(f.config.state_directory, 'owner.lock'), { mode: 0o700 });
  const result = await child(t, argumentsFor(f, server.address)).done;
  assert.equal(result.code, 0, result.stderr);
  assert.equal((await status(f.config)).runs[0].committed, 1); assert.equal((await status(f.config)).owner_present, true);
  assert.deepEqual(await readFile(join(f.config.state_directory, planName)), planBytes);
  assert.equal(server.calls.length, 1); assert.equal(server.calls[0].headers['idempotency-key'], f.jobs[0].key);
  assert.equal((await child(t, argumentsFor(f, server.address)).done).code, 0);
  assert.equal(server.calls.length, 1, 'durably recovered transaction is never read or published again by ordinary recovery');
});

test('CLI reports known terminal plus recovery-lock cleanup failure separately from rollback', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), server = await peer(t, f); let errors = '';
  const stdout = new Writable({ write(chunk, _encoding, done) {
    if (String(chunk).includes('workflow_check_outcome_observed')) {
      writeFile(join(f.config.state_directory, 'recovery.lock/held'), 'fixture cleanup blocker').then(() => done(), done);
    } else done();
  } });
  const stderr = new Writable({ write(chunk, _encoding, done) { errors += chunk; done(); } });
  const exit = await main(argumentsFor(f, server.address), { stdout, stderr });
  assert.equal(exit, 4, errors);
  const diagnostic = JSON.parse(errors); assert.equal(diagnostic.retained_recovery.runs[0].committed, 1);
  const local = await status(f.config); assert.equal(local.runs[0].committed, 1); assert.equal(local.recovery_owner_present, true);
  assert.equal(server.calls.length, 1);
});
