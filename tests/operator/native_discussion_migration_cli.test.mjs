// Full shipped CLI/coordinator/client/custody against real loopback HTTP peers.
// The peers model native response schemas; no Rust authority or live deployment
// qualification is claimed. Existing issue/milestone fixtures remain unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { Writable } from 'node:stream';
import { writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from '../../scripts/migrate_native_discussions.mjs';
import { inspectNativeDiscussionMigration } from '../../scripts/lib/native-discussion-migration.mjs';
import { recordDigest } from '../../scripts/lib/forge-operator-io.mjs';
import { setup, tenant, repository, actor, mutations } from './native-discussion-migration-fixture.mjs';

const cli = fileURLToPath(new URL('../../scripts/migrate_native_discussions.mjs', import.meta.url));
function launch(t, args, timeout = 15000) {
  const child = spawn(process.execPath, [cli, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
  child.stdout.on('data', part => { stdout += part; if (stdout.length > 8 * 1024 * 1024) child.kill('SIGKILL'); });
  child.stderr.on('data', part => { stderr += part; if (stderr.length > 8 * 1024 * 1024) child.kill('SIGKILL'); });
  const timer = setTimeout(() => child.kill('SIGKILL'), timeout);
  t.after(() => { clearTimeout(timer); if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
  const done = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
  });
  return { child, done };
}
const row = result => JSON.parse(result.stdout);
const errors = result => JSON.parse(result.stderr);
function succeeded(result, code = 0) {
  assert.equal(result.code, code, result.stderr); assert.equal(result.signal, null); assert.equal(result.stderr, '');
  return row(result);
}
function output() {
  let text = ''; const stream = new Writable({ write(bytes, _encoding, done) { text += bytes; done(); } });
  return { stream, get text() { return text; } };
}
const brokenOutput = () => new Writable({ write(_bytes, _encoding, done) { done(Object.assign(new Error('closed consumer'), { code: 'EPIPE' })); } });
async function fixture(t) {
  const f = await setup(t), workdir = f.options.workdir;
  const flags = ['--workdir', workdir, '--url', f.dest.href, '--tenant', tenant, '--repository', repository, '--token-file', f.dest.tokenFile];
  const prepare = ['prepare', ...flags, '--archive', f.archiveDir, '--archive-sha256', f.archive.archive_sha256, '--offset', '1000'];
  return { ...f, workdir, flags, prepare };
}
async function prepared(t, configure = () => {}) {
  const f = await fixture(t); configure(f.dest);
  const plan = succeeded(await launch(t, f.prepare).done);
  return { ...f, plan, phase: operation => [operation, ...f.flags, '--confirm', plan.plan_sha256] };
}

test('discussion CLI prepare, inspect, budget stop, resumed run and status preserve comments and final close/lock state', async t => {
  const f = await prepared(t);
  assert.equal(f.dest.calls.length, 0); assert.equal(f.plan.discussions, 2); assert.equal(f.plan.steps, 7);
  assert.equal(succeeded(await launch(t, f.phase('inspect')).done).network_accessed, false);
  const sourceCalls = f.src.calls.length;
  await rm(f.archiveDir, { recursive: true }); await f.src.close();
  const first = succeeded(await launch(t, [...f.phase('run'), '--max-mutations', '1']).done, 3);
  assert.equal(first.mutation_calls, 1); assert.equal(first.complete, false);
  const requestFile = join(f.workdir, 'batch-000001', 'step-000000.request.json');
  const originalRequest = await readFile(requestFile), initial = mutations(f.dest)[0];
  const done = succeeded(await launch(t, f.phase('run')).done);
  assert.equal(done.complete, true); assert.equal(done.mutation_calls, 6); assert.equal(done.committed_observed, 7);
  const status = succeeded(await launch(t, f.phase('status')).done);
  assert.equal(status.mutation_calls, 0); assert.equal(status.committed_observed, 7);
  assert.equal(f.src.calls.length, sourceCalls);
  const calls = mutations(f.dest);
  assert.deepEqual(calls.map(call => call.path.split('/').slice(-2).join('/')),
    ['1001/open', '1001/comment', '1001/comment', '1001/comment', '1001/close', '1001/lock', '1002/open']);
  assert.deepEqual(calls.slice(0, 6).map(call => new URLSearchParams(call.body).get('expected_version')),
    ['0', '1', '2', '3', '4', '5']);
  const source = f.items[0], current = f.dest.rows.get(1001);
  assert.equal(current.title, source.discussion.title); assert.equal(current.comments, 3);
  assert.equal(current.state, 'closed'); assert.equal(current.locked, true); assert.equal(current.version, 6);
  assert(current.body.endsWith(source.discussion.body));
  const originalComments = source.events.filter(event => event.action.name === 'comment').map(event => event.action.body);
  const importedComments = f.dest.histories.get(1001).filter(event => event.action.name === 'comment');
  assert.equal(importedComments.length, originalComments.length);
  for (let i = 0; i < originalComments.length; i++) assert(importedComments[i].action.body.endsWith(originalComments[i]));
  assert(f.dest.histories.get(1001).every(event => event.actor === actor));
  assert(f.dest.calls.every(call => call.method === 'POST' &&
    (call.path.endsWith('/outcomes') || call.path.includes('/discussions/'))));
  assert.equal(calls.filter(call => call.key === initial.key).length, 1);
  assert((await readFile(requestFile)).equals(originalRequest));
  const token = (await readFile(f.dest.tokenFile, 'utf8')).trim();
  assert(!originalRequest.includes(Buffer.from(token)));
});

test('discussion CLI independent archive pin refuses before request custody or destination access', async t => {
  const f = await fixture(t), args = [...f.prepare];
  args[args.indexOf('--archive-sha256') + 1] = '0'.repeat(64);
  const result = await launch(t, args).done;
  assert.equal(result.code, 2); assert.equal(result.stdout, ''); assert.match(errors(result).message, /pin_mismatch/);
  assert(!(await readdir(f.root)).includes('migration')); assert.equal(f.dest.calls.length, 0);
});

test('discussion CLI cannot import an incomplete archive even with its recomputed independent pin', async t => {
  const f = await fixture(t), path = join(f.archiveDir, 'archive.json');
  const root = JSON.parse(await readFile(path)); root.complete = false;
  const bytes = Buffer.from(JSON.stringify(root) + '\n'); await writeFile(path, bytes);
  const args = [...f.prepare]; args[args.indexOf('--archive-sha256') + 1] = recordDigest(bytes);
  const result = await launch(t, args).done;
  assert.equal(result.code, 2); assert.equal(result.stdout, '');
  assert(!(await readdir(f.root)).includes('migration')); assert.equal(f.dest.calls.length, 0);
});

test('discussion CLI rejects issue-only fields, phase-incompatible options and noncanonical bounds before work', async t => {
  const f = await fixture(t);
  for (const args of [
    [...f.prepare, '--milestone-map', join(f.root, 'issue-map.json')],
    [...f.prepare, '--retry-unresolved'], [...f.prepare, '--offset', '2'],
    [...f.prepare, '--max-steps', '01'], [...f.prepare, '--max-steps', '10001'],
    ['status', ...f.flags, '--confirm', 'a'.repeat(64), '--max-mutations', '1'],
    ['prepare', '--__proto__', 'x'],
  ]) {
    const result = await launch(t, args).done;
    assert.equal(result.code, 2, result.stderr); assert.equal(result.stdout, '');
  }
  assert(!(await readdir(f.root)).includes('migration')); assert.equal(f.dest.calls.length, 0);
});

test('discussion CLI preflights a corrupted later request before any first-step network operation', async t => {
  const f = await prepared(t);
  const first = await readFile(join(f.workdir, 'batch-000001', 'step-000000.request.json'));
  await writeFile(join(f.workdir, 'batch-000001', 'step-000006.request.json'), '{}\n');
  const result = await launch(t, f.phase('run')).done;
  assert.equal(result.code, 2); assert.equal(result.stdout, ''); assert.equal(f.dest.calls.length, 0);
  assert((await readFile(join(f.workdir, 'batch-000001', 'step-000000.request.json'))).equals(first));
});

test('discussion CLI recovers a lost committed reply with the original key and never repeats its open', async t => {
  const f = await prepared(t); f.dest.mode = 'lost-reply';
  const interrupted = await launch(t, f.phase('run')).done;
  assert.equal(interrupted.code, 3, interrupted.stderr); assert.equal(f.dest.decisions.size, 1);
  const original = mutations(f.dest)[0], path = join(f.workdir, 'batch-000001', 'step-000000.request.json');
  const saved = await readFile(path); f.dest.mode = null;
  const status = succeeded(await launch(t, f.phase('status')).done, 3);
  assert.equal(status.committed_observed, 1); assert.equal(status.mutation_calls, 0); assert.equal(status.complete, false);
  const done = succeeded(await launch(t, f.phase('run')).done);
  assert.equal(done.complete, true); assert.equal(done.mutation_calls, 6);
  assert.equal(mutations(f.dest).length, 7); assert.equal(mutations(f.dest).filter(call => call.key === original.key).length, 1);
  assert(f.dest.calls.some(call => call.path.endsWith('/outcomes') && call.key === original.key));
  assert((await readFile(path)).equals(saved));
});

test('discussion CLI canonical collision remains a terminal refusal under explicit retry', async t => {
  const f = await prepared(t, destination => destination.seed(1001, 'Existing discussion', 'Retain me'));
  const before = structuredClone(f.dest.rows.get(1001));
  const result = succeeded(await launch(t, f.phase('run')).done, 1);
  assert.equal(result.stop_reason, 'terminal_refusal'); assert.equal(f.dest.rows.has(1002), false);
  assert.deepEqual(f.dest.rows.get(1001), before);
  const again = succeeded(await launch(t, [...f.phase('run'), '--retry-unresolved']).done, 1);
  assert.equal(again.mutation_calls, 0); assert.equal(mutations(f.dest).length, 1);
});

test('discussion CLI SIGTERM after dispatch preserves original custody and resumes through outcome recovery', async t => {
  const f = await prepared(t); let entered;
  const ready = new Promise(resolve => { entered = resolve; });
  f.dest.mode = 'wait'; f.dest.onMutation = entered;
  const running = launch(t, f.phase('run'));
  await Promise.race([ready, running.done.then(result => { throw new Error('Exited before dispatch: ' + result.stderr); })]);
  const path = join(f.workdir, 'batch-000001', 'step-000000.request.json'), saved = await readFile(path);
  running.child.kill('SIGTERM');
  const stopped = await running.done; assert.equal(stopped.code, 3, stopped.stderr); assert.equal(stopped.signal, null);
  assert(!(await readdir(f.workdir)).includes('migration.sender.lock'));
  assert(!(await readdir(join(f.workdir, 'batch-000001'))).includes('sender.lock'));
  f.dest.mode = null; f.dest.onMutation = null;
  assert.equal(succeeded(await launch(t, f.phase('run')).done).complete, true);
  assert.equal(mutations(f.dest).length, 7); assert((await readFile(path)).equals(saved));
});

test('discussion CLI SIGKILL retains sender locks while status recovers without automatic replay', async t => {
  const f = await prepared(t); let entered;
  const ready = new Promise(resolve => { entered = resolve; });
  f.dest.mode = 'wait'; f.dest.onMutation = entered;
  const running = launch(t, f.phase('run'));
  await Promise.race([ready, running.done.then(result => { throw new Error('Exited before dispatch: ' + result.stderr); })]);
  const path = join(f.workdir, 'batch-000001', 'step-000000.request.json'), saved = await readFile(path);
  running.child.kill('SIGKILL'); const killed = await running.done; assert.equal(killed.signal, 'SIGKILL');
  assert((await readdir(f.workdir)).includes('migration.sender.lock'));
  assert((await readdir(join(f.workdir, 'batch-000001'))).includes('sender.lock'));
  f.dest.mode = null; f.dest.onMutation = null;
  const status = succeeded(await launch(t, f.phase('status')).done, 3);
  assert.equal(status.owner_present, true); assert.equal(status.mutation_calls, 0); assert.equal(status.committed_observed, 1);
  const blocked = await launch(t, [...f.phase('run'), '--retry-unresolved']).done;
  assert.equal(blocked.code, 2); assert.match(errors(blocked).message, /sender_lock_retained/);
  assert.equal(mutations(f.dest).length, 1); assert.equal(f.dest.rows.has(1002), false);
  assert((await readFile(path)).equals(saved));
});

test('discussion CLI output loss after preparation retains a runnable independently pinned plan', async t => {
  const f = await fixture(t), stderr = output();
  assert.equal(await main(f.prepare, { stdout: brokenOutput(), stderr: stderr.stream }), 4);
  const retained = JSON.parse(stderr.text).retained_operation;
  assert.equal(retained.type, 'native_discussion_migration_prepared'); assert.equal(f.dest.calls.length, 0);
  const verified = await inspectNativeDiscussionMigration({ ...f.options, confirm: retained.plan_sha256 });
  assert.equal(verified.steps, 7);
});
