// Exercise orchestration and local custody reads here. Native fg is tested by
// scripts/e2e/suites/operator/workflow_supervisor.sh.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createController, nativeController } from '../../scripts/operator/workflow_supervisor.mjs';
import { argumentsFor, exitCode } from '../../scripts/fg_workflow_supervisor.mjs';
import { reconcile as reconcileWatch } from '../../scripts/operator/workflow_watch.mjs';
import { once as publishChecks } from '../../scripts/operator/workflow_check_publish.mjs';
const LINUX_WORKFLOW = { skip: process.platform !== 'linux' && 'requires explicit trusted-local Linux workflow profile' };

const watched = (state = 'observed_succeeded', owner = false) => ({ type: 'workflow_watch_status', schema_version: 1,
  read_only: true, owner_present: owner, records: [{ state }] });
const published = (pending = 0) => ({ type: 'workflow_check_status', schema_version: 1,
  authoritative_check: false, execution_retried: false, owner_present: false,
  runs: [{ jobs: 2, committed: 2 - pending, refused: 0, pending, unknown: pending }] });
async function fixture(t, overrides = {}) {
  const calls = [];
  const controller = createController({
    configuration: value => value,
    execute: async () => { throw new Error('FORBIDDEN execution during reconciliation'); },
    publish: async () => { throw new Error('FORBIDDEN publication during reconciliation'); },
    watchStatus: async () => watched('execution_unknown'),
    ...overrides,
    publicationStatus: async (publisher, checkpoint) => {
      calls.push(['publicationStatus', publisher]);
      return overrides.publicationStatus ? overrides.publicationStatus(publisher, checkpoint) : published();
    },
    reconcile: async (watch, options) => {
      calls.push(['reconcile', watch, options.timeoutMs]);
      return overrides.reconcile ? overrides.reconcile(watch, options) : watched();
    },
  });
  return { ...await savedSupervisor(t, controller), calls };
}

async function savedSupervisor(t, controller) {
  const root = await mkdtemp(join(tmpdir(), 'fg-supervisor-reconcile-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const state = join(root, 'supervisor'); await mkdir(state, { mode: 0o700 });
  const lanes = ['a', 'b'].map(name => ({ name, publisher: {
    schema: 'frankengit-workflow-check-publisher-v1',
    state_directory: join(root, name+'-publication'), principal_id: '5'.repeat(32),
    watch: { schema: 'frankengit-workflow-watch-v1', fg: join(root, 'fg'), storage_root: join(root, 'store'),
      tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32), repository_incarnation: '3'.repeat(32),
      object_format: 'sha1', ref_hex: Buffer.from('refs/heads/'+name).toString('hex'),
      workflow_directory_hex: Buffer.from('.github/workflows').toString('hex'),
      input_prefixes_hex: [Buffer.from('.github').toString('hex')], event: 'push', max_runs: 16,
      trust: 'selected-branch-host-execution', state_directory: join(root, name+'-watch'), run_parent: join(root, name+'-runs') }
  } }));
  const config = controller.configuration({ schema: 'frankengit-workflow-supervisor-v1', state_directory: state, lanes });
  const original = Buffer.from(JSON.stringify(config)+'\n');
  await writeFile(join(state, 'binding.json'), original, { mode: 0o600 });
  return { root, state, config, controller, original };
}

test('reconcile calls only saved watcher reconciliation and publication status across all lanes', async t => {
  const f = await fixture(t), result = await f.controller.reconcile(f.config);
  assert.equal(result.type, 'workflow_supervisor_reconciliation');
  const saved = JSON.parse(f.original).lanes;
  assert.deepEqual(f.calls.map(([operation, target]) => [operation, target]),
    saved.flatMap(({ publisher }) => [['reconcile', publisher.watch], ['publicationStatus', publisher]]));
  assert.deepEqual(result.lanes.map(r => r.name), ['a', 'b']);
  assert.ok(f.calls.filter(c => c[0] === 'reconcile').every(c => c[2] > 0 && c[2] <= 30000));
  for (const key of ['failed', 'pending', 'execution_retried', 'publication_submitted', 'locks_removed', 'authoritative_check']) assert.equal(result[key], false);
  assert.equal(exitCode(result), 0);
  assert.deepEqual(await readFile(join(f.state, 'binding.json')), f.original);
});

test('repeated reconciliation keeps watcher and publisher locks with their saved lanes', LINUX_WORKFLOW, async t => {
  const f = await savedSupervisor(t, await nativeController());
  const saved = JSON.parse(f.original).lanes;
  for (const { publisher } of saved) {
    await mkdir(publisher.watch.run_parent, { mode: 0o700 });
    for (const binding of [publisher.watch, publisher]) {
      await mkdir(binding.state_directory, { mode: 0o700 });
      await writeFile(join(binding.state_directory, 'binding.json'), JSON.stringify(binding)+'\n', { mode: 0o600 });
    }
  }
  // Opposite owners make a cross-lane read observable even with no saved runs.
  const locks = [join(saved[0].publisher.watch.state_directory, 'owner.lock'),
    join(saved[1].publisher.state_directory, 'owner.lock')];
  for (const path of locks) await mkdir(path, { mode: 0o700 });
  const owners = () => Promise.all(locks.map(async path => (await lstat(path)).ino));
  const before = await owners();
  for (let attempt = 0; attempt < 2; attempt++) {
    const result = await f.controller.reconcile(f.config);
    assert.equal(result.failed, false);
    assert.equal(result.pending, true);
    assert.equal(exitCode(result), 2);
    assert.deepEqual(result.lanes.map(row => [row.name, row.watcher.owner_present, row.publication_owner_present]),
      [['a', true, false], ['b', false, true]]);
    assert.equal(result.execution_retried, false);
    assert.equal(result.publication_submitted, false);
    assert.deepEqual(await owners(), before);
    assert.deepEqual(await readFile(join(f.state, 'binding.json')), f.original);
  }
});

test('retained supervisor, watcher and publisher owners remain pending and are not removed', async t => {
  const f = await fixture(t, { reconcile: async () => watched('observed_succeeded', true),
    publicationStatus: async () => ({ ...published(1), owner_present: true, recovery_owner_present: true }) });
  const lock = join(f.state, 'owner.lock'); await mkdir(lock, { mode: 0o700 });
  const before = await lstat(lock), result = await f.controller.reconcile(f.config);
  assert.equal(result.owner_present, true); assert.equal(result.pending, true); assert.equal(result.failed, false);
  assert.equal(exitCode(result), 2); assert.equal((await lstat(lock)).ino, before.ino);
  assert.ok(result.lanes.every(r => r.watcher.owner_present && r.publication_owner_present && r.recovery_owner_present));
});

test('one invalid lane does not conceal another valid lane and no source execution is attempted', async t => {
  const f = await fixture(t, { reconcile: async watch => {
    if (watch.state_directory.endsWith('a-watch')) throw new Error('original report corrupt');
    return watched('observed_failed');
  } });
  const result = await f.controller.reconcile(f.config);
  assert.match(result.lanes[0].error.message, /original report corrupt/);
  assert.equal(result.lanes[1].watcher.observed_failed, 1); assert.equal(result.failed, true);
  assert.equal(result.pending, true); assert.equal(exitCode(result), 1);
});

test('deadline during the binding read retains custody and starts no lane', async t => {
  const f = await fixture(t);
  let time = 1000;
  t.mock.method(performance, 'now', () => time);
  const pending = f.controller.reconcile(f.config, { readTimeoutMs: 15 });
  time += 15;
  await assert.rejects(pending, /reconciliation deadline/);
  assert.deepEqual(f.calls, []);
  assert.deepEqual(await readFile(join(f.state, 'binding.json')), f.original);
});

async function assertExpired(f, result) {
  assert.deepEqual(result.lanes.map(row => row.name), ['a', 'b']);
  assert.equal(result.lanes[0].watcher.observed_succeeded, 1);
  assert.equal(result.lanes[1].watcher, undefined);
  for (const row of result.lanes) {
    assert.equal(row.error.stage, 'reconciliation');
    assert.match(row.error.message, /reconciliation deadline/);
    assert.equal(row.publication, undefined);
  }
  assert.equal(result.pending, true); assert.equal(result.failed, true);
  assert.equal(result.publication_submitted, false); assert.equal(result.execution_retried, false);
  assert.equal(exitCode(result), 1);
  assert.deepEqual(await readFile(join(f.state, 'binding.json')), f.original);
}

test('deadline is shared across lanes and is not refreshed after an awaited read', async t => {
  let time = 1000;
  const f = await fixture(t, {
    reconcile: async () => {
      await new Promise(setImmediate);
      time += 11;
      return watched();
    },
  });
  // Keep real binding I/O, but charge a fixed part of the shared deadline
  // while it is outstanding. Host load must not select the expiry phase.
  t.mock.method(performance, 'now', () => time);
  const pending = f.controller.reconcile(f.config, { readTimeoutMs: 15 });
  time += 4;
  const result = await pending;
  assert.deepEqual(f.calls, [['reconcile', JSON.parse(f.original).lanes[0].publisher.watch, 11]]);
  await assertExpired(f, result);
});

test('publication custody scan receives the remaining reconciliation deadline', async t => {
  let time = 1000, remaining;
  const f = await fixture(t, {
    reconcile: async () => { time += 25; return watched(); },
    publicationStatus: async (_publisher, checkpoint) => {
      remaining = checkpoint();
      time += 15;
      checkpoint();
      return published();
    },
  });
  t.mock.method(performance, 'now', () => time);
  const result = await f.controller.reconcile(f.config, { readTimeoutMs: 40 });
  assert.equal(remaining, 15);
  const { publisher } = JSON.parse(f.original).lanes[0];
  assert.deepEqual(f.calls, [['reconcile', publisher.watch, 40], ['publicationStatus', publisher]]);
  await assertExpired(f, result);
});

test('pre-abort and changed or missing bindings never enter a backend', async t => {
  const f = await fixture(t), stop = new AbortController(); stop.abort(new Error('stop now'));
  await assert.rejects(f.controller.reconcile(f.config, { signal: stop.signal }), /stop now/);
  await assert.rejects(f.controller.reconcile({ ...f.config, lanes: f.config.lanes.slice(1) }), /configuration changed/);
  await rm(join(f.state, 'binding.json'));
  await assert.rejects(f.controller.reconcile(f.config), /original saved supervisor binding/);
  assert.equal(f.calls.length, 0);
});

for (const mode of ['once', 'serve']) {
  test(`pre-aborted supervisor ${mode} leaves unused custody available for the first real run`, async t => {
    const calls = [];
    const f = await fixture(t, {
      publish: async () => { calls.push('publish'); return published(); },
      execute: async () => {
        calls.push('execute');
        return { type: 'workflow_watch_idle', schema_version: 1, authoritative_check: false };
      },
    });
    const state = join(f.root, 'unused-supervisor');
    await mkdir(state, { mode: 0o700 });
    const config = { ...f.config, state_directory: state };
    const stop = new AbortController();
    stop.abort(null);
    const result = await f.controller[mode](config, { signal: stop.signal });
    assert.equal(result.stopped, true);
    assert.equal(result.failed, false);
    assert.deepEqual(result.lanes.map(row => row.skipped), ['stopped', 'stopped']);
    if (mode === 'serve') assert.equal(result.cycles, 0);
    assert.deepEqual(calls, []);
    assert.deepEqual(await readdir(state), []);

    const first = await f.controller.once({ ...config, lanes: config.lanes.slice(1) });
    assert.equal(first.failed, false);
    assert.equal(first.pending, false);
    assert.deepEqual(first.lanes.map(row => row.name), ['b']);
    assert.deepEqual(calls, ['publish', 'execute', 'publish']);
    assert.deepEqual(await readdir(state), ['binding.json']);
  });
}

for (const position of ['before', 'after']) {
  test(`publication custody cancellation ${position} execution stops the supervisor without failing`, LINUX_WORKFLOW, async t => {
    const stop = new AbortController(), calls = [];
    const f = await fixture(t, {
      publish: async (publisher, options) => {
        const stage = options.reconcileCompleted ? 'before' : 'after';
        calls.push(stage);
        if (stage === position && options.signal === stop.signal) {
          stop.abort(position === 'before' ? null : new Error('operator requested stop'));
        }
        return publishChecks(publisher, options);
      },
      execute: async () => {
        calls.push('execute');
        return { type: 'workflow_watch_result', schema_version: 1, authoritative_check: false,
          commit: 'a'.repeat(40), outcome: 'observed_succeeded' };
      },
    });
    const { watch } = f.config.lanes[0].publisher;
    await mkdir(watch.storage_root, { mode: 0o700 });
    await writeFile(watch.fg, '#!/bin/sh\nexit 97\n', { mode: 0o700 });
    for (const { publisher } of f.config.lanes) {
      for (const path of [publisher.state_directory, publisher.watch.state_directory, publisher.watch.run_parent]) {
        await mkdir(path, { mode: 0o700 });
      }
    }

    const mode = position === 'before' ? 'once' : 'serve';
    const result = await f.controller[mode](f.config, { signal: stop.signal });
    assert.deepEqual(calls, position === 'before' ? ['before'] : ['before', 'execute', 'after']);
    assert.equal(result.stopped, true);
    assert.equal(result.pending, true);
    assert.equal(result.failed, false);
    assert.equal(exitCode(result), 2);
    assert.equal(result.lanes[0].error, undefined);
    assert.equal(result.lanes[0].execution?.outcome, position === 'after' ? 'observed_succeeded' : undefined);
    assert.equal(result.lanes[0].execution?.commit, position === 'after' ? 'a'.repeat(40) : undefined);
    if (mode === 'serve') {
      assert.equal(result.cycles, 1);
      assert.deepEqual(result.quarantined, []);
    }
    assert.equal(result.lanes[1].skipped, 'stopped');
    assert.deepEqual(await readdir(f.state), ['binding.json']);
    assert.deepEqual(await readdir(f.config.lanes[0].publisher.state_directory), position === 'before' ? [] : ['binding.json']);
    assert.deepEqual(await readdir(f.config.lanes[1].publisher.state_directory), []);

    const restarted = await f.controller.once(f.config);
    assert.equal(exitCode(restarted), 0);
    assert.deepEqual(calls.slice(-6), ['before', 'execute', 'after', 'before', 'execute', 'after']);
  });
}

test('a publication custody error still fails a supervisor that is stopping', async t => {
  const stop = new AbortController();
  const f = await fixture(t, { publish: async () => {
    stop.abort(new Error('publisher custody changed'));
    throw new Error('publisher custody changed');
  } });
  const result = await f.controller.once(f.config, { signal: stop.signal });
  assert.equal(result.stopped, true);
  assert.equal(result.failed, true);
  assert.equal(exitCode(result), 1);
  assert.equal(result.lanes[0].error.stage, 'publication_before_execution');
  assert.equal(result.lanes[0].error.message, 'publisher custody changed');
  assert.equal(result.lanes[1].skipped, 'stopped');
  assert.deepEqual(await readdir(f.state), ['binding.json']);
});

test('a publisher cleanup failure attached to the stop reason still fails the supervisor', async t => {
  const stop = new AbortController();
  const reason = new Error('operator requested stop');
  const f = await fixture(t, { publish: async () => {
    stop.abort(reason);
    // The publisher annotates the original error if releasing its lock fails.
    reason.cleanup_error = 'Publisher owner lock changed';
    throw reason;
  } });
  const result = await f.controller.once(f.config, { signal: stop.signal });
  assert.equal(result.stopped, true);
  assert.equal(result.failed, true);
  assert.equal(exitCode(result), 1);
  assert.match(result.lanes[0].error.message, /Cleanup failed: Publisher owner lock changed/);
  assert.equal(result.lanes[1].skipped, 'stopped');
});

test('mid-operation cancellation stops new reads but preserves already completed observations', async t => {
  const stop = new AbortController(); let reads = 0;
  const f = await fixture(t, { reconcile: async () => { reads++; stop.abort(new Error('requested stop')); return watched(); } });
  const result = await f.controller.reconcile(f.config, { signal: stop.signal });
  assert.equal(reads, 1); assert.equal(result.lanes[0].watcher.observed_succeeded, 1);
  assert.equal(result.stopped, true); assert.equal(result.pending, true);
  assert.equal(result.failed, false); assert.equal(exitCode(result), 2);
  assert.ok(result.lanes.every(row => row.stopped && !row.error));
});

test('a genuine custody error wins over a concurrent stop', async t => {
  const stop = new AbortController();
  const f = await fixture(t, { reconcile: async () => {
    stop.abort(new Error('requested stop'));
    throw new Error('original report corrupt');
  } });
  const result = await f.controller.reconcile(f.config, { signal: stop.signal });
  assert.match(result.lanes[0].error.message, /original report corrupt/);
  assert.equal(result.lanes[1].stopped, true);
  assert.equal(result.stopped, true); assert.equal(result.failed, true); assert.equal(exitCode(result), 1);
});

test('CLI reconciliation requires consent and accepts only its applicable shared read budget', async () => {
  assert.deepEqual(argumentsFor(['reconcile', '--config', '/private/config', '--trusted-local', '--read-timeout-ms', '500']),
    { action: 'reconcile', config: '/private/config', options: { readTimeoutMs: 500 } });
  assert.throws(() => argumentsFor(['reconcile', '--config', '/private/config']), /trusted-local/);
  for (const flag of ['--max-publications', '--dispatch-timeout-ms', '--publication-timeout-ms', '--concurrency', '--max-cycles', '--interval-ms']) {
    assert.throws(() => argumentsFor(['reconcile', '--config', '/private/config', '--trusted-local', flag, '1']), /Invalid budget/);
  }
});

test('watcher reconciliation rejects pre-abort and unsupported budgets before custody I/O', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), watch = f.config.lanes[0].publisher.watch;
  const stop = new AbortController(); stop.abort(new Error('no read'));
  await assert.rejects(reconcileWatch(watch, { signal: stop.signal }), /no read/);
  for (const options of [{ timeoutMs: 0 }, { timeoutMs: 660001 }, { signal: {} }, { retry: true }]) {
    await assert.rejects(reconcileWatch(watch, options));
  }
});
