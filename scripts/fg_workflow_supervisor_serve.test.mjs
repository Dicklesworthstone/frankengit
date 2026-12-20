import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readdir, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createController } from './operator/workflow_supervisor.mjs';
import { argumentsFor, exitCode } from './fg_workflow_supervisor.mjs';

const published = extra => ({ type: 'workflow_check_status', schema_version: 1, authoritative_check: false,
  execution_retried: false, runs: [], ...extra });
const executed = outcome => ({ type: 'workflow_watch_result', schema_version: 1, authoritative_check: false,
  commit: 'a'.repeat(40), outcome: outcome ?? 'observed_succeeded' });
const idle = () => ({ type: 'workflow_watch_idle', schema_version: 1, authoritative_check: false,
  commit: 'a'.repeat(40), outcome: 'observed_succeeded' });
const tick = () => new Promise(resolve => setImmediate(resolve));
function deferred() { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; }
async function fixture(t, count = 3) {
  const root = await mkdtemp(join(tmpdir(), 'fg-supervisor-service-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const state = join(root, 'supervisor'); await mkdir(state, { mode: 0o700 });
  const config = { schema: 'frankengit-workflow-supervisor-v1', state_directory: state,
    lanes: Array.from({ length: count }, (_, index) => ({ name: `lane-${index}`, publisher: {
      schema: 'frankengit-workflow-check-publisher-v1', principal_id: '5'.repeat(32),
      state_directory: join(root, `publication-${index}`), watch: {
        schema: 'frankengit-workflow-watch-v1', fg: join(root, 'fg'), storage_root: join(root, `store-${index}`),
        tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32), repository_incarnation: '3'.repeat(32),
        object_format: 'sha1', ref_hex: Buffer.from(`refs/heads/lane-${index}`).toString('hex'),
        workflow_directory_hex: Buffer.from('.github/workflows').toString('hex'),
        input_prefixes_hex: [Buffer.from('.github').toString('hex')], event: 'push',
        state_directory: join(root, `watch-${index}`), run_parent: join(root, `runs-${index}`),
        max_runs: 128, trust: 'selected-branch-host-execution',
      },
    } })) };
  const calls = [], name = watch => Buffer.from(watch.ref_hex, 'hex').toString().split('/').at(-1);
  const backend = {
    configuration: value => structuredClone(value),
    async execute(watch) { calls.push(['execute', name(watch)]); return executed(); },
    async publish(publisher) { calls.push(['publish', name(publisher.watch)]); return published(); },
    async watchStatus() { return { type: 'workflow_watch_status', schema_version: 1, read_only: true, records: [] }; },
    async publicationStatus() { return published(); },
  };
  return { root, state, config, calls, name, backend, controller: createController(backend) };
}

test('independent stores run concurrently, bounded by the selected capacity', async t => {
  const f = await fixture(t, 5); let active = 0, peak = 0;
  f.backend.execute = async () => { active++; peak = Math.max(peak, active); await tick(); active--; return executed(); };
  const result = await f.controller.once(f.config, { concurrency: 2 });
  assert.equal(peak, 2); assert.equal(active, 0); assert.equal(result.failed, false); assert.equal(result.lanes.length, 5);
});

test('one store is reserved across publication and execution even with a larger pool', async t => {
  const f = await fixture(t, 4), busy = new Set(); let peak = 0;
  f.config.lanes[1].publisher.watch.storage_root = f.config.lanes[0].publisher.watch.storage_root;
  f.config.lanes[2].publisher.watch.storage_root = f.config.lanes[0].publisher.watch.storage_root;
  const operation = async watch => {
    assert.equal(busy.has(watch.storage_root), false);
    busy.add(watch.storage_root); peak = Math.max(peak, busy.size); await tick(); busy.delete(watch.storage_root);
  };
  f.backend.execute = async watch => { await operation(watch); return executed(); };
  f.backend.publish = async publisher => { await operation(publisher.watch); return published(); };
  const result = await f.controller.once(f.config, { concurrency: 4 });
  assert.equal(peak, 2); assert.equal(result.failed, false);
});

test('a busy store does not block admission of a later independent store', async t => {
  const f = await fixture(t), otherStarted = deferred(), release = deferred();
  f.config.lanes[1].publisher.watch.storage_root = f.config.lanes[0].publisher.watch.storage_root;
  f.backend.execute = async watch => {
    const name = f.name(watch); f.calls.push(['execute', name]);
    if (name === 'lane-0') await release.promise;
    if (name === 'lane-2') otherStarted.resolve();
    return executed();
  };
  const active = f.controller.once(f.config, { concurrency: 2 });
  await otherStarted.promise; assert.equal(f.calls.some(call => call[1] === 'lane-1'), false);
  release.resolve(); const result = await active;
  assert.equal(result.failed, false); assert.deepEqual(result.lanes.map(row => row.name), ['lane-0', 'lane-1', 'lane-2']);
});

test('unsafe containment stops admission and drains already active execution before returning', async t => {
  const f = await fixture(t, 4), both = deferred(), unsafe = deferred(), release = deferred();
  let entered = 0, drained = false, finished = false;
  f.backend.execute = async watch => {
    f.calls.push(['execute', f.name(watch)]); if (++entered === 2) both.resolve();
    await both.promise;
    if (f.name(watch) === 'lane-0') { unsafe.resolve(); throw Object.assign(new Error('owner forced'), { containment_unknown: true }); }
    await release.promise; drained = true; return executed();
  };
  const active = f.controller.once(f.config, { concurrency: 2 }).then(value => { finished = true; return value; });
  await unsafe.promise; await tick(); assert.equal(finished, false); assert.equal(entered, 2);
  assert.deepEqual(await readdir(f.state), ['binding.json', 'owner.lock']);
  release.resolve(); const result = await active;
  assert.equal(drained, true); assert.equal(result.containment_unknown, true);
  assert.equal(result.lanes[1].after, undefined); // No new publication after another owner becomes unsafe.
  assert.equal(result.lanes[2].skipped, 'containment_unknown'); assert.equal(result.lanes[3].skipped, 'containment_unknown');
  assert.deepEqual(await readdir(f.state), ['binding.json', 'owner.lock']);
});

test('a lane waiting in publication does not begin execution after another owner becomes unsafe', async t => {
  const f = await fixture(t, 2), first = deferred(), release = deferred();
  f.backend.publish = async publisher => {
    if (f.name(publisher.watch) === 'lane-1') { first.resolve(); await release.promise; }
    else { await first.promise; throw Object.assign(new Error('forced'), { containment_unknown: true }); }
    return published();
  };
  const active = f.controller.once(f.config, { concurrency: 2 }); await first.promise; await tick(); release.resolve();
  const result = await active;
  assert.equal(result.containment_unknown, true); assert.equal(f.calls.length, 0);
  assert.equal(result.lanes[1].blocked, true); assert.equal(result.lanes[1].execution, undefined);
});

test('cancellation stops queued lanes and drains all admitted owners', async t => {
  const f = await fixture(t, 4), stop = new AbortController(), both = deferred(), release = deferred(); let entered = 0;
  f.backend.execute = async (_watch, options) => {
    assert.equal(options.signal, stop.signal); if (++entered === 2) both.resolve();
    await release.promise; return executed('observed_stopped');
  };
  const active = f.controller.once(f.config, { concurrency: 2, signal: stop.signal });
  await both.promise; stop.abort(); release.resolve(); const result = await active;
  assert.equal(entered, 2); assert.equal(result.stopped, true); assert.equal(result.lanes[2].skipped, 'stopped');
  assert.ok(result.lanes.slice(0, 2).every(row => row.after === undefined));
  assert.deepEqual(await readdir(f.state), ['binding.json']);
});

test('continuous polling rotates admission order fairly and returns a bounded latest snapshot', async t => {
  const f = await fixture(t), reports = [];
  const result = await f.controller.serve(f.config, { maxCycles: 3, intervalMs: 1, onCycle: row => reports.push(row) });
  assert.deepEqual(f.calls.filter(call => call[0] === 'execute').map(call => call[1]),
    ['lane-0', 'lane-1', 'lane-2', 'lane-1', 'lane-2', 'lane-0', 'lane-2', 'lane-0', 'lane-1']);
  assert.deepEqual(reports.map(row => row.cycle), [1, 2, 3]); assert.equal(result.cycles, 3);
  assert.equal(result.type, 'workflow_supervisor_service'); assert.equal(result.failed, false);
  assert.equal(Object.hasOwn(result, 'history'), false); assert.equal(result.authoritative_check, false);
  assert.deepEqual(await readdir(f.state), ['binding.json']);
});

test('unchanged revisions remain native idle observations, never supervisor-manufactured executions', async t => {
  const f = await fixture(t, 1); let calls = 0;
  f.backend.execute = async () => ++calls === 1 ? executed() : idle();
  const result = await f.controller.serve(f.config, { maxCycles: 2, intervalMs: 1 });
  assert.equal(result.lanes[0].execution.type, 'workflow_watch_idle'); assert.equal(result.execution_retried, false);
});

test('lane exceptions are quarantined while healthy branches continue across cycles', async t => {
  const f = await fixture(t, 2); let brokenAttempts = 0;
  f.backend.execute = async watch => {
    f.calls.push(['execute', f.name(watch)]);
    if (f.name(watch) === 'lane-0') { brokenAttempts++; throw new Error('ambiguous execution needs reconciliation'); }
    return executed();
  };
  const result = await f.controller.serve(f.config, { maxCycles: 4, intervalMs: 1 });
  assert.equal(brokenAttempts, 1); assert.equal(f.calls.filter(call => call[0] === 'execute' && call[1] === 'lane-1').length, 4);
  assert.deepEqual(result.quarantined, ['lane-0']); assert.equal(result.lanes[0].skipped, 'recovery_required');
  assert.equal(result.failed, true); assert.equal(exitCode(result), 1);
});

test('read-only observation failures retry and a successful observation resets their budget', async t => {
  const f = await fixture(t, 1), cycles = [];
  let observations = 0;
  f.backend.execute = async () => {
    if (++observations % 3 !== 0) throw Object.assign(new Error('source read unavailable'), { phase: 'observation' });
    return idle();
  };
  const result = await f.controller.serve(f.config, {
    maxCycles: 6, intervalMs: 1, onCycle: row => cycles.push(row.lanes[0]),
  });
  assert.deepEqual(cycles.map(row => row.error?.phase ?? row.execution.type), [
    'observation', 'observation', 'workflow_watch_idle', 'observation', 'observation', 'workflow_watch_idle',
  ]);
  assert.equal(observations, 6);
  assert.equal(f.calls.filter(call => call[0] === 'publish').length, 8);
  assert.deepEqual(result.quarantined, []);
  assert.equal(result.pending, false);
  assert.equal(result.failed, true);
  assert.equal(result.execution_retried, false);
});

test('persistent read-only observation failure exhausts the affected lane without starving another', async t => {
  const f = await fixture(t, 2);
  f.backend.execute = async watch => {
    const name = f.name(watch);
    f.calls.push(['execute', name]);
    if (name === 'lane-0') throw Object.assign(new Error('source read unavailable'), { phase: 'observation' });
    return idle();
  };
  const result = await f.controller.serve(f.config, { maxCycles: 4, intervalMs: 1 });
  assert.equal(f.calls.filter(call => call[0] === 'execute' && call[1] === 'lane-0').length, 3);
  assert.equal(f.calls.filter(call => call[0] === 'execute' && call[1] === 'lane-1').length, 4);
  assert.deepEqual(result.quarantined, ['lane-0']);
  assert.equal(result.lanes[0].skipped, 'recovery_required');
  assert.equal(result.pending, true);
});

test('the observation phase cannot authorize replay after a publication failure', async t => {
  const f = await fixture(t, 1);
  let publications = 0;
  f.backend.publish = async () => {
    if (++publications === 2) throw Object.assign(new Error('unknown publication'), { phase: 'observation' });
    return published();
  };
  const result = await f.controller.serve(f.config, { maxCycles: 3, intervalMs: 1 });
  assert.equal(result.cycles, 1);
  assert.equal(publications, 2);
  assert.deepEqual(result.quarantined, ['lane-0']);
  assert.equal(result.lanes[0].error.stage, 'publication_after_execution');
});

test('a source read followed by owner cleanup failure cannot spend a transient retry', async t => {
  const f = await fixture(t, 2), reports = [];
  let attempts = 0;
  f.backend.execute = async watch => {
    if (f.name(watch) === 'lane-1') return idle();
    attempts++;
    throw Object.assign(new Error('read interrupted'), { phase: 'observation', cleanup_error: 'owner changed' });
  };
  const result = await f.controller.serve(f.config, { maxCycles: 3, intervalMs: 1, onCycle: row => reports.push(row) });
  assert.equal(attempts, 1);
  assert.equal(reports[0].lanes[0].error.cleanup_failed, true);
  assert.match(reports[0].lanes[0].error.message, /read interrupted.*owner changed/);
  assert.equal(reports[1].lanes[0].skipped, 'recovery_required');
  assert.equal(reports[2].lanes[1].execution.type, 'workflow_watch_idle');
  assert.deepEqual(result.quarantined, ['lane-0']);
  assert.equal(exitCode(result), 1);
});

test('after the watcher finishes, a cleanup error preserves the run ID and blocks publication', async t => {
  const f = await fixture(t, 1), id = '5'.repeat(64);
  f.backend.execute = async () => {
    throw Object.assign(new Error('owner changed'), {
      retained_observation: { ...executed('observed_failed'), id, native_directory: '/private/run' },
    });
  };
  const result = await f.controller.serve(f.config, { maxCycles: 3, intervalMs: 1 });
  const [lane] = result.lanes;
  assert.equal(lane.execution.watch_id, id);
  assert.equal(lane.execution.outcome, 'observed_failed');
  assert.equal(lane.error.stage, 'execution');
  assert.equal(lane.blocked, true); assert.equal(lane.after, undefined);
  assert.equal(result.cycles, 1); assert.equal(result.failed, true);
  assert.ok(!JSON.stringify(result).includes('/private'));
  assert.deepEqual(f.calls, [['publish', 'lane-0']]);
});

for (const stage of ['before', 'after']) test('publisher cleanup preserves only validated ' + stage + ' counts', async t => {
  const f = await fixture(t, 1);
  let calls = 0;
  const operation = published({ runs: [{ jobs: 2, committed: 1, pending: 1, refused: 0, unknown: 1, key: 'private-key' }] });
  f.backend.publish = async () => {
    if (++calls === 1 && stage === 'after') return published();
    throw Object.assign(new Error('publication release'), { retained_operation: operation });
  };
  const result = await f.controller.once(f.config);
  const [lane] = result.lanes;
  assert.equal(lane[stage].committed, 1); assert.equal(lane[stage].unknown, 1);
  assert.equal(lane.error.stage, 'publication_' + stage + '_execution');
  assert.equal(result.pending, true); assert.equal(result.failed, true);
  assert.equal(f.calls.length, stage === 'after' ? 1 : 0);
  assert.ok(!JSON.stringify(result).includes('private-key'));
  operation.runs[0].committed = 3;
  calls = 0;
  const malformed = await f.controller.once(f.config);
  assert.equal(malformed.lanes[0][stage], undefined);
  assert.equal(malformed.lanes[0].error.message, 'publication release');
  assert.equal(malformed.failed, true);
});

test('a changed supervisor lock preserves the completed cycle alongside the release failure', async t => {
  const f = await fixture(t, 1);
  f.backend.execute = async () => {
    await mkdir(join(f.state, 'owner.lock', 'held'));
    return { ...executed(), id: 'c'.repeat(64) };
  };
  await assert.rejects(f.controller.once(f.config), error => {
    assert.match(error.message, /ENOTEMPTY|EEXIST/);
    assert.equal(error.retained_operation.lanes[0].execution.watch_id, 'c'.repeat(64));
    assert.equal(error.retained_operation.lanes[0].after.committed, 0);
    return true;
  });
  await assert.rejects(f.controller.once(f.config), { code: 'EEXIST' });
  assert.deepEqual(await readdir(join(f.state, 'owner.lock')), ['held']);
});

test('report loss and owner cleanup failure retain both causes and the unmodified cycle', async t => {
  const f = await fixture(t, 1);
  await assert.rejects(f.controller.serve(f.config, { maxCycles: 2, intervalMs: 1, async onCycle(row) {
    row.lanes.length = 0;
    await mkdir(join(f.state, 'owner.lock', 'held'));
    throw Object.freeze(new Error('broken output'));
  } }), error => {
    assert.equal(error.message, 'broken output');
    assert.match(error.cleanup_error, /ENOTEMPTY|EEXIST/);
    assert.equal(error.retained_operation.cycle, 1);
    assert.equal(error.retained_operation.lanes[0].execution.outcome, 'observed_succeeded');
    return true;
  });
  assert.equal(f.calls.length, 3);
  assert.deepEqual(await readdir(join(f.state, 'owner.lock')), ['held']);
});

test('a failed final CLI write still reports the completed read-only result on stderr', async t => {
  const f = await fixture(t, 1), path = join(f.root, 'supervisor.json');
  const { publisher } = f.config.lanes[0];
  await mkdir(publisher.state_directory, { mode: 0o700 });
  await mkdir(publisher.watch.state_directory, { mode: 0o700 });
  await writeFile(path, JSON.stringify(f.config), { mode: 0o600 });
  const cli = new URL('./fg_workflow_supervisor.mjs', import.meta.url);
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import { main, reportCliFailure } from ${JSON.stringify(cli.href)};
    process.stdout.write = () => { throw new Error('controlled output loss'); };
    await main(['status', '--config', process.argv[1]]).catch(reportCliFailure);
  `, path], { encoding: 'utf8', timeout: 5000 });
  assert.equal(child.status, 1, child.stderr);
  assert.equal(child.stdout, '');
  const diagnostic = JSON.parse(child.stderr);
  assert.equal(diagnostic.type, 'workflow_supervisor_error');
  assert.equal(diagnostic.message, 'controlled output loss');
  assert.equal(diagnostic.retained_operation.type, 'workflow_supervisor_status');
  assert.equal(diagnostic.retained_operation.read_only, true);
  assert.equal(diagnostic.retained_operation.lanes[0].watcher.records, 0);
  assert.deepEqual(await readdir(f.state), []);
});
test('a bounded CLI failure preserves both errors even when a full cycle exceeds the stderr budget', () => {
  const cli = new URL('./fg_workflow_supervisor.mjs', import.meta.url);
  for (const size of [16, 1024 * 1024]) {
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import { reportCliFailure } from ${JSON.stringify(cli.href)};
      reportCliFailure(Object.assign(new Error('output failed'), {
        cleanup_error: 'owner changed', retained_operation: { detail: 'x'.repeat(${size}) },
      }));
    `], { encoding: 'utf8', timeout: 5000 });
    assert.equal(child.status, 1, child.stderr);
    assert.ok(Buffer.byteLength(child.stderr) <= 1024 * 1024);
    const value = JSON.parse(child.stderr);
    assert.equal(value.message, 'output failed'); assert.equal(value.cleanup_error, 'owner changed');
    if (size === 16) assert.equal(value.retained_operation.detail, 'x'.repeat(size));
    else {
      assert.equal(value.retained_operation, undefined);
      assert.equal(value.retained_operation_exceeds_limit, true);
    }
  }
});

test('an unknown publication is not implicitly resumed during subsequent polling', async t => {
  const f = await fixture(t, 2); let attempts = 0;
  f.backend.publish = async publisher => {
    if (f.name(publisher.watch) !== 'lane-0') return published();
    attempts++; return published({ runs: [{ jobs: 1, committed: 0, refused: 0, pending: 1, unknown: 1 }] });
  };
  const result = await f.controller.serve(f.config, { maxCycles: 3, intervalMs: 1 });
  assert.equal(attempts, 1); assert.deepEqual(result.quarantined, ['lane-0']); assert.equal(result.pending, true);
  assert.equal(exitCode(result), 2);
});

test('known publication backpressure can clear on a later cycle without quarantine', async t => {
  const f = await fixture(t, 1); let attempts = 0;
  f.backend.publish = async () => published({ limit_reached: ++attempts === 1 });
  const result = await f.controller.serve(f.config, { maxCycles: 2, intervalMs: 1 });
  assert.equal(result.cycles, 2); assert.deepEqual(result.quarantined, []); assert.equal(result.pending, false);
  assert.equal(f.calls.filter(call => call[0] === 'execute').length, 1);
});

test('service exits instead of busy-looping when every lane needs explicit recovery', async t => {
  const f = await fixture(t, 1); f.backend.execute = async () => { throw new Error('reconcile'); };
  const result = await f.controller.serve(f.config, { intervalMs: 1 });
  assert.equal(result.cycles, 1); assert.deepEqual(result.quarantined, ['lane-0']); assert.equal(result.failed, true);
});

test('ordinary workflow failures are observed, published and not quarantined', async t => {
  const f = await fixture(t, 1); f.backend.execute = async () => executed('observed_failed');
  const result = await f.controller.serve(f.config, { intervalMs: 1, maxCycles: 3 });
  assert.equal(result.cycles, 3); assert.equal(result.failed, true); assert.deepEqual(result.quarantined, []);
  assert.equal(f.calls.length, 6);
});

test('service keeps ownership across reporting and waits before admitting another cycle', async t => {
  const f = await fixture(t, 1), reported = deferred(), release = deferred(); let count = 0;
  const active = f.controller.serve(f.config, { intervalMs: 1, maxCycles: 2, onCycle: async () => {
    if (++count === 1) { reported.resolve(); await release.promise; }
  } });
  await reported.promise; await tick(); assert.equal(f.calls.length, 3);
  await assert.rejects(f.controller.once(f.config), { code: 'EEXIST' });
  release.resolve(); await active; assert.equal(f.calls.length, 6);
});

test('reporter mutations cannot forge containment or change service outcomes', async t => {
  const f = await fixture(t, 1);
  f.backend.execute = async () => {
    throw Object.assign(new Error('forced source observation'), { phase: 'observation', containment_unknown: true });
  };
  const result = await f.controller.serve(f.config, { maxCycles: 2, intervalMs: 1, onCycle: row => {
    row.containment_unknown = false; row.failed = false; row.lanes.length = 0;
  } });
  assert.equal(result.containment_unknown, true); assert.equal(result.failed, true); assert.equal(result.lanes.length, 1);
  assert.equal(result.cycles, 1);
  assert.deepEqual(result.quarantined, ['lane-0']);
  assert.deepEqual(await readdir(f.state), ['binding.json', 'owner.lock']);
});

test('reporter failure preserves an already latched unknown containment lock', async t => {
  const f = await fixture(t, 1);
  f.backend.execute = async () => { throw Object.assign(new Error('forced'), { containment_unknown: true }); };
  await assert.rejects(f.controller.serve(f.config, { onCycle() { throw new Error('broken output pipe'); } }), /broken output/);
  assert.deepEqual(await readdir(f.state), ['binding.json', 'owner.lock']);
});

test('reporter failure after contained work stops the service without erasing native history', async t => {
  const f = await fixture(t, 1);
  await assert.rejects(f.controller.serve(f.config, { onCycle() { throw new Error('broken output pipe'); } }), /broken output/);
  assert.equal(f.calls.length, 3); assert.deepEqual(await readdir(f.state), ['binding.json']);
});

test('service cancellation interrupts the polling sleep without a new cycle', async t => {
  const f = await fixture(t, 1), stop = new AbortController();
  const result = await f.controller.serve(f.config, { intervalMs: 3_600_000, signal: stop.signal,
    onCycle() { setImmediate(() => stop.abort()); } });
  assert.equal(result.cycles, 1); assert.equal(result.stopped, true); assert.equal(f.calls.length, 3);
  assert.deepEqual(await readdir(f.state), ['binding.json']);
});

test('pre-cancelled service admits no work and reports zero cycles', async t => {
  const f = await fixture(t), stop = new AbortController(); stop.abort();
  const result = await f.controller.serve(f.config, { signal: stop.signal });
  assert.equal(result.cycles, 0); assert.equal(result.stopped, true); assert.equal(f.calls.length, 0); assert.equal(exitCode(result), 2);
});

test('service rejects unbounded or malformed scheduling controls before custody changes', async t => {
  const f = await fixture(t, 1);
  for (const options of [{ concurrency: 17 }, { concurrency: 0 }, { concurrency: 1.5 }, { intervalMs: 0 },
    { intervalMs: 3_600_001 }, { maxCycles: -1 }, { maxCycles: 1_000_001 }, { onCycle: true }, { discover: true }]) {
    await assert.rejects(f.controller.serve(f.config, options));
  }
  assert.deepEqual(await readdir(f.state), []); assert.equal(f.calls.length, 0);
});

test('CLI accepts bounded service controls and requires explicit execution trust', () => {
  const selected = argumentsFor(['serve', '--config', '/config', '--trusted-local', '--concurrency', '4',
    '--interval-ms', '100', '--max-cycles', '0']);
  assert.equal(selected.action, 'serve');
  assert.deepEqual(selected.options, { concurrency: 4, intervalMs: 100, maxCycles: 0 });
  assert.throws(() => argumentsFor(['serve', '--config', '/config']), /trusted-local/);
  for (const args of [
    ['serve', '--config', '/config', '--trusted-local', '--concurrency', '17'],
    ['serve', '--config', '/config', '--trusted-local', '--interval-ms', '0'],
    ['serve', '--config', '/config', '--trusted-local', '--max-cycles', '01'],
    ['once', '--config', '/config', '--trusted-local', '--interval-ms', '10'],
    ['status', '--config', '/config', '--concurrency', '1'],
  ]) assert.throws(() => argumentsFor(args));
});

test('containment is fenced in the failing await continuation, before another ready lane can launch', async t => {
  const f = await fixture(t, 2);
  f.backend.publish = async publisher => {
    if (f.name(publisher.watch) === 'lane-0') throw Object.assign(new Error('forced'), { containment_unknown: true });
    return published();
  };
  const result = await f.controller.once(f.config, { concurrency: 2 });
  assert.equal(result.containment_unknown, true); assert.equal(f.calls.length, 0);
  assert.equal(result.lanes[1].execution, undefined);
});
