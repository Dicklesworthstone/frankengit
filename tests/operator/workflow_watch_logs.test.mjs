// Real operator process/file paths with an explicitly substituted native-schema
// peer, not fg. Offline reconciliation must not need that peer or source storage.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rename, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configuration, once, reconcile, status, serve, dispatchReport } from '../../scripts/operator/workflow_watch.mjs';
import { markerMatches } from '../../scripts/operator/workflow_attempt_report.mjs';
import { watchConfig, intentFor, encode, hex, sha256, nativeReport, attemptMarker } from './fixtures/workflow_log_native.mjs';
import { artifactBindCommand, artifactListCommand, artifactVerifyCommand, artifactDownloadCommand } from '../../scripts/operator/workflow_artifact_download.mjs';
import { nativeController } from '../../scripts/operator/workflow_supervisor.mjs';
const LINUX_WORKFLOW = { skip: process.platform !== 'linux' && 'requires explicit trusted-local Linux workflow profile' };

async function fixture(t, format = 'sha1', event = 'push', options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'fg-operator-logs-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const dir of ['state', 'store', 'runs', 'artifacts']) await mkdir(join(root, dir), { mode: 0o700 });
  const raw = watchConfig(root, format, event);
  if (options.files) raw.artifacts.selections = [{ workflow_path_hex: hex('ci/build.yml'), job_id: 'build', output_path_hex: hex('dist/result') }];
  const config = configuration(raw), peer = new URL('./fixtures/workflow_log_native.mjs', import.meta.url).href;
  await writeFile(config.fg, `#!${process.execPath}\nimport { runPeer } from ${JSON.stringify(peer)};\nawait runPeer(process.argv.slice(2));\n`, { mode: 0o700 });
  await writeFile(join(root, 'control.json'), encode({ config, ...options }), { mode: 0o600 });
  const lines = async name => (await readFile(join(root, name), 'utf8')).trim().split('\n').filter(Boolean).map(JSON.parse);
  const intent = intentFor(config), batch = join(config.run_parent, `dispatch-${intent.run_id}`);
  return { root, config, intent, batch, lines,
    report: async () => JSON.parse(await readFile(join(batch, 'report.json'))),
    marker: async report => readFile(join(batch, `workflow-${report.runs[0].run_id}`, 'attempt.json')) };
}
for (const format of ['sha1', 'sha256']) for (const event of ['push', 'workflow_dispatch']) {
  test(`${format}/${event}: logs-only dispatch settles, binds original marker and never redispatches the same commit`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t, format, event), result = await once(f.config), report = await f.report(), marker = await f.marker(report);
    assert.equal(result.outcome, 'observed_succeeded'); assert.equal(result.authoritative_check, false);
    assert.equal(report.plan.artifact_contract.log_capture.schema_version, 1);
    assert.deepEqual(report.plan.artifact_contract.selections, []);
    assert.equal(report.runs[0].artifact_logs[0].logs[1].payload_bytes, 0);
    assert.equal(Object.hasOwn(JSON.parse(marker), 'artifact_logs'), false);
    markerMatches(JSON.parse(marker), report.runs[0]);
    assert.equal((await once(f.config)).reason, 'commit_already_observed');
    assert.equal((await f.lines('dispatches.ndjson')).length, 1);
    const dispatch = (await f.lines('calls.ndjson')).filter(args => args[1] === 'dispatch');
    assert.equal(dispatch.length, 1); assert.equal(dispatch[0].filter(a => a === '--artifact-logs').length, 1);
    assert.deepEqual(await f.marker(report), marker);
  });
}
for (const format of ['sha1', 'sha256']) {
  test(`${format}: lost reply reconciles logs offline without source, artifact root or executable`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t, format, 'push', { drop_reply: true });
    await assert.rejects(once(f.config), /Dispatch unresolved/);
    assert.equal((await status(f.config)).records[0].state, 'execution_unknown');
    const report = await f.report(), marker = await f.marker(report), calls = await f.lines('calls.ndjson');
    for (const path of [f.config.storage_root, f.config.artifacts.root, f.config.fg]) await rename(path, `${path}-offline`);
    const result = await reconcile(f.config);
    assert.equal(result.records[0].state, 'observed_succeeded');
    const receiptPath = join(f.config.state_directory, `result-${f.intent.id}.json`), before = await readFile(receiptPath);
    assert.equal(JSON.parse(before).report_sha256, sha256(encode(report)));
    await reconcile(f.config);
    assert.deepEqual(await readFile(receiptPath), before); assert.deepEqual(await f.marker(report), marker);
    assert.deepEqual(await f.lines('calls.ndjson'), calls); assert.equal((await f.lines('dispatches.ndjson')).length, 1);
  });
}
test('corrupt log evidence blocks settlement, replay and publication preparation', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 'push', { corrupt_log: true });
  await assert.rejects(once(f.config), /differs from the executed stream/);
  await assert.rejects(reconcile(f.config), /differs from the executed stream/);
  await assert.rejects(once(f.config), /original execution is unresolved/);
  assert.equal((await status(f.config)).records[0].state, 'execution_unknown');
  assert.equal((await f.lines('dispatches.ndjson')).length, 1);
  assert.equal((await readdir(f.config.state_directory)).some(name => name.startsWith('result-')), false);
  const corrupted = await f.report();
  assert.throws(() => dispatchReport(f.config, f.intent, corrupted), /differs from the executed stream/);
});
test('changing log capture cannot reuse an already-bound file-capture namespace', LINUX_WORKFLOW, async t => {
  const f = await fixture(t, 'sha1', 'push', { files: true }); await once(f.config);
  const before = await f.lines('calls.ndjson');
  await assert.rejects(once({ ...f.config, artifacts: { ...f.config.artifacts, capture_logs: false } }), /configuration changed/);
  assert.deepEqual(await f.lines('calls.ndjson'), before);
});
for (const [outcome, stopped, expected] of [['failed', false, 'observed_failed'], ['cancelled', true, 'observed_stopped'], ['timed_out', true, 'observed_stopped'], ['output_limit', true, 'observed_stopped']]) {
  test(`${outcome}: diagnostic logs survive offline reconciliation without upgrading the result`, LINUX_WORKFLOW, async t => {
    const f = await fixture(t, 'sha256', 'push', { outcome, stopped, drop_reply: true });
    await assert.rejects(once(f.config), /Dispatch unresolved/);
    const report = await f.report();
    assert.equal(report.runs[0].artifact_logs[0].observed_job_outcome, outcome);
    assert.equal((await reconcile(f.config)).records[0].state, expected);
    assert.equal((await once(f.config)).reason, 'commit_already_observed');
    assert.equal((await f.lines('dispatches.ndjson')).length, 1);
  });
}
test('continuous polling preserves one log-producing dispatch across idle polls', LINUX_WORKFLOW, async t => {
  const f = await fixture(t), observed = [];
  const result = await serve(f.config, { maxPolls: 2, pollMs: 100, onObservation: row => observed.push(row) });
  assert.equal(result.runs, 1); assert.equal(result.idle_polls, 1); assert.equal(result.execution_retried, false);
  assert.equal(observed[0].outcome, 'observed_succeeded'); assert.equal((await f.lines('dispatches.ndjson')).length, 1);
});

// Native-schema fixture with a complete close record but no watcher reply.
// Real producer, authenticated transport and both formats run in operator/workflow.
async function retainedArtifacts(t, { skippedFirst = false, fileBytes = 4 } = {}) {
  const { config, intent, root } = await fixture(t, 'sha256', 'push', { files: true });
  const { batch, childDirectory, report } = nativeReport(config, intent);
  const run = report.runs[0];
  run.artifacts[0].outputs[0].payload_bytes = fileBytes;
  run.source_rcr = report.plan.source_rcr = 'frankengit/rcr/v1/v1.0/alg:2/' + '5'.repeat(64);
  if (skippedFirst) {
    run.execution.jobs.unshift({ id: 'ignored', outcome: 'skipped', steps: [], failure: null });
    run.execution.succeeded = false; // The inner bit requires every job to succeed.
  }
  const marker = attemptMarker(run);
  const { type, state, execution_plan, ...producer } = marker;
  const identity = { schema_version: 1, producer, job_id_hex: hex('build'), attempt_sha256: sha256(encode(marker)),
    workflow_graph_sha256: '6'.repeat(64), workflow_source_sha256: '8'.repeat(64),
    build_input_capsule_id: sha256('capsule'), check_receipt_id: sha256('check'),
    job_success_asserted: false, cache_reuse_authorized: false };
  const logs = { type: 'trusted_workflow_log_receipt', manifest_id_sha256: sha256('log-manifest'),
    manifest: { ...identity, type: 'trusted_workflow_log_provenance', observed_job_outcome: 'succeeded', logs: run.artifact_logs[0].logs } };
  const save = (dir, name, value) => writeFile(join(dir, name), encode(value), { mode: 0o600 });
  await mkdir(batch, { mode: 0o700 }); await mkdir(childDirectory, { mode: 0o700 });
  await save(root, 'watch.json', config);
  await save(config.state_directory, 'binding.json', config);
  await save(config.state_directory, 'intent-' + intent.id + '.json', intent);
  await save(config.state_directory, 'started-' + intent.id + '.json', {
    schema: 'frankengit-workflow-watch-start-v1', intent_sha256: sha256(encode(intent)) });
  await save(batch, 'report.json', report);
  await save(batch, 'finalization.json', { type: 'workflow_dispatch_finalization', schema_version: 1,
    node_closed: true, report_sha256: sha256(encode(report)) });
  await save(childDirectory, 'attempt.json', marker);
  const receipt = value => save(childDirectory, skippedFirst ? 'job-001-logs.json' : 'job-000-logs.json', value);
  await receipt(logs);
  const file = { type: 'trusted_workflow_artifact_receipt', manifest_id_sha256: run.artifacts[0].manifest_id_sha256,
    manifest: { ...identity, type: 'trusted_workflow_artifact_provenance', outputs: run.artifacts[0].outputs } };
  await save(childDirectory, skippedFirst ? 'job-001-artifacts.json' : 'job-000-artifacts.json', file);
  const args = ['--watch-config', join(root, 'watch.json'), '--watch-id', intent.id];
  return { args, config, root, batch, report, save, receipt, logs, file, marker, childDirectory };
}

async function bindingFixture(t, fileBytes) {
  const f = await retainedArtifacts(t, { skippedFirst: true, fileBytes });
  const { args, config, root, save } = f;
  await reconcile(config);
  const { items: [file, log] } = await artifactListCommand(args);
  const { artifacts, ...base } = config;
  const consumer = { ...base, ref_hex: hex('refs/heads/package'),
    state_directory: join(root, 'package-state'), run_parent: join(root, 'package-runs') };
  for (const dir of [consumer.state_directory, consumer.run_parent]) await mkdir(dir, { mode: 0o700 });
  await save(root, 'consumer.json', consumer);
  const output = join(root, 'bound.json');
  const bind = [...args, '--select', file.selector, '--consumer-config', join(root, 'consumer.json'),
    '--artifact-root', artifacts.root, '--workflow-path-hex', hex('ci/package.yml'), '--consumer-job', 'package',
    '--destination-hex', 'ff2f62', '--output', output];
  return { ...f, consumer, output, bind, log };
}
test('bind a pinned file offline into a new consumer without opening its payload or starting a job', LINUX_WORKFLOW, async t => {
  const { root, config, consumer, output, bind, args } = await bindingFixture(t);
  for (const path of [config.storage_root, config.artifacts.root, config.fg]) await rename(path, path + '-offline');
  const original = await readFile(args[1]);
  const result = await artifactBindCommand(bind);
  const input = { workflow_path_hex: hex('ci/package.yml'), consumer_job_id: 'package',
    producer_manifest_id_sha256: sha256('file-manifest'), artifact_id_sha256: sha256('file-id'),
    output_path_hex: hex('dist/result'), destination_hex: 'ff2f62' };
  const bytes = await readFile(output);
  assert.deepEqual(bytes, encode(configuration({ ...consumer, artifacts: {
    root: config.artifacts.root, selections: [], retained_inputs: [input] } })));
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  assert.equal(result.configuration_sha256, sha256(bytes));
  assert.deepEqual(result.retained_input, input);
  assert.equal(result.watch_id, args[3]);
  for (const key of ['payload_sha256_verified', 'execution_performed', 'canonical_repository_published',
    'job_success_asserted', 'cache_reuse_authorized', 'provenance_authenticated']) assert.equal(result[key], false, key);
  await assert.rejects(artifactBindCommand(bind), /artifact_output_exists/);
  assert.deepEqual(await readFile(output), bytes);
  const another = join(root, 'again.json');
  await artifactBindCommand([...bind.slice(0, -1), another]);
  assert.deepEqual(await readFile(another), bytes);
  assert.deepEqual(await readFile(args[1]), original);
  assert.deepEqual(await readFile(join(root, 'consumer.json')), encode(consumer));
  assert.deepEqual(await readdir(consumer.state_directory), []);
  assert.deepEqual(await readdir(consumer.run_parent), []);
});
test('binding rejects stream selectors, scope drift, aliases, stale reports and substituted file receipts', LINUX_WORKFLOW, async t => {
  const { root, config, consumer, output, bind, log, save, childDirectory, file } = await bindingFixture(t);
  const set = (flag, value) => bind.includes(flag) ? bind.with(bind.indexOf(flag) + 1, value) : [...bind, flag, value];
  await assert.rejects(artifactBindCommand(bind, { signal: AbortSignal.abort() }), /bind_cancelled/);
  await assert.rejects(artifactBindCommand([...bind, '--select', log.selector]), /arguments_invalid/);
  await assert.rejects(artifactBindCommand(set('--select', log.selector)), /file_required/);
  await assert.rejects(artifactBindCommand(set('--select', sha256('other') + '.0')), /selector_invalid/);
  await assert.rejects(artifactBindCommand(set('--artifact-root', join(root, 'other'))), /scope_mismatch/);
  for (const path of [config.fg, config.state_directory, consumer.state_directory, consumer.run_parent, config.artifacts.root]) {
    await assert.rejects(artifactBindCommand(set('--output', join(path, 'config'))), /output_invalid/);
  }
  for (const [flag, value] of [['--workflow-path-hex', hex('ci/sub/job.yml')], ['--consumer-job', 'wrong job'],
    ['--destination-hex', hex('../escape')], ['--total-delivery-mib', '513']]) {
    await assert.rejects(artifactBindCommand(set(flag, value)), /consumer_invalid/);
  }
  for (const change of [{ tenant_id: '7'.repeat(32) }, { repository_id: '7'.repeat(32) },
    { repository_incarnation: '7'.repeat(32) }, { object_format: 'sha1' },
    { artifacts: { ...config.artifacts, root: join(root, 'other') } }]) {
    await save(root, 'consumer.json', { ...consumer, ...change });
    await assert.rejects(artifactBindCommand(bind), /scope_mismatch/);
  }
  await save(root, 'consumer.json', { ...consumer, run_parent: join(config.run_parent, 'nested') });
  await assert.rejects(artifactBindCommand(bind), /consumer_custody/);
  await save(root, 'consumer.json', consumer);
  await save(consumer.state_directory, 'binding.json', consumer);
  await assert.rejects(artifactBindCommand(bind), /consumer_custody/);
  await rename(join(consumer.state_directory, 'binding.json'), join(root, 'old-binding'));
  file.manifest.outputs[0].executable = true;
  await save(childDirectory, 'job-001-artifacts.json', file);
  await assert.rejects(artifactBindCommand(bind), /watch_custody_invalid/);
  await assert.rejects(stat(output), { code: 'ENOENT' });
});
test('binding checks known bytes against the delivery allowance and the native per-file limit', LINUX_WORKFLOW, async t => {
  const mib = 1024 * 1024;
  const { bind, output, config, root, consumer, save } = await bindingFixture(t, mib + 1);
  await assert.rejects(artifactBindCommand([...bind, '--total-delivery-mib', '1']), /consumer_limit/);
  await save(root, 'consumer.json', { ...consumer, artifacts: { ...config.artifacts, maximum_file_mib: 1 } });
  await assert.rejects(artifactBindCommand(bind), /consumer_limit/);
  await assert.rejects(stat(output), { code: 'ENOENT' });
  await save(root, 'consumer.json', { ...consumer, artifacts: { ...config.artifacts, maximum_file_mib: 2 } });
  const result = await artifactBindCommand([...bind, '--total-delivery-mib', '2']);
  assert.equal(result.payload_bytes, mib + 1);
  const second = bind.with(bind.indexOf('--consumer-config') + 1, output)
    .with(bind.indexOf('--destination-hex') + 1, hex('other')).with(-1, join(root, 'other.json'));
  await assert.rejects(artifactBindCommand(second), /consumer_limit/);
});
test('binding preserves existing selectors, rejects collisions and never raises a saved delivery allowance', LINUX_WORKFLOW, async t => {
  const { root, bind, config, consumer, output, save } = await bindingFixture(t);
  await save(root, 'consumer.json', { ...consumer, artifacts: config.artifacts });
  await artifactBindCommand([...bind, '--total-delivery-mib', '2']);
  const first = JSON.parse(await readFile(output));
  assert.equal(first.artifacts.total_delivery_mib, 2);
  assert.deepEqual(first.artifacts.selections, config.artifacts.selections);
  assert.equal(first.artifacts.capture_logs, true);
  const next = join(root, 'second.json');
  const again = bind.with(bind.indexOf('--consumer-config') + 1, output).with(-1, next);
  await assert.rejects(artifactBindCommand(again), /consumer_invalid/);
  await assert.rejects(artifactBindCommand(again.with(again.indexOf('--destination-hex') + 1, 'ff')), /consumer_invalid/);
  const other = again.with(again.indexOf('--destination-hex') + 1, hex('other'));
  await assert.rejects(artifactBindCommand([...other, '--total-delivery-mib', '3']), /consumer_invalid/);
  await artifactBindCommand(other);
  const second = JSON.parse(await readFile(next));
  assert.equal(second.artifacts.total_delivery_mib, 2);
  assert.deepEqual(second.artifacts.retained_inputs.map(row => row.destination_hex), [hex('other'), 'ff2f62']);
});
test('only settled artifacts can be listed, with bounded pinned pages and no payload or custody path', LINUX_WORKFLOW, async t => {
  const { args, config, report, root, batch, save } = await retainedArtifacts(t);
  await assert.rejects(artifactListCommand(args), /artifact_watch_unsettled/);
  await reconcile(config);
  const page = await artifactListCommand(args);
  assert.equal(page.report_sha256, sha256(encode(report)));
  assert.equal(page.next_after, null);
  assert.deepEqual(page.items.map(row => row.path_hex ?? row.stream), [hex('dist/result'), 'stdout', 'stderr']);
  assert.equal(page.items[0].executable, false);
  assert.equal(Object.hasOwn(page.items[1], 'executable'), false);
  assert.equal(page.items[1].step_index, 2);
  assert.equal(page.items[1].final_job_outcome, 'succeeded');
  assert.equal(page.items[2].payload_bytes, 0);
  assert.ok(!JSON.stringify(page).includes(root) && !JSON.stringify(page).includes(hex(root)) &&
    !JSON.stringify(page).includes('00ff800a'));
  const first = await artifactListCommand([...args, '--limit', '1']);
  const rest = await artifactListCommand([...args, '--after', first.next_after]);
  assert.deepEqual([...first.items, ...rest.items], page.items);
  assert.deepEqual(await artifactListCommand(args), page);
  await assert.rejects(artifactListCommand(args, { signal: AbortSignal.abort() }), /artifact_list_cancelled/);
  for (const flags of [['--limit', '33'], ['--limit', '01'], ['--after', '0'.repeat(64) + '.0'],
    ['--after', page.report_sha256 + '.9999'], ['--token-file', '/unused'], ['--watch-id', args[3]]]) {
    await assert.rejects(artifactListCommand([...args, ...flags]), /artifact_/);
  }
  await assert.rejects(artifactListCommand([...args.slice(0, -1), 'a'.repeat(64)]), /artifact_watch_unsettled/);
  await save(root, 'watch.json', { ...config, repository_incarnation: '9'.repeat(32) });
  await assert.rejects(artifactListCommand(args), /artifact_watch_custody_invalid/);
  await save(root, 'watch.json', config);
  report.runs[0].execution.jobs[0].steps[0].elapsed_millis++;
  await save(batch, 'report.json', report);
  await assert.rejects(artifactListCommand(args), /artifact_watch_custody_invalid/);
});

test('a full commit selects the same settled watch offline and never substitutes the current tip', LINUX_WORKFLOW, async t => {
  const { config, args, bind, output, root } = await bindingFixture(t);
  const listing = await artifactListCommand(args);
  const byCommit = value => [...args.slice(0, 2), '--commit', value];
  for (const path of [config.storage_root, config.artifacts.root, config.fg]) await rename(path, path + '-offline');
  const typed = byCommit('sha256:' + listing.commit);
  assert.deepEqual(await artifactListCommand(typed), listing);
  assert.deepEqual(await artifactListCommand(byCommit(listing.commit)), listing);
  assert.deepEqual((await artifactListCommand([...typed, '--after', listing.items[0].selector])).items, listing.items.slice(1));
  for (const bad of ['HEAD', listing.commit.slice(0, 12), 'a'.repeat(40), '0'.repeat(64),
    'sha1:' + listing.commit, 'sha256:' + listing.commit.toUpperCase()]) {
    await assert.rejects(artifactListCommand(byCommit(bad)), /commit_invalid/);
  }
  await assert.rejects(artifactListCommand([...args, '--commit', listing.commit]), /arguments_invalid/);
  await assert.rejects(artifactListCommand([...typed, '--commit', listing.commit]), /arguments_invalid/);
  await assert.rejects(artifactListCommand(byCommit('b'.repeat(64))), /watch_unsettled/);
  const selected = [...typed, '--select', listing.items[0].selector];
  await writeFile(join(root, 'file'), 'file', { mode: 0o600 });
  const verification = await artifactVerifyCommand([...selected, '--output', join(root, 'file')]);
  assert.equal(verification.watch_id, listing.watch_id);
  await assert.rejects(artifactDownloadCommand([...selected, '--endpoint', 'http://127.0.0.1:9/repo',
    '--token-file', join(root, 'missing'), '--output', config.fg]), /output_invalid/);
  const binding = await artifactBindCommand([...typed, ...bind.slice(4)]);
  assert.equal(binding.watch_id, listing.watch_id);
  assert.equal(binding.configuration_sha256, sha256(await readFile(output)));
});
test('a pinned log verifies offline and refuses mismatched custody before transport or publication', LINUX_WORKFLOW, async t => {
  const { args, root, config, receipt, logs, save, marker, childDirectory } = await retainedArtifacts(t);
  await reconcile(config);
  for (const path of [config.fg, config.storage_root, config.artifacts.root]) await rename(path, path + '-offline');
  const { items } = await artifactListCommand(args);
  const output = join(root, 'out'), select = [...args, '--select', items[1].selector];
  const verify = [...select, '--output', output];
  const download = [...select, '--endpoint', 'http://127.0.0.1:9/repo', '--token-file', join(root, 'missing')];
  await writeFile(output, Buffer.from('00ff800a', 'hex'), { mode: 0o600 });
  const result = await artifactVerifyCommand(verify);
  assert.equal(result.artifact_id, sha256('log:stdout'));
  assert.equal(result.final_job_outcome, 'succeeded');
  assert.equal(result.watch_id, args[3]); assert.equal(result.selector, items[1].selector);
  assert.equal(result.log_observation.step_index, 2);
  assert.equal(result.job_success_asserted, false);
  await assert.rejects(artifactVerifyCommand(verify, { signal: AbortSignal.abort() }), /verification_cancelled/);
  await assert.rejects(artifactVerifyCommand([...verify, '--input', output]), /arguments_invalid/);
  await assert.rejects(artifactVerifyCommand([...args, '--select', '0'.repeat(64) + '.1', '--output', output]), /selector_invalid/);
  await assert.rejects(artifactDownloadCommand([...download, '--output', join(root, 'new')],
    { signal: AbortSignal.abort() }), /download_cancelled/);
  await assert.rejects(artifactDownloadCommand([...download, '--output', config.fg]), /output_invalid/);
  await assert.rejects(artifactVerifyCommand([...verify, '--endpoint', 'https:\/\/example.org/repo']), /arguments_invalid/);
  await assert.rejects(artifactDownloadCommand([...download, '--output', join(config.state_directory, 'extra')]), /output_invalid/);
  await writeFile(output, Buffer.from('00ff800b', 'hex'));
  await assert.rejects(artifactVerifyCommand(verify), /payload_mismatch/);
  const refused = () => assert.rejects(artifactDownloadCommand([...download, '--output', join(root, 'new')]), /artifact_watch_custody_invalid/);
  for (const change of [r => { r.manifest_id_sha256 = sha256('other'); },
    r => { r.manifest.producer.run_id = 'b'.repeat(32); }, r => { r.manifest.attempt_sha256 = sha256('other'); },
    r => { r.manifest.workflow_graph_sha256 = sha256('other'); }, r => { r.manifest.logs[1].payload_bytes++; },
    r => { r.manifest.observed_job_outcome = 'failed'; }, r => { r.manifest.job_id_hex = hex('other'); }]) {
    const bad = structuredClone(logs); change(bad);
    await receipt(bad); await refused();
  }
  await receipt(logs);
  await writeFile(join(childDirectory, 'attempt.json'), JSON.stringify(marker), { mode: 0o600 });
  await refused(); // Same JSON, different marker bytes.
  await save(childDirectory, 'attempt.json', { ...marker, state: 'changed' });
  await refused();
  assert.ok(!(await readdir(root)).includes('new'));
});
test('skipped jobs keep their ordinal and missing selected receipts never fall back to an adjacent file', LINUX_WORKFLOW, async t => {
  const { args, root, config, childDirectory, logs, save } = await retainedArtifacts(t, { skippedFirst: true });
  await reconcile(config);
  const { items } = await artifactListCommand(args);
  assert.equal(items.length, 3);
  assert.ok(items.every(item => item.job_id_hex === hex('build')));
  const output = join(root, 'empty');
  await writeFile(output, '', { mode: 0o600 });
  const verify = [...args, '--select', items[2].selector, '--output', output];
  assert.equal((await artifactVerifyCommand(verify)).log_observation.stream, 'stderr');
  await save(childDirectory, 'job-000-logs.json', logs);
  await rename(join(childDirectory, 'job-001-logs.json'), join(root, 'held-receipt'));
  await assert.rejects(artifactVerifyCommand(verify), /artifact_watch_custody_invalid/);
});
test('supervised retrieval needs the saved lane and protects sibling custody even with no standalone config', LINUX_WORKFLOW, async t => {
  const { root, config, args, save } = await retainedArtifacts(t);
  await reconcile(config);
  const standalone = await artifactListCommand(args);
  await rename(args[1], args[1] + '-offline');
  const state = join(root, 'supervisor'), path = join(root, 'supervisor.json');
  await mkdir(state, { mode: 0o700 });
  const lanes = ['a', 'b'].map(name => ({ name, publisher: {
    schema: 'frankengit-workflow-check-publisher-v1', state_directory: join(root, name + '-pub'),
    principal_id: '5'.repeat(32), watch: name === 'a' ? config : { ...config, ref_hex: hex('refs/heads/other'),
      state_directory: join(root, 'other'), run_parent: join(root, 'other-runs') },
  } }));
  const supervisor = { schema: 'frankengit-workflow-supervisor-v1', state_directory: state, lanes };
  await save(root, 'supervisor.json', supervisor);
  const bound = ['--supervisor-config', path, '--lane', 'a', ...args.slice(2)];
  await assert.rejects(artifactListCommand(bound), /custody_invalid/);
  await save(state, 'binding.json', (await nativeController()).configuration(supervisor));
  assert.deepEqual(await artifactListCommand(bound), standalone);
  const byCommit = [...bound.slice(0, 4), '--commit', standalone.commit];
  assert.deepEqual(await artifactListCommand(byCommit), standalone);
  await assert.rejects(artifactListCommand([...bound, ...args.slice(0, 2)]), /arguments_invalid/);
  await assert.rejects(artifactListCommand(bound.map(v => v === 'a' ? 'absent' : v)), /custody_invalid/);
  const selected = [...bound, '--select', standalone.items[2].selector];
  await writeFile(join(root, 'empty'), '', { mode: 0o600 });
  assert.equal((await artifactVerifyCommand([...selected, '--output', join(root, 'empty')])).payload_bytes, 0);
  for (const dir of [state, join(root, 'a-pub'), join(root, 'other'), join(root, 'other-runs'), join(root, 'b-pub')]) {
    await assert.rejects(artifactDownloadCommand([...selected, '--endpoint', 'http://127.0.0.1:9/repo',
      '--token-file', join(root, 'missing'), '--output', join(dir, 'unexpected')]), /output_invalid/);
  }
  lanes[1].publisher.principal_id = '7'.repeat(32);
  await save(root, 'supervisor.json', supervisor);
  await assert.rejects(artifactListCommand(bound), /custody_invalid/);
  await assert.rejects(artifactListCommand(byCommit), /custody_invalid/);
});
test('complete dispatch gate joins log receipts, immutable contracts and containment requirements', LINUX_WORKFLOW, () => {
  const config = configuration(watchConfig('/fixture')), intent = intentFor(config);
  const good = nativeReport(config, intent).report;
  assert.equal(dispatchReport(config, intent, good).outcome, 'observed_succeeded');
  const missing = structuredClone(good); missing.runs[0].artifact_logs[0].logs.pop();
  assert.throws(() => dispatchReport(config, intent, missing), /incomplete/);
  for (const mutate of [r => { delete r.plan.artifact_contract.log_capture; }, r => { delete r.runs[0].artifact_contract.log_capture; },
    r => { r.runs[0].workspaces_closed = false; }, r => { r.runs[0].execution.jobs[0].steps[0].workspace_retained = true; }]) {
    const bad = structuredClone(good); mutate(bad); assert.throws(() => dispatchReport(config, intent, bad));
  }
});
