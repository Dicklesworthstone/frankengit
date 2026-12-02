import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { readFile, writeFile, readdir, rm, rename, symlink } from 'node:fs/promises';
import { prepareNativeDiscussionMigration, inspectNativeDiscussionMigration, runNativeDiscussionMigration }
  from '../../scripts/lib/native-discussion-migration.mjs';
import { recordDigest } from '../../scripts/lib/forge-operator-io.mjs';
import { setup, fixtureDiscussions, mutations } from './native-discussion-migration-fixture.mjs';
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
function plainDiscussions(count = 101) {
  const original = fixtureDiscussions()[1];
  return Array.from({ length: count }, (_, index) => {
    const row = structuredClone(original); row.discussion.number = index + 1; return row;
  });
}
test('complete multi-batch discussion migration resumes with the original prepared requests', async t => {
  const f = await setup(t, plainDiscussions()), prepared = await prepareNativeDiscussionMigration(f.input);
  assert.equal(prepared.batches, 2); assert.equal(prepared.discussions, 101); assert.equal(prepared.steps, 101);
  assert.equal(f.dest.calls.length, 0);
  const o = { ...f.options, confirm: prepared.plan_sha256 }, verified = await inspectNativeDiscussionMigration(o);
  assert.equal(verified.type, 'native_discussion_migration_verified'); assert.equal(verified.batches.length, 2);
  const record = join(o.workdir, 'batch-000001', 'step-000000.request.json'), original = await readFile(record);
  const first = await runNativeDiscussionMigration({ ...o, operation: 'run', maxMutations: 2 });
  assert.equal(first.type, 'native_discussion_migration_progress');
  assert.equal(first.mutation_calls, 2); assert.equal(first.committed_observed, 2); assert.equal(first.complete, false);
  await rm(f.archiveDir, { recursive: true }); await f.src.close();
  const rest = await runNativeDiscussionMigration({ ...o, operation: 'run', maxMutations: 10000 });
  assert.equal(rest.complete, true); assert.equal(rest.committed_observed, 101); assert.equal(rest.mutation_calls, 99);
  assert.equal(mutations(f.dest).length, 101);
  assert.deepEqual([...f.dest.rows.keys()], Array.from({ length: 101 }, (_, index) => 1001 + index));
  assert.deepEqual(await readFile(record), original);
  const status = await runNativeDiscussionMigration({ ...o, operation: 'status' });
  assert.equal(status.complete, true); assert.equal(status.mutation_calls, 0); assert.equal(status.remote_read_only, true);
});
test('all later discussion requests preflight before the first destination outcome query', async t => {
  const f = await setup(t, plainDiscussions()), prepared = await prepareNativeDiscussionMigration(f.input);
  await writeFile(join(f.options.workdir, 'batch-000002', 'step-000000.request.json'), '{}\n');
  await assert.rejects(runNativeDiscussionMigration({ ...f.options, confirm: prepared.plan_sha256, operation: 'run' }),
    /request_plan_mismatch/);
  assert.equal(f.dest.calls.length, 0);
});
test('archive pin, empty source and source budgets fail before any request custody exists', async t => {
  const f = await setup(t);
  await assert.rejects(prepareNativeDiscussionMigration({ ...f.input, archiveSha256: 'f'.repeat(64) }), /pin_mismatch/);
  await assert.rejects(prepareNativeDiscussionMigration({ ...f.input, maxSteps: 1 }), /source_budget/);
  await assert.rejects(prepareNativeDiscussionMigration({ ...f.input, maxCaptureBytes: 1 }), /source_budget/);
  assert.equal((await readdir(f.root)).includes('migration'), false); assert.equal(f.dest.calls.length, 0);
  const empty = await setup(t, []);
  await assert.rejects(prepareNativeDiscussionMigration(empty.input), /native_discussion_source_empty_archive/);
  assert.equal((await readdir(empty.root)).includes('migration'), false); assert.equal(empty.dest.calls.length, 0);
});
test('request byte exhaustion preserves incomplete custody without publishing a runnable root', async t => {
  const f = await setup(t);
  await assert.rejects(prepareNativeDiscussionMigration({ ...f.input, maxRequestBytes: 1 }), error => {
    assert.equal(error.migration_preparation.directory_created, true);
    assert.equal(error.migration_preparation.preserve_custody, true);
    return /request_byte_limit/.test(error.message);
  });
  assert.equal((await readdir(f.options.workdir)).includes('migration.json'), false); assert.equal(f.dest.calls.length, 0);
  await assert.rejects(prepareNativeDiscussionMigration(f.input), /operator_record_exists/);
});
test('parent sender ownership blocks duplicate runs while status remains read-only', async t => {
  const f = await setup(t), prepared = await prepareNativeDiscussionMigration(f.input);
  const o = { ...f.options, confirm: prepared.plan_sha256 };
  await writeFile(join(o.workdir, 'migration.sender.lock'), '{}\n', { mode: 0o600 });
  await assert.rejects(runNativeDiscussionMigration({ ...o, operation: 'run' }), /sender_lock_retained/);
  assert.equal(f.dest.calls.length, 0);
  const status = await runNativeDiscussionMigration({ ...o, operation: 'status' });
  assert.equal(status.owner_present, true); assert.equal(status.mutation_calls, 0); assert.equal(status.complete, false);
  assert.ok(f.dest.calls.every(call => call.path.endsWith('/outcomes')));
  assert.ok((await readdir(o.workdir)).includes('migration.sender.lock'));
});
test('known terminal progress survives cancellation and resumes without another open command', async t => {
  const f = await setup(t), prepared = await prepareNativeDiscussionMigration(f.input);
  const o = { ...f.options, confirm: prepared.plan_sha256 }, stop = new AbortController();
  const record = join(o.workdir, 'batch-000001', 'step-000000.request.json'), bytes = await readFile(record);
  await assert.rejects(runNativeDiscussionMigration({ ...o, operation: 'run', signal: stop.signal,
    onProgress(event) { if (event.phase === 'step_committed') stop.abort(); } }), error => {
    assert.equal(error.migration_progress.committed_observed, 1);
    assert.equal(error.migration_progress.mutation_calls, 1); return true;
  });
  assert.equal(f.dest.decisions.size, 1);
  const resumed = await runNativeDiscussionMigration({ ...o, operation: 'run' });
  assert.equal(resumed.complete, true); assert.equal(resumed.mutation_calls, prepared.steps - 1);
  assert.equal(mutations(f.dest).filter(call => call.path.endsWith('/1001/open')).length, 1);
  assert.deepEqual(await readFile(record), bytes);
  assert.equal(f.dest.rows.get(1001).state, 'closed'); assert.equal(f.dest.rows.get(1001).locked, true);
});
test('original destination identity, source pin and discussion profile remain bound to custody', async t => {
  const f = await setup(t), prepared = await prepareNativeDiscussionMigration(f.input);
  const o = { ...f.options, confirm: prepared.plan_sha256 };
  await assert.rejects(inspectNativeDiscussionMigration({ ...o, confirm: 'f'.repeat(64) }), /pin_mismatch/);
  await assert.rejects(inspectNativeDiscussionMigration({ ...o, tenant: 'f'.repeat(32) }), /root_mismatch/);
  const path = join(o.workdir, 'migration.json'), original = await readFile(path), root = JSON.parse(original);
  root.source.archive_sha256 = 'b'.repeat(64); const changed = encode(root); await writeFile(path, changed);
  await assert.rejects(inspectNativeDiscussionMigration({ ...o, confirm: recordDigest(changed) }), /population_mismatch/);
  await writeFile(path, original);
  const childPath = join(o.workdir, 'batch-000001', 'manifest.json'), child = JSON.parse(await readFile(childPath));
  child.schema = 'frankengit-native-issue-import-v1'; await writeFile(childPath, encode(child));
  await assert.rejects(runNativeDiscussionMigration({ ...o, operation: 'run' }), /plan_mismatch/);
  assert.equal(f.dest.calls.length, 0);
});
test('credential replacement cannot silently take over prepared discussion requests', async t => {
  const f = await setup(t), prepared = await prepareNativeDiscussionMigration(f.input);
  await writeFile(f.options.tokenFile, 'cd'.repeat(32) + '\n');
  await assert.rejects(runNativeDiscussionMigration({ ...f.options, confirm: prepared.plan_sha256, operation: 'run' }),
    /original_native_credential_required/);
  assert.equal(f.dest.calls.length, 0);
});
test('unknown files and symlinked child custody refuse before network access', async t => {
  const f = await setup(t), prepared = await prepareNativeDiscussionMigration(f.input);
  const o = { ...f.options, confirm: prepared.plan_sha256 };
  await writeFile(join(o.workdir, 'extra.json'), '{}\n', { mode: 0o600 });
  await assert.rejects(runNativeDiscussionMigration({ ...o, operation: 'run' }), /unexpected_file/);
  await rm(join(o.workdir, 'extra.json'));
  await rename(join(o.workdir, 'batch-000001'), join(f.root, 'other-child'));
  await symlink(join(f.root, 'other-child'), join(o.workdir, 'batch-000001'));
  await assert.rejects(runNativeDiscussionMigration({ ...o, operation: 'run' }), /directory_changed_or_unsafe/);
  assert.equal(f.dest.calls.length, 0);
});
test('a changed staged capture or detached progress callback prevents root publication', async t => {
  const f = await setup(t), { writeFileSync } = await import('node:fs');
  await assert.rejects(prepareNativeDiscussionMigration({ ...f.input, onProgress() {
    writeFileSync(join(f.options.workdir, 'capture-000001.json'), '{}\n');
  } }), /capture_mismatch/);
  assert.equal((await readdir(f.options.workdir)).includes('migration.json'), false);
  assert.equal(f.dest.calls.length, 0);
  const detached = await setup(t);
  await assert.rejects(prepareNativeDiscussionMigration({ ...detached.input, async onProgress() {
    throw new Error('consumer failed');
  } }), /progress_must_be_synchronous/);
  assert.equal((await readdir(detached.options.workdir)).includes('migration.json'), false);
  assert.equal(detached.dest.calls.length, 0);
});
