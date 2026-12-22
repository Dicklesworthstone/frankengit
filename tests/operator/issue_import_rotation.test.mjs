// Production importer, private custody and HTTP client against an explicit
// response-schema peer. Native identity/seal behavior has separate Rust tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, writeFile, readdir, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { fixture, mutations, cli, token, actor, tenant, repository } from './github-import-fixtures.mjs';
import { prepareGithubIssueImport, inspectPreparedGithubIssueImport, runGithubIssueImport } from '../../scripts/lib/github-issue-import.mjs';
import { recordDigest } from '../../scripts/lib/forge-operator-io.mjs';
import { importArguments, runGithubImportCommand } from '../../scripts/import_github_issues.mjs';

const replacement = '9'.repeat(64), incarnation = 'f'.repeat(32);
const scope = { principal: actor, incarnation };
const json = path => readFile(path, 'utf8').then(JSON.parse);
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
function credentials() { return new Map([[token, { ...scope }], [replacement, { ...scope }]]); }
async function scoped(t, options = {}) {
  const grants = credentials(), f = await fixture(t, { credentials: grants, prepareScope: scope, ...options });
  return { ...f, grants, async rotate(value = { ...scope }) {
    grants.delete(token); grants.set(replacement, value);
    await writeFile(f.common.tokenFile, replacement);
  } };
}
async function custody(f) {
  const names = (await readdir(f.workdir)).filter(name => name === 'manifest.json' || name.endsWith('.request.json')).sort();
  return Promise.all(names.map(async name => [name, recordDigest(await readFile(join(f.workdir, name)))]));
}

test('scoped preparation commits both expected identities without network or credential material', async t => {
  const f = await scoped(t), manifest = await json(join(f.workdir, 'manifest.json'));
  assert.equal(manifest.schema, 'frankengit-github-issue-import-v2');
  assert.equal(manifest.principal, actor); assert.equal(manifest.incarnation, incarnation);
  assert.equal(f.calls.length, 0);
  const original = await custody(f);
  for (let index = 0; index < f.prepared.steps; index++) {
    const record = await json(f.file(index, 'request')), request = record.receipt.request;
    assert.equal(record.schema, 'frankengit-issue-operator-v2');
    assert.equal(record.receipt.schema, 'frankengit-issue-retry-v2');
    assert.deepEqual(request.binding, { tenant, repository, ...scope });
    const form = new URLSearchParams(request.body);
    assert.equal(form.get('expected_principal'), actor); assert.equal(form.get('expected_incarnation'), incarnation);
    assert.equal(request.credential_fingerprint, manifest.credential_fingerprint);
    assert.equal(JSON.stringify(record).includes(token), false);
  }
  await f.rotate();
  const verified = await inspectPreparedGithubIssueImport({ ...f.common, confirm: f.prepared.plan_sha256 });
  assert.equal(verified.network_accessed, false); assert.equal(verified.principal, actor);
  assert.equal(verified.incarnation, incarnation); assert.equal(f.calls.length, 0);
  assert.deepEqual(await custody(f), original);
});

for (const extra of [{ principal: actor }, { incarnation }, { principal: 'd'.repeat(31), incarnation },
  { principal: actor, incarnation: null }, { principal: actor.toUpperCase(), incarnation }]) {
  test(`incomplete or malformed prepare identity refuses before custody: ${JSON.stringify(extra)}`, async t => {
    const f = await fixture(t, { prepare: false });
    await assert.rejects(prepareGithubIssueImport({ ...f.common, captureFile: f.captureFile, ...extra }), /expected_identity/);
    await assert.rejects(lstat(f.workdir), { code: 'ENOENT' }); assert.equal(f.calls.length, 0);
  });
}

test('same-principal credential rotation resumes a bounded prefix and preserves every original request byte', async t => {
  const f = await scoped(t), original = await custody(f);
  const prefix = await f.run({ maxMutations: 2 });
  assert.equal(prefix.committed_observed, 2); assert.equal(prefix.complete, false);
  const terminal = await readFile(f.file(0, 'terminal'));
  await f.rotate();
  const result = await f.run();
  assert.equal(result.complete, true); assert.equal(result.mutation_calls, 5);
  assert.equal(mutations(f).length, 7); assert.equal(new Set(mutations(f).map(row => row.key)).size, 7);
  assert.deepEqual(await readFile(f.file(0, 'terminal')), terminal);
  assert.deepEqual(await custody(f), original);
  const status = await f.run({ operation: 'status' });
  assert.equal(status.complete, true); assert.equal(status.mutation_calls, 0);
  assert.equal(status.absence_proves_non_commit, false);
});

test('rotated credential recovers a lost committed response without resubmitting its comment', async t => {
  let lost = false;
  const f = await scoped(t, { after: async call => {
    if (!lost && call.url.pathname.endsWith('/comment')) { lost = true; call.reply.destroy(); return true; }
    return false;
  } });
  const original = await custody(f);
  await assert.rejects(f.run()); assert.equal(f.rows.get(103).issue.comments, 1);
  const committedKey = mutations(f).at(-1).key;
  await f.rotate(); const recovered = await f.run();
  assert.equal(recovered.complete, true); assert.equal(mutations(f).length, 7);
  assert.equal(mutations(f).filter(row => row.key === committedKey).length, 1);
  assert.deepEqual(await custody(f), original);
});

test('absent outcome after rotation retains uncertainty until explicit original-key retry', async t => {
  let lost = false;
  const f = await scoped(t, { before: async call => {
    if (!lost && call.url.pathname.endsWith('/open')) { lost = true; call.reply.destroy(); return true; }
    return false;
  } });
  const original = await custody(f);
  await assert.rejects(f.run()); assert.equal(mutations(f).length, 1); assert.equal(f.rows.size, 0);
  const attempt = mutations(f)[0]; await f.rotate();
  const status = await f.run();
  assert.equal(status.stop_reason, 'unresolved_original_request'); assert.equal(status.mutation_calls, 0);
  assert.equal(status.absence_proves_non_commit, false); assert.equal(mutations(f).length, 1);
  const retried = await f.run({ retryUnresolved: true });
  assert.equal(retried.complete, true); assert.equal(mutations(f).length, 8);
  assert.equal(mutations(f)[1].key, attempt.key); assert.equal(mutations(f)[1].body, attempt.body);
  assert.deepEqual(await custody(f), original);
});

for (const [label, changed] of [['principal', { principal: '1'.repeat(32), incarnation }],
  ['incarnation', { principal: actor, incarnation: '2'.repeat(32) }]]) {
  test(`rotated ${label} mismatch refuses even an absent outcome before any mutation`, async t => {
    const f = await scoped(t), original = await custody(f); await f.rotate(changed);
    for (const operation of ['status', 'run']) await assert.rejects(f.run({ operation }));
    assert.equal(mutations(f).length, 0); assert.equal(f.rows.size, 0);
    assert.ok(f.calls.length > 0 && f.calls.every(call => call.url.pathname.endsWith('/outcomes')));
    assert.deepEqual(await custody(f), original);
    assert.equal((await readdir(f.workdir)).some(name => name.endsWith('.started.json')), false);
  });
}

test('a terminal refusal remains the original refusal after rotation and blocks later steps', async t => {
  const f = await scoped(t); f.rows.set(103, { issue: { version: 99 }, events: [] });
  const first = await f.run(); assert.equal(first.stop_reason, 'terminal_refusal');
  const receipt = await readFile(f.file(0, 'terminal')); await f.rotate();
  const again = await f.run({ retryUnresolved: true });
  assert.equal(again.stop_reason, 'terminal_refusal'); assert.equal(again.mutation_calls, 0);
  assert.deepEqual(again.refusal, first.refusal); assert.equal(mutations(f).length, 1);
  assert.deepEqual(await readFile(f.file(0, 'terminal')), receipt);
});

test('a changed scope cannot reinterpret unchanged requests even with a recomputed local manifest pin', async t => {
  const f = await scoped(t), path = join(f.workdir, 'manifest.json'), manifest = await json(path);
  manifest.principal = '1'.repeat(32); const bytes = encode(manifest); await writeFile(path, bytes);
  await f.rotate();
  await assert.rejects(f.run({ confirm: recordDigest(bytes) }), /request_plan_mismatch/);
  assert.equal(f.calls.length, 0); assert.equal(mutations(f).length, 0);
});

test('scope-less v1 custody still rejects replacement credentials before network', async t => {
  const f = await fixture(t, { credentials: credentials() }), original = await custody(f);
  await writeFile(f.common.tokenFile, replacement);
  for (const operation of ['run', 'status']) await assert.rejects(f.run({ operation }), /original_native_credential_required/);
  assert.equal(f.calls.length, 0); assert.deepEqual(await custody(f), original);
});

for (const legacy of [false, true]) {
  test(`${legacy ? 'legacy' : 'scoped'} complete preflight rejects a later forged key even when local file digests were updated`, async t => {
    const f = await fixture(t, { prepareScope: legacy ? {} : scope });
    const index = f.prepared.steps - 1, path = f.file(index, 'request'), record = await json(path);
    const key = record.receipt.request.key;
    record.receipt.request.key = key.slice(0, -1) + (key.endsWith('0') ? '1' : '0');
    const bytes = encode(record); await writeFile(path, bytes);
    const manifestPath = join(f.workdir, 'manifest.json'), manifest = await json(manifestPath);
    manifest.request_sha256[index] = recordDigest(bytes);
    const manifestBytes = encode(manifest); await writeFile(manifestPath, manifestBytes);
    await assert.rejects(f.run({ confirm: recordDigest(manifestBytes) }), /Recovery key/);
    assert.equal(f.calls.length, 0); assert.equal(f.rows.size, 0);
    assert.equal((await readdir(f.workdir)).some(name => name.endsWith('.started.json')), false);
  });
}

test('scoped preparation and rotation preserve admitted sponsored credential spelling', async t => {
  const original = `fgagent_${'1'.repeat(64)}`, rotated = `fgagent_${'2'.repeat(64)}`;
  const grants = new Map([[original, { ...scope }], [rotated, { ...scope }]]);
  const f = await fixture(t, { prepare: false, credentials: grants });
  await writeFile(f.common.tokenFile, original);
  const plan = await prepareGithubIssueImport({ ...f.common, ...scope, captureFile: f.captureFile, offset: 100 });
  assert.equal(f.calls.length, 0); const retained = await custody(f);
  grants.delete(original); await writeFile(f.common.tokenFile, rotated);
  const result = await runGithubIssueImport({ ...f.common, confirm: plan.plan_sha256, operation: 'run' });
  assert.equal(result.complete, true); assert.equal(mutations(f).length, 7);
  assert.deepEqual(await custody(f), retained);
});

test('prepare CLI carries paired identity into offline custody; restarted CLI accepts same-principal replacement', async t => {
  const grants = credentials(), f = await fixture(t, { prepare: false, credentials: grants });
  const args = ['prepare', '--capture', f.captureFile, '--workdir', f.workdir, '--url', f.common.href,
    '--tenant-id', tenant, '--repository-id', repository, '--token-file', f.common.tokenFile,
    '--offset', '100', '--principal-id', actor, '--repository-incarnation', incarnation];
  const prepared = JSON.parse((await runGithubImportCommand(args)).text);
  assert.equal(f.calls.length, 0); f.prepared = prepared;
  grants.delete(token); await writeFile(f.common.tokenFile, replacement);
  const completed = await cli(f, 'run').result;
  assert.equal(completed.code, 0, completed.stderr);
  assert.equal(JSON.parse(completed.stdout).complete, true); assert.equal(mutations(f).length, 7);
  assert.throws(() => importArguments(args.slice(0, -2)), /expected_identity/);
  assert.throws(() => importArguments(['status', '--workdir', f.workdir, '--url', f.common.href,
    '--tenant-id', tenant, '--repository-id', repository, '--token-file', f.common.tokenFile,
    '--confirm', prepared.plan_sha256, '--principal-id', actor, '--repository-incarnation', incarnation]), /option/);
});
