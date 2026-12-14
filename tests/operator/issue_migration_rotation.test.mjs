// Complete production migration coordinators and child custody over a named
// response-schema peer. Native authorization/CAS are exercised by Rust separately.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, writeFile, readdir, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fixture as githubFixture, token as githubToken } from './github-migration-fixture.mjs';
import { setup, peer, fixtureIssues, actor } from './native_issue_transfer_helper.mjs';
import { setupMilestones } from './native_milestone_transfer_helper.mjs';
import { prepareNativeIssueMigration, inspectNativeIssueMigration, runNativeIssueMigration } from '../../scripts/lib/native-issue-migration.mjs';
import { prepareNativeIssueImport, inspectPreparedNativeIssueImport } from '../../scripts/lib/native-issue-import.mjs';
import { readIssueArchive } from '../../scripts/lib/forge-issue-archive.mjs';
import { partitionNativeIssueArchiveWithMilestones } from '../../scripts/lib/native-milestone-source.mjs';
import { runGithubIssueMigration } from '../../scripts/lib/github-issue-migration-execute.mjs';
import { recordDigest } from '../../scripts/lib/forge-operator-io.mjs';

const incarnation = '8'.repeat(32), replacement = '9'.repeat(64), scope = { principal: actor, incarnation };
const json = path => readFile(path, 'utf8').then(JSON.parse);
const encode = value => Buffer.from(JSON.stringify(value) + '\n');
async function migration(t, kind, multi = true) {
  const tenant = (kind === 'github' ? 'a' : '4').repeat(32), repository = (kind === 'github' ? 'b' : '5').repeat(32);
  const dest = await peer({ tenantId: tenant, repositoryId: repository }); t.after(() => dest.close());
  let f;
  if (kind === 'github') {
    const source = await githubFixture(t, { batches: multi ? 2 : 1, batchSize: 1, comments: 1, href: dest.href });
    dest.credentials.set(githubToken, { ...scope });
    f = { ...source, options: source.common, prepare: extra => source.prepare({ ...scope, ...extra }),
      inspect: source.inspect, execute: runGithubIssueMigration, originalToken: githubToken };
  } else {
    const source = await setup(t, fixtureIssues(multi ? 101 : 2).map(row => ({ ...row, events: row.events.slice(0, 1) })), { pageSize: 100 });
    const tokenFile = join(source.root, 'destination-token'); await writeFile(tokenFile, dest.token, { mode: 0o600 });
    const options = { workdir: join(source.root, 'migration'), href: dest.href, tenant, repository, tokenFile };
    const input = { ...options, ...scope, archiveDir: source.archiveDir, archiveSha256: source.archive.archive_sha256, offset: 1000 };
    f = { dir: source.root, workdir: options.workdir, options, tokenFile,
      prepare: extra => prepareNativeIssueMigration({ ...input, ...extra }),
      inspect: (confirm, extra = {}) => inspectNativeIssueMigration({ ...options, confirm, ...extra }),
      execute: runNativeIssueMigration, originalToken: dest.token, input };
  }
  dest.credentials.set(replacement, { ...scope });
  return { ...f, kind, dest, async rotate() {
    dest.credentials.delete(f.originalToken); await writeFile(f.tokenFile, replacement);
  } };
}
async function frozenCustody(root) {
  const values = [];
  async function walk(path, prefix = '') {
    for (const name of (await readdir(path)).sort()) {
      if (name.startsWith('batch-')) { await walk(join(path, name), `${prefix}${name}/`); continue; }
      if (name === 'manifest.json' || name === 'migration.json' || name.endsWith('.request.json')) {
        values.push([`${prefix}${name}`, recordDigest(await readFile(join(path, name)))]);
      }
    }
  }
  await walk(root); return values;
}
const mutations = dest => dest.calls.filter(call => /\/issues\/\d+\/(?!outcomes)/.test(call.path));

for (const kind of ['github', 'native']) {
  test(`${kind} full migration resumes across batches after rotation with unchanged root and request custody`, async t => {
    const f = await migration(t, kind), plan = await f.prepare(), options = { ...f.options, confirm: plan.plan_sha256 };
    assert.equal(f.dest.calls.length, 0); assert.equal(plan.batches, 2);
    const manifest = await json(join(f.workdir, 'migration.json'));
    assert.equal(manifest.schema, `frankengit-${kind}-issue-migration-v${kind === 'github' ? 2 : 3}`);
    assert.equal(manifest.principal, actor); assert.equal(manifest.incarnation, incarnation);
    const frozen = await frozenCustody(f.workdir);
    const prefix = await f.execute({ ...options, operation: 'run', maxMutations: 1 });
    assert.equal(prefix.committed_observed, 1); assert.equal(prefix.complete, false);
    const first = mutations(f.dest)[0]; await f.rotate();
    const verified = await f.inspect(plan.plan_sha256);
    assert.equal(verified.principal, actor); assert.equal(verified.incarnation, incarnation);
    const result = await f.execute({ ...options, operation: 'run', maxMutations: 10000 });
    assert.equal(result.complete, true); assert.equal(result.committed_observed, plan.steps);
    assert.equal(result.mutation_calls, plan.steps - 1); assert.equal(result.schema_version, kind === 'github' ? 2 : 3);
    assert.equal(result.principal, actor); assert.equal(result.incarnation, incarnation);
    assert.equal(mutations(f.dest).filter(call => call.key === first.key).length, 1);
    assert.equal(mutations(f.dest).length, plan.steps); assert.deepEqual(await frozenCustody(f.workdir), frozen);
    const status = await f.execute({ ...options, operation: 'status' });
    assert.equal(status.complete, true); assert.equal(status.mutation_calls, 0); assert.equal(status.remote_read_only, true);
  });

  test(`${kind} root identity cannot be changed independently of every pinned child`, async t => {
    const f = await migration(t, kind, false), plan = await f.prepare();
    const path = join(f.workdir, 'migration.json'), manifest = await json(path);
    manifest.principal = '1'.repeat(32); const bytes = encode(manifest); await writeFile(path, bytes);
    await f.rotate();
    await assert.rejects(f.execute({ ...f.options, confirm: recordDigest(bytes), operation: 'run' }), /batch_mismatch|child_mismatch/);
    assert.equal(f.dest.calls.length, 0); assert.equal(mutations(f.dest).length, 0);
    assert.notEqual(recordDigest(bytes), plan.plan_sha256);
  });

  test(`${kind} partial or mismatched scope options cannot create a migration`, async t => {
    const f = await migration(t, kind, false);
    await assert.rejects(f.prepare({ incarnation: undefined }), /expected_identity/);
    await assert.rejects(lstat(f.workdir), { code: 'ENOENT' }); assert.equal(f.dest.calls.length, 0);
  });
}

test('native scoped migration explicitly refuses milestone mapping before custody creation', async t => {
  const f = await migration(t, 'native', false);
  await assert.rejects(f.prepare({ milestoneMapFile: join(f.dir, 'not-read-map.json') }), /scoped_milestone_migration_unsupported/);
  await assert.rejects(lstat(f.workdir), { code: 'ENOENT' }); assert.equal(f.dest.calls.length, 0);
});

test('mapped issue-only capture accepts scoped custody while the mixed milestone archive coordinator refuses', async t => {
  const f = await setupMilestones(t), before = f.src.calls.length;
  const view = await readIssueArchive({ workdir: f.archiveDir, confirm: f.archive.archive_sha256 });
  const milestoneMap = view.milestones.map(row => ({ source: row.snapshot.number, destination: row.snapshot.number + 100 }));
  const issue = partitionNativeIssueArchiveWithMilestones(view, { offset: 1000, milestoneMap }).find(part => part.kind === 'issue');
  assert.ok(issue); const captureFile = join(f.root, 'issue-only.json'); await writeFile(captureFile, issue.bytes, { mode: 0o600 });
  const options = { href: f.src.href, tenant: view.archive.tenant_id, repository: view.archive.repository_id,
    tokenFile: f.tokenFile, workdir: join(f.root, 'issue-only') };
  const plan = await prepareNativeIssueImport({ ...options, ...scope, captureFile, offset: 1000 });
  const manifest = await json(join(options.workdir, 'manifest.json'));
  assert.equal(manifest.schema, 'frankengit-native-issue-import-v3');
  assert.equal(JSON.parse(issue.bytes).schema, 'frankengit-native-issue-capture-v3');
  await writeFile(f.tokenFile, replacement);
  const checked = await inspectPreparedNativeIssueImport({ ...options, confirm: plan.plan_sha256 });
  assert.equal(checked.principal, actor); assert.equal(checked.incarnation, incarnation);
  assert.equal(checked.network_accessed, false); assert.equal(f.src.calls.length, before);
  const root = join(f.root, 'mixed-migration');
  await assert.rejects(prepareNativeIssueMigration({ ...options, ...scope, workdir: root,
    archiveDir: f.archiveDir, archiveSha256: f.archive.archive_sha256 }), /scoped_milestone_migration_unsupported/);
  await assert.rejects(lstat(root), { code: 'ENOENT' }); assert.equal(f.src.calls.length, before);
});

function child(script, args) {
  return new Promise((resolve, reject) => {
    const run = spawn(process.execPath, [new URL(`../../scripts/${script}`, import.meta.url).pathname, ...args],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = ''; run.stdout.setEncoding('utf8'); run.stderr.setEncoding('utf8');
    run.stdout.on('data', data => { stdout += data; }); run.stderr.on('data', data => { stderr += data; });
    run.once('error', reject); run.once('close', code => resolve({ code, stdout, stderr }));
  });
}

test('native migration CLI prepares the scoped profile and resumes with a replacement credential', async t => {
  const f = await migration(t, 'native', false), common = ['--workdir', f.workdir, '--url', f.options.href,
    '--tenant', f.options.tenant, '--repository', f.options.repository, '--token-file', f.tokenFile];
  const prepared = await child('migrate_native_issues.mjs', ['prepare', ...common, '--archive', f.input.archiveDir,
    '--archive-sha256', f.input.archiveSha256, '--principal-id', actor, '--repository-incarnation', incarnation]);
  assert.equal(prepared.code, 0, prepared.stderr); assert.equal(f.dest.calls.length, 0);
  const plan = JSON.parse(prepared.stdout); assert.equal(plan.schema_version, 3); await f.rotate();
  const completed = await child('migrate_native_issues.mjs', ['run', ...common, '--confirm', plan.plan_sha256]);
  assert.equal(completed.code, 0, completed.stderr); assert.equal(JSON.parse(completed.stdout).complete, true);
  assert.equal(mutations(f.dest).length, plan.steps);
  const retarget = await child('migrate_native_issues.mjs', ['status', ...common, '--confirm', plan.plan_sha256,
    '--principal-id', actor, '--repository-incarnation', incarnation]);
  assert.equal(retarget.code, 2); assert.equal(mutations(f.dest).length, plan.steps);
});

test('GitHub full-migration CLI propagates the pair into every prepared child and resumes after rotation', async t => {
  const f = await migration(t, 'github'), common = ['--workdir', f.workdir, '--url', f.options.href,
    '--tenant', f.options.tenant, '--repository', f.options.repository, '--token-file', f.tokenFile];
  const inventoryPath = join(f.dir, 'inventory.json'), descriptor = encode({
    schema: 'frankengit-github-issue-migration-sources-v1',
    inventory: { path: inventoryPath, sha256: recordDigest(await readFile(inventoryPath)) },
    captures: f.captures, offset: 100,
  });
  const sources = join(f.dir, 'selected-sources.json'); await writeFile(sources, descriptor, { mode: 0o600 });
  const prepared = await child('migrate_github_issues.mjs', ['prepare', ...common, '--sources', sources,
    '--sources-sha256', recordDigest(descriptor), '--principal-id', actor, '--repository-incarnation', incarnation]);
  assert.equal(prepared.code, 0, prepared.stderr); assert.equal(f.dest.calls.length, 0);
  const plan = JSON.parse(prepared.stdout); assert.equal(plan.schema_version, 2); assert.equal(plan.batches, 2);
  const frozen = await frozenCustody(f.workdir); await f.rotate();
  const completed = await child('migrate_github_issues.mjs', ['run', ...common, '--confirm', plan.plan_sha256]);
  assert.equal(completed.code, 0, completed.stderr); assert.equal(JSON.parse(completed.stdout).complete, true);
  assert.equal(mutations(f.dest).length, plan.steps); assert.deepEqual(await frozenCustody(f.workdir), frozen);
  const retarget = await child('migrate_github_issues.mjs', ['status', ...common, '--confirm', plan.plan_sha256,
    '--principal-id', actor, '--repository-incarnation', incarnation]);
  assert.equal(retarget.code, 2); assert.equal(mutations(f.dest).length, plan.steps);
});
