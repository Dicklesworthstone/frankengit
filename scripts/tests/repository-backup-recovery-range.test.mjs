// TLS, signing, cache and process boundaries are real. The native peer uses the fixture pair format.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { readFile, writeFile, unlink, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { BACKUP_CHUNK_BYTES as chunk, catalogRepositoryBackupPair } from '../lib/repository-backup-chunks.mjs';
import { recoveryArguments } from '../recover_repository_backup.mjs';
import { recoveryFixture, digest } from './backup-recovery-fixture.mjs';

const cli = fileURLToPath(new URL('../recover_repository_backup.mjs', import.meta.url));
const execute = promisify(execFile);
const companion = Buffer.alloc(chunk + 321, 0x6c);
const source = Buffer.from(JSON.stringify({ TEST_ONLY_EXPECTED_COMPANION: digest(companion), padding: 'a'.repeat(chunk) }));

async function fixture(t) {
  const f = await recoveryFixture(t);
  await f.sign(source);
  const lfsInput = join(f.root, 'companion'), catalog = join(f.root, 'source.catalog'), lfsCatalog = join(f.root, 'lfs.catalog');
  await writeFile(lfsInput, companion);
  await catalogRepositoryBackupPair({ input: f.local, lfsInput, output: catalog, lfsOutput: lfsCatalog,
    expectedLfsBytes: String(companion.length), expectedLfsSha256: digest(companion), approval: f.approval,
    trustKey: f.trustKey, policy: f.options.policy });
  await unlink(f.local); await unlink(lfsInput);
  const files = {};
  for (const artifact of ['source', 'lfs']) {
    const file = join(f.root, artifact + '-mirrors.json');
    const urls = ['a', 'b'].map(replica => {
      const url = new URL(f.url); url.pathname = '/' + artifact + '/' + replica; return url.href;
    });
    await writeFile(file, JSON.stringify(urls), { mode: 0o600 }); files[artifact] = file;
  }
  const requests = [], o = f.options;
  const serve = (req, res) => {
    const [, artifact, replica] = req.url.split('?')[0].split('/');
    const original = artifact === 'source' ? source : companion;
    const match = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range);
    if (!match) { res.writeHead(400); res.end(); return; }
    const start = Number(match[1]), end = Number(match[2]);
    requests.push([artifact, replica, start, end]);
    const body = Buffer.from(original.subarray(start, end + 1));
    if ((replica === 'a' && start === chunk) || (replica === 'b' && start === 0)) body[0] ^= 1;
    res.writeHead(206, { 'Content-Range': 'bytes ' + start + '-' + end + '/' + original.length,
      'Content-Length': body.length }); res.end(body);
  };
  f.setHandler(serve);
  const maxBytes = Math.max(source.length, companion.length);
  const budget = 4 * source.length + 2 * companion.length + source.length - chunk + companion.length - chunk;
  const common = ['--cache-directory', o.cacheDirectory, '--trust-key', o.trustKey, '--witness', o.witness,
    '--fg', o.fg, '--trusted-local', '--verification-instance', o.verificationInstance,
    ...Object.entries(o.policy).flatMap(([key, value]) => ['--' + key.replaceAll('_', '-'), value]),
    '--max-archive-bytes', String(maxBytes), '--max-acquisition-bytes', String(budget)];
  const group = ['--candidate', f.approval, '--ca-file', f.caFile, '--repair-catalog', catalog,
    '--repair-sources', files.source, '--lfs-repair-catalog', lfsCatalog, '--lfs-repair-sources', files.lfs,
    '--expected-lfs-bytes', String(companion.length), '--expected-lfs-sha256', digest(companion)];
  const args = ['restore', ...common, ...group, '--destination', o.destination, '--destination-instance', o.destinationInstance,
    '--approval-record', o.approvalRecord];
  const run = async argv => JSON.parse((await execute(process.execPath, [cli, ...argv])).stdout);
  return { ...f, files, catalog, lfsCatalog, requests, args, budget, serve, run, common, group };
}

test('recovery CLI restores the exact pair from complementary HTTPS ranges and resumes with both replica lists offline', async t => {
  const f = await fixture(t);
  const result = await f.run(f.args);
  assert.equal(result.acquisition.mode, 'reconstructed');
  assert.equal(result.acquisition.lfs_mode, 'reconstructed');
  assert.equal(result.acquisition.streaming.total_payload_bytes_read, String(f.budget));
  assert.deepEqual(await readFile(result.candidate.input), source);
  assert.deepEqual(await readFile(join(f.options.destination, 'TEST_ONLY_COMPANION_BYTES')), companion);
  for (const [artifact, size] of [['source', source.length], ['lfs', companion.length]]) {
    assert.deepEqual(f.requests.filter(x => x[0] === artifact), [[artifact, 'a', 0, chunk - 1],
      [artifact, 'a', chunk, size - 1], [artifact, 'b', chunk, size - 1]]);
  }
  assert.doesNotMatch(JSON.stringify(result), /capability-do-not-log/);
  for (const path of [f.files.source, f.files.lfs, f.caFile, f.catalog, f.lfsCatalog]) await unlink(path);
  const resumed = await f.run([...f.args, '--resume', '--checkpoint', result.checkpoint.approval_sha256, result.checkpoint.trusted_key_id]);
  assert.equal(resumed.acquisition.mode, 'cached'); assert.equal(resumed.acquisition.lfs_mode, 'cached');
  assert.equal(resumed.native.native.already_published, true); assert.equal(f.requests.length, 6);
});

test('a one-byte-short shared range budget preserves the authenticated source for a later companion retry', async t => {
  const f = await fixture(t), args = [...f.args];
  args[args.indexOf('--max-acquisition-bytes') + 1] = String(f.budget - 1);
  await assert.rejects(f.run(args), error => {
    const e = JSON.parse(error.stderr);
    assert.equal(e.code, 'backup_chunk_read_budget');
    assert.equal(e.recovery.phase, 'reconstructing_lfs');
    assert.doesNotMatch(error.stderr, /capability-do-not-log/);
    return true;
  });
  assert.deepEqual(await f.events(), []);
  const first = f.requests.filter(x => x[0] === 'source').length;
  const recovered = await f.run(f.args);
  assert.equal(recovered.acquisition.mode, 'cached'); assert.equal(recovered.acquisition.lfs_mode, 'reconstructed');
  assert.equal(f.requests.filter(x => x[0] === 'source').length, first);
});

test('recovery refuses servers that ignore or misidentify a range before publishing any payload', async t => {
  const f = await fixture(t);
  for (const status of [200, 206]) {
    f.setHandler((req, res) => {
      const data = status === 200 ? source : source.subarray(0, chunk);
      res.writeHead(status, { 'Content-Length': data.length, ...(status === 206 ? { 'Content-Range': 'bytes 0-' + (chunk - 1) + '/' + (source.length + 1) } : {}) });
      res.end(data);
    });
    await assert.rejects(f.run(f.args), error => {
      assert.equal(JSON.parse(error.stderr).recovery.phase, 'reconstructing');
      assert.doesNotMatch(error.stderr, /capability-do-not-log/); return true;
    });
    assert.deepEqual(await readdir(f.options.cacheDirectory), []); assert.deepEqual(await f.events(), []);
  }
});

test('each artifact selects a single repair method and losing candidates do not open their URL lists', async t => {
  const f = await fixture(t);
  for (const flag of ['--repair-replica', '--lfs-repair-replica', '--sources']) {
    assert.throws(() => recoveryArguments([...f.args, flag, f.local]), { code: 'backup_recovery_mixed_acquisition' });
  }
  const high = join(f.root, 'high.approval');
  await writeFile(high, await readFile(f.approval));
  await f.sign(source, { head_generation: '1' }); await unlink(f.local);
  const group = f.group.map(v => v === f.approval ? high : v);
  const result = await f.run(['verify', ...f.common, '--candidate', f.approval,
    '--repair-catalog', join(f.root, 'missing.catalog'), '--repair-sources', join(f.root, 'absent.json'), ...group]);
  assert.equal(result.checkpoint_selection.selected_index, 1); assert.equal(result.native.native.lfs_payloads_verified, true);
});
