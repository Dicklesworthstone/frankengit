// Exercise paired catalog publication against real files and an Ed25519 approval.
// The payloads are opaque: the existing reconstruction APIs consume the catalogs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { link, lstat, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signRepositoryBackupFile } from '../lib/repository-backup-approval.mjs';
import {
  BACKUP_CHUNK_BYTES, catalogRepositoryBackupChunks, catalogRepositoryBackupLfsChunks,
  catalogRepositoryBackupPair, reconstructRepositoryBackup, reconstructRepositoryBackupLfs,
} from '../lib/repository-backup-chunks.mjs';
import { runLfsChunkCommand } from '../repair_repository_backup_lfs.mjs';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const missing = path => assert.rejects(lstat(path), { code: 'ENOENT' });

async function fixture(t, { format = 'sha256', multiChunk = false } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'fg-catalog-pair-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'git.archive'), lfsInput = join(root, 'companion.archive');
  const source = Buffer.alloc(multiChunk ? BACKUP_CHUNK_BYTES + 17 : 4007, 0x67);
  const lfs = Buffer.alloc(multiChunk ? BACKUP_CHUNK_BYTES + 113 : 7001, 0x6c);
  source[source.length - 1] = 0x1f;
  lfs[lfs.length - 1] = 0x2f;
  await writeFile(input, source);
  await writeFile(lfsInput, lfs);
  const identity = { tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32),
    incarnation_id: '3'.repeat(32), object_format: format };
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const signed = await signRepositoryBackupFile(input, Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })),
    { ...identity, head_generation: '12' });
  const approval = join(root, 'approval'), trustKey = join(root, 'trusted.pem');
  await writeFile(approval, signed.envelope);
  await writeFile(trustKey, publicKey.export({ type: 'spki', format: 'pem' }));
  const common = { approval, trustKey, policy: { ...identity, minimum_head_generation: '12' },
    maximumBytes: Math.max(source.length, lfs.length), timeoutMs: 30000,
    checkpoint: { approval_sha256: digest(signed.envelope), trusted_key_id: signed.trusted_key_id } };
  const pin = { expectedLfsBytes: String(lfs.length), expectedLfsSha256: digest(lfs) };
  const options = { ...common, ...pin, input, lfsInput, output: join(root, 'git.catalog'),
    lfsOutput: join(root, 'lfs.catalog'), maximumReadBytes: source.length + lfs.length };
  return { root, source, lfs, common, pin, options };
}

function cliOptions(o) {
  return ['catalog-pair', '--input', o.input, '--output', o.output, '--lfs-input', o.lfsInput,
    '--lfs-output', o.lfsOutput, '--approval', o.approval, '--trust-key', o.trustKey,
    '--expected-lfs-bytes', o.expectedLfsBytes, '--expected-lfs-sha256', o.expectedLfsSha256,
    '--max-archive-bytes', String(o.maximumBytes), '--max-read-bytes', String(o.maximumReadBytes),
    '--checkpoint', o.checkpoint.approval_sha256, o.checkpoint.trusted_key_id,
    ...Object.entries(o.policy).flatMap(([key, value]) => ['--' + key.replaceAll('_', '-'), value])];
}

for (const format of ['sha1', 'sha256']) {
  test(format + ' CLI produces both original catalog formats at the exact aggregate read limit', async t => {
    const { root, source, lfs, common, pin, options } = await fixture(t, { format, multiChunk: true });
    const result = await runLfsChunkCommand(cliOptions(options));
    assert.equal(result.streaming.payload_bytes_read, String(source.length + lfs.length));
    assert.equal(result.streaming.payload_read_budget, String(options.maximumReadBytes));
    assert.equal(result.source_catalog.output, options.output);
    assert.equal(result.lfs_catalog.output, options.lfsOutput);
    assert.equal(result.source_catalog.state, 'complete');
    assert.equal(result.lfs_catalog.state, 'complete');
    const single = await catalogRepositoryBackupChunks({ ...common, input: options.input,
      output: join(root, 'single-source.catalog') });
    const singleLfs = await catalogRepositoryBackupLfsChunks({ ...common, ...pin, input: options.lfsInput,
      output: join(root, 'single-lfs.catalog') });
    assert.deepEqual(await readFile(options.output), await readFile(single.output));
    assert.deepEqual(await readFile(options.lfsOutput), await readFile(singleLfs.output));
    // Read both original binary formats through the pre-existing reconstruction paths.
    const repair = await reconstructRepositoryBackup({ ...common, catalog: options.output,
      replicas: [options.input], output: join(root, 'restored.git') });
    const repairedLfs = await reconstructRepositoryBackupLfs({ ...common, ...pin, catalog: options.lfsOutput,
      replicas: [options.lfsInput], output: join(root, 'restored.lfs') });
    assert.deepEqual(await readFile(repair.output), source);
    assert.deepEqual(await readFile(repairedLfs.output), lfs);
  });
}

test('a one-byte-short shared read budget leaves both final names absent', async t => {
  const { options } = await fixture(t);
  await assert.rejects(catalogRepositoryBackupPair({ ...options, maximumReadBytes: options.maximumReadBytes - 1 }),
    { code: 'backup_chunk_read_budget' });
  await missing(options.output);
  await missing(options.lfsOutput);
});

test('wrong source trust key, changed approval checkpoint and damaged companion publish neither hint', async t => {
  const { root, options, source, lfs } = await fixture(t);
  const otherKey = join(root, 'unrelated.pem');
  await writeFile(otherKey, generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }));
  await assert.rejects(catalogRepositoryBackupPair({ ...options, trustKey: otherKey }), { code: 'backup_untrusted_signer' });
  const changed = { ...options.checkpoint, approval_sha256: '0'.repeat(64) };
  await assert.rejects(catalogRepositoryBackupPair({ ...options, checkpoint: changed }), { code: 'backup_chunk_approval_changed' });
  const alias = join(root, 'source-hardlink');
  await link(options.input, alias);
  await assert.rejects(catalogRepositoryBackupPair({ ...options, lfsInput: alias,
    expectedLfsBytes: String(source.length), expectedLfsSha256: digest(source) }),
    { code: 'backup_chunk_separate_inputs_required' });
  const damaged = Buffer.from(lfs);
  damaged[damaged.length - 1] ^= 1;
  await writeFile(options.lfsInput, damaged);
  await assert.rejects(catalogRepositoryBackupPair(options), { code: 'backup_artifact_mismatch' });
  await missing(options.output);
  await missing(options.lfsOutput);
  assert.deepEqual(await readFile(options.lfsInput), damaged);
  assert.deepEqual((await readdir(root)).filter(name => name.startsWith('.fg-backup-chunks-')), []);
});

for (const interruption of ['race', 'observer']) {
  test('second catalog publication ' + interruption + ' retains the completed source receipt', async t => {
    const { options, source } = await fixture(t);
    let intercepted = false;
    const competitor = Buffer.from('other publisher');
    const onProgress = async event => {
      if (event.phase !== 'before_publication') return;
      try { await lstat(options.output); }
      catch (error) { if (error.code === 'ENOENT') return; throw error; }
      intercepted = true;
      if (interruption === 'observer') throw new Error('stop before companion link');
      await writeFile(options.lfsOutput, competitor, { flag: 'wx', mode: 0o600 });
    };
    let sourceReceipt;
    await assert.rejects(catalogRepositoryBackupPair({ ...options, onProgress }), error => {
      assert.equal(error.code, interruption === 'race' ? 'EEXIST' : 'backup_chunk_observer_failed');
      sourceReceipt = error.source_catalog;
      return true;
    });
    assert.equal(intercepted, true);
    assert.equal(sourceReceipt?.state, 'complete');
    assert.equal(sourceReceipt.output, options.output);
    assert.equal(sourceReceipt.archive.sha256, digest(source));
    assert.equal(sourceReceipt.sha256, digest(await readFile(options.output)));
    if (interruption === 'race') assert.deepEqual(await readFile(options.lfsOutput), competitor);
    else await missing(options.lfsOutput);
  });
}
