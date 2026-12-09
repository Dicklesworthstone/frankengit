import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { recoverRepositoryBackup } from '../lib/repository-backup-recovery.mjs';
import { withRepositoryBackupWitness } from '../lib/repository-backup-witness.mjs';
import { recoveryFixture, DATA } from './backup-recovery-fixture.mjs';

const cases = [
  ['Git repair catalog', (media, root) => ({ repairCatalog: join(media, 'catalog'), repairReplicas: [join(root, 'unavailable-replica')] })],
  ['Git repair replica', (media, root) => ({ repairCatalog: join(root, 'unavailable-catalog'), repairReplicas: [join(media, 'replica')] })],
  ['local source copy', media => ({ localInputs: [join(media, 'source')] })],
  ['HTTPS source capabilities', media => ({ sourceFile: join(media, 'urls') })],
  ['TLS CA file', (media, root) => ({ sourceFile: join(root, 'urls'), caFile: join(media, 'ca.pem') })],
  ['LFS HTTPS capabilities', (media, root) => ({ sourceFile: join(root, 'urls'), lfsSourceFile: join(media, 'lfs-urls'),
    expectedLfsBytes: '1', expectedLfsSha256: 'a'.repeat(64) })],
];

for (const [label, acquisition] of cases) test(label + ' availability is checked after witnessing a singleton signed checkpoint', async t => {
  const f = await recoveryFixture(t);
  await f.sign(DATA, { head_generation: '17' });
  const { sourceFile, caFile, ...base } = f.verifyOptions();
  // Media disconnection can leave an ordinary file where a mount used to be.
  // Its ENOTDIR is an acquisition failure after authentication and observation.
  const media = join(f.root, 'offline-media');
  await writeFile(media, 'media is offline');
  await assert.rejects(recoverRepositoryBackup({ ...base, ...acquisition(media, f.root) }), { code: 'ENOTDIR' });
  const state = await withRepositoryBackupWitness(f.witness, f.trustKey, f.options.policy, {}, witness => witness.snapshot());
  assert.equal(state.highest_observed_generation, '17');
  assert.deepEqual(await f.events(), []); assert.deepEqual(f.requests, []);
});
