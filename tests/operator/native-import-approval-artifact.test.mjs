// Verify genuine DSSE signatures and policy lifetime. The caller owns the
// file measurement; this adapter only compares it with authenticated metadata.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { attestationPAE, signSourceBackup } from '../../scripts/lib/source-attestation.mjs';
import { APPROVAL_FILES, prepareImportApproval, recoverImportApproval } from '../../scripts/lib/native-import-approval.mjs';
import { importLifetime } from '../../scripts/lib/native-import-process.mjs';

const keys = generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const body = Buffer.from([0, 97, 255, 13, 10]);
const measured = { bytes: body.length, sha256: createHash('sha256').update(body).digest('hex') };
const policy = { repository: 'leases/native', minimum_sequence: '42' };
const maximum = 16 * 1024 ** 3;
const refused = code => error => error.code === code;
async function signed(metadata = {}) {
  return signSourceBackup(body, Buffer.from(keys.privateKey), { repository: policy.repository, sequence: '42', ...metadata });
}
async function prepare(envelope, maximumBytes = maximum, signal) {
  const files = new Map([['envelope', envelope], ['key', Buffer.from(keys.publicKey)]]);
  return prepareImportApproval({ envelope: 'envelope', key: 'key', policy },
    async name => files.get(name), importLifetime(60000, signal), maximumBytes);
}

test('fresh and recovered approvals bind the same stream measurements and retained bytes', async () => {
  const active = await prepare((await signed()).envelope);
  const files = new Map(active.files);
  const recovered = await recoverImportApproval(active.binding, async name => files.get(name), importLifetime(60000), maximum);
  for (const approval of [active, recovered]) {
    assert.deepEqual(approval.artifact, measured);
    assert.ok(Object.isFrozen(approval.artifact));
    assert.deepEqual(await approval.checkArtifact(measured), await approval.check(body));
    assert.equal((await approval.checkArtifact(measured)).object_closure_verified, false);
    for (const other of [{ ...measured, bytes: 4 }, { ...measured, sha256: '0'.repeat(64) }]) {
      await assert.rejects(approval.checkArtifact(other), refused('attestation_artifact_mismatch'));
    }
  }
  // Changing returned persistence material must fail recovery without changing
  // the in-process approval's trusted signature.
  files.get(APPROVAL_FILES[0])[0] ^= 1;
  await assert.rejects(recoverImportApproval(active.binding, async name => files.get(name),
    importLifetime(60000), maximum), refused('native_import_approval_changed'));
  await active.checkArtifact(measured);
});

test('stream measurement requires a positive bounded integer and canonical digest', async () => {
  const approval = await prepare((await signed()).envelope, body.length);
  for (const bytes of [null, '5', -0, -1, 1.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, 5n]) {
    await assert.rejects(approval.checkArtifact({ ...measured, bytes }), refused('invalid_attestation_artifact'));
  }
  for (const sha256 of [null, [measured.sha256], measured.sha256.toUpperCase(), measured.sha256 + '\n', '']) {
    await assert.rejects(approval.checkArtifact({ ...measured, sha256 }), refused('invalid_attestation_artifact'));
  }
  for (const other of [null, [], { bytes: body.length }, { ...measured, from_report: true }]) {
    await assert.rejects(approval.checkArtifact(other), refused('invalid_attestation_artifact'));
  }
  await assert.rejects(approval.checkArtifact({ ...measured, bytes: body.length + 1 }), refused('attestation_bundle_byte_limit'));
  await assert.rejects(approval.check(Buffer.alloc(body.length + 1)), refused('attestation_bundle_byte_limit'));
});

test('stream comparison repeats expiry and cancellation checks after preflight', async t => {
  let now = Math.floor(Date.now() / 1000) * 1000;
  t.mock.method(Date, 'now', () => now);
  const expires = now + 6000;
  const envelope = (await signed({ expires_at: new Date(expires).toISOString().replace('.000Z', 'Z') })).envelope;
  const controller = new AbortController();
  const approval = await prepare(envelope, maximum, controller.signal);
  await approval.checkArtifact(measured);
  now = expires;
  await assert.rejects(approval.checkArtifact(measured), refused('attestation_expired'));
  await assert.rejects(approval.check(body), refused('attestation_expired'));
  controller.abort();
  await assert.rejects(approval.checkArtifact(measured), refused('native_import_cancelled'));
});

test('preflight accepts a signed 16 GiB descriptor only within its caller-selected maximum', async () => {
  const small = await signed();
  const envelope = JSON.parse(small.envelope);
  const artifact = { ...small.statement.artifact, bytes: maximum };
  const payload = Buffer.from(JSON.stringify({ ...small.statement, artifact }));
  envelope.payload = payload.toString('base64');
  envelope.signatures[0].sig = sign(null, attestationPAE(payload), keys.privateKey).toString('base64');
  const encoded = Buffer.from(JSON.stringify(envelope));
  const approval = await prepare(encoded);
  assert.deepEqual(approval.artifact, { bytes: maximum, sha256: measured.sha256 });
  await assert.rejects(approval.checkArtifact(measured), refused('attestation_artifact_mismatch'));
  await assert.rejects(prepare(encoded, maximum - 1), refused('invalid_attestation_artifact'));
});
