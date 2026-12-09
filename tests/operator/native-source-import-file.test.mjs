// The operator, filesystem, bundle construction and Ed25519 approval are real.
// Only the native verifier, repository admission and outcome observer are simulated.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtemp, mkdir, open, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { createDeflate, deflateSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { signSourceBackupFile } from '../../scripts/lib/source-attestation.mjs';

const CLI = fileURLToPath(new URL('../../scripts/import_git_bundle_native.mjs', import.meta.url));
const MIB = 1024 * 1024;
const sha = body => createHash('sha256').update(body).digest('hex');
const ref = 'refs/heads/main', policy = { repository: 'owner/project', minimum_sequence: '9007199254740993' };
const profile = 'file-backed-native-full-bundle-v1';

function packHeader(type, length) {
  const header = [];
  let b = (type << 4) | (length % 16);
  for (length = Math.floor(length / 16); length; length = Math.floor(length / 128)) {
    header.push(b | 128); b = length % 128;
  }
  return Buffer.from([...header, b]);
}

// One reachable commit, tree and blob. Level 0 yields a bundle above the old
// wire limit. Level 1 compresses the same logical content into less than 1 MiB.
async function writeBundle(path, format, blobBytes, level) {
  const chunk = Buffer.alloc(65536);
  function* blobChunks() {
    for (let left = blobBytes; left > 0; left -= chunk.length) yield chunk.subarray(0, Math.min(left, chunk.length));
  }
  const blob = createHash(format).update(`blob ${blobBytes}\0`);
  for (const bytes of blobChunks()) blob.update(bytes);
  const objectId = (kind, bytes) => createHash(format).update(`${kind} ${bytes.length}\0`).update(bytes).digest('hex');
  const tree = Buffer.concat([Buffer.from('100644 data.bin\0'), blob.digest()]);
  const commit = Buffer.from(`tree ${objectId('tree', tree)}\nauthor A <a@invalid> 1 +0000\ncommitter A <a@invalid> 1 +0000\n\nlarge native import\n`);
  const tip = objectId('commit', commit);
  const header = format === 'sha1' ? '# v2 git bundle\n' : '# v3 git bundle\n@object-format=sha256\n';
  const bundleHead = Buffer.from(`${header}${tip} ${ref}\n\n`);
  const file = await open(path, 'wx', 0o600);
  const artifact = createHash('sha256'), checksum = createHash(format), packHash = createHash('sha256');
  let packBytes = 0;
  async function append(bytes) {
    artifact.update(bytes);
    for (let offset = 0; offset < bytes.length;) {
      const { bytesWritten } = await file.write(bytes, offset, bytes.length - offset);
      assert.ok(bytesWritten); offset += bytesWritten;
    }
  }
  async function appendPack(bytes) {
    checksum.update(bytes); packHash.update(bytes); packBytes += bytes.length;
    await append(bytes);
  }
  try {
    await append(bundleHead);
    await appendPack(Buffer.from('5041434b0000000200000003', 'hex'));
    for (const [kind, bytes] of [[1, commit], [2, tree]]) {
      await appendPack(packHeader(kind, bytes.length)); await appendPack(deflateSync(bytes));
    }
    await appendPack(packHeader(3, blobBytes));
    const stream = Readable.from(blobChunks(), { objectMode: false }).pipe(createDeflate({ level, chunkSize: 65536 }));
    for await (const bytes of stream) await appendPack(bytes);
    const trailer = checksum.digest();
    packHash.update(trailer); packBytes += trailer.length; await append(trailer);
    return { tip, format, blobBytes, payloadBytes: blobBytes + tree.length + commit.length, objectCount: 3,
      packBytes, packSha256: packHash.digest('hex'), packChecksum: trailer.toString('hex'),
      sha256: artifact.digest('hex'), bytes: packBytes + bundleHead.length };
  } finally { await file.close(); }
}

async function harness(t, { format = 'sha1', blobBytes, level, signed = false, action = 'commit', pin = true }) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'fg-file-import-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const source = join(root, 'source.bundle'), storage = join(root, 'node'), recovery = join(root, 'recovery');
  const fg = join(root, 'fake-fg.mjs'), guard = join(root, 'operator-allocation-guard.cjs');
  await mkdir(storage, { mode: 0o700 });
  const fake = await readFile(new URL('fixtures/native-import-fake.mjs', import.meta.url), 'utf8');
  await writeFile(fg, `#!${process.execPath}\n${fake}`, { mode: 0o700 });
  const bundle = await writeBundle(source, format, blobBytes, level);
  const setMode = changes => writeFile(join(root, 'mode.json'), JSON.stringify({ ...bundle, import: action, ...changes }));
  await setMode({});
  // Node's old-space cap alone does not bound external Buffer storage. Guard
  // the operator's allocations directly; the native child runs separately.
  await writeFile(guard, `
    for (const fn of ['alloc', 'allocUnsafe', 'allocUnsafeSlow']) {
      const original = Buffer[fn];
      Buffer[fn] = function(size, ...rest) {
        if (size > 4 * 1024 * 1024) throw new Error('operator_requested_artifact_sized_buffer');
        return original(size, ...rest);
      };
    }
    const concat = Buffer.concat;
    Buffer.concat = function(parts, len) {
      if ((len ?? parts.reduce((n, p) => n + p.length, 0)) > 4 * 1024 * 1024) throw new Error('operator_collected_artifact_chunks');
      return concat(parts, len);
    };
  `);
  const common = ['--trusted-local', '--fg', fg, '--timeout-secs', '90'];
  const signedArgs = [];
  const envelope = join(root, 'source.dsse'), key = join(root, 'key.pem');
  if (signed) {
    const keys = generateKeyPairSync('ed25519');
    const approval = await signSourceBackupFile(source, Buffer.from(keys.privateKey.export({ type: 'pkcs8', format: 'pem' })),
      { repository: policy.repository, sequence: policy.minimum_sequence }, { maximumBytes: bundle.bytes });
    assert.equal(approval.statement.artifact.sha256, bundle.sha256);
    assert.equal(approval.statement.artifact.bytes, bundle.bytes);
    await writeFile(envelope, approval.envelope, { mode: 0o600 });
    await writeFile(key, keys.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
    signedArgs.push('--attestation', envelope, '--trust-key', key, '--source-repository', policy.repository,
      '--minimum-sequence', policy.minimum_sequence);
  }
  function invoke(verb, extra = []) {
    const args = verb === 'import' ? [source, ...common, '--storage', storage, '--tenant', '1'.repeat(32),
      '--repository-id', '2'.repeat(32), '--principal', '3'.repeat(32), '--object-format', format,
      '--recovery-directory', recovery, ...(pin ? ['--expect-sha256', bundle.sha256] : []), '--expect-ref', `${ref}=${bundle.tip}`,
      '--exact-refs', ...signedArgs] : [recovery, ...common];
    const result = spawnSync(process.execPath, ['--max-old-space-size=48', '--require', guard, CLI, verb, ...args, ...extra],
      { encoding: 'utf8', maxBuffer: MIB, timeout: 100000 });
    assert.ifError(result.error); assert.equal(result.signal, null);
    assert.doesNotMatch(result.stderr, /operator_requested_artifact_sized_buffer|operator_collected_artifact_chunks/);
    return { status: result.status, data: JSON.parse(result.status === 2 ? result.stderr : result.stdout) };
  }
  async function log(name) {
    try { return (await readFile(join(root, name + '.jsonl'), 'utf8')).trim().split('\n').filter(Boolean).map(JSON.parse); }
    catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  }
  return { root, source, storage, recovery, bundle, envelope, key, invoke, log, setMode,
    intent: async () => JSON.parse(await readFile(join(recovery, 'intent.json'), 'utf8')) };
}

function budgets(input, expanded, blob) {
  return ['--file-backed', '--max-input-mib', String(input), '--max-expanded-mib', String(expanded), '--max-blob-mib', String(blob)];
}
function checkBudgets(args, input, expanded, blob) {
  assert.ok(args.includes('--file-backed'));
  for (const [flag, value] of [['--max-input-mib', input], ['--max-expanded-mib', expanded], ['--max-blob-mib', blob]]) {
    assert.equal(args.filter(arg => arg === flag).length, 1);
    assert.equal(args[args.indexOf(flag) + 1], String(value));
  }
  const timeout = Number(args[args.indexOf('--timeout-secs') + 1]);
  assert.ok(Number.isInteger(timeout) && timeout > 0 && timeout <= 90);
}

test('signed import over 128 MiB reuses the original file budgets, bytes and key after an uncertain response', async t => {
  const h = await harness(t, { blobBytes: 128 * MIB + 3, level: 0, signed: true, action: 'fail-before' });
  assert.ok(h.bundle.bytes > 128 * MIB && h.bundle.bytes < 129 * MIB);
  const failed = h.invoke('import', budgets(129, 137, 131));
  assert.equal(failed.status, 2, JSON.stringify(failed.data));
  assert.equal(failed.data.details?.submission_attempted, true, JSON.stringify(failed.data));
  const intent = await h.intent();
  assert.equal(intent.schema_version, 4); assert.equal(intent.storage_profile, profile);
  assert.deepEqual([intent.max_input_mib, intent.max_expanded_mib, intent.max_blob_mib], [129, 137, 131]);
  assert.equal(intent.artifact.sha256, h.bundle.sha256); assert.equal(intent.artifact.bytes, h.bundle.bytes);
  assert.equal(intent.approval.envelope_sha256, sha(await readFile(h.envelope)));
  assert.equal(intent.approval.public_key_sha256, sha(await readFile(h.key)));
  const snapshot = join(h.recovery, 'source.bundle');
  assert.equal((await stat(snapshot)).size, h.bundle.bytes);
  await Promise.all([h.source, h.envelope, h.key].map(path => rm(path)));
  const initialStatus = h.invoke('status');
  assert.equal(initialStatus.status, 4); assert.equal(initialStatus.data.outcome, 'unknown_pending');
  await h.setMode({ import: 'commit' });
  const retry = h.invoke('retry', ['--intent-sha256', failed.data.details.intent_sha256]);
  assert.equal(retry.status, 0, JSON.stringify(retry.data));
  assert.equal(retry.data.source_approval.checked_before_this_submission, true);
  assert.equal(retry.data.artifact_sha256, h.bundle.sha256);
  const calls = await h.log('calls');
  for (const command of ['verify', 'import']) {
    const attempts = calls.filter(argv => argv[0] === 'bundle' && argv[1] === command);
    assert.equal(attempts.length, 2);
    for (const args of attempts) checkBudgets(args, 129, 137, 131);
  }
  const attempts = await h.log('attempts'), submitted = await h.log('submissions');
  assert.deepEqual(attempts.map(a => a.key), [intent.idempotency_key, intent.idempotency_key]);
  assert.deepEqual(submitted.map(s => s.digest), [h.bundle.sha256]);
  for (const file of ['source.bundle', 'approval.dsse.json', 'trusted-public-key.pem']) await rm(join(h.recovery, file));
  const terminal = h.invoke('status');
  assert.equal(terminal.status, 0); assert.deepEqual(terminal.data.terminal, retry.data.terminal);
  assert.equal(terminal.data.submission_attempted, false);
});

test('a compressed SHA-256 bundle needs independent input, expanded and per-blob allowances', async t => {
  const h = await harness(t, { format: 'sha256', blobBytes: 128 * MIB + 17, level: 1, action: 'lose-commit' });
  assert.ok(h.bundle.bytes < MIB && h.bundle.payloadBytes > 128 * MIB);
  for (const values of [[1, 128, 130], [1, 131, 32]]) {
    const result = h.invoke('import', budgets(...values)); assert.equal(result.status, 2, JSON.stringify(result.data));
    assert.equal((await h.log('attempts')).length, 0);
  }
  const started = h.invoke('import', budgets(1, 131, 130));
  assert.equal(started.status, 2);
  assert.equal(started.data.details?.submission_attempted, true, JSON.stringify(started.data));
  assert.equal((await h.intent()).approval, null);
  await rm(h.source); await rm(join(h.recovery, 'source.bundle'));
  const terminal = h.invoke('retry');
  assert.equal(terminal.status, 0); assert.equal(terminal.data.submission_attempted, false);
  assert.equal(terminal.data.artifact_bytes, h.bundle.bytes);
  assert.equal((await h.log('attempts')).length, 1);
  const imports = (await h.log('calls')).filter(args => args[1] === 'import');
  checkBudgets(imports[0], 1, 131, 130);
});

test('a changed retained artifact or approval cannot be resubmitted', async t => {
  const h = await harness(t, { blobBytes: 1 * MIB, level: 1, signed: true, action: 'fail-before' });
  const failed = h.invoke('import', ['--file-backed']);
  assert.equal(failed.data.details?.submission_attempted, true, JSON.stringify(failed.data));
  const intent = await h.intent();
  assert.deepEqual([intent.max_input_mib, intent.max_expanded_mib, intent.max_blob_mib], [16, 128, 32]);
  const approval = join(h.recovery, 'approval.dsse.json'), approved = await readFile(approval);
  await writeFile(approval, Buffer.concat([approved, Buffer.from('\n')]));
  assert.equal(h.invoke('retry').data.error, 'native_import_approval_changed');
  await writeFile(approval, approved);
  const snapshot = join(h.recovery, 'source.bundle');
  const bytes = await readFile(snapshot); bytes[bytes.length - 1] ^= 1; await writeFile(snapshot, bytes);
  assert.equal(h.invoke('retry').status, 2);
  assert.equal(h.invoke('status').data.outcome, 'unknown_pending');
  assert.equal((await h.log('attempts')).length, 1);
});

test('the signed byte identity alone catches a same-length source change before starting fg', async t => {
  const h = await harness(t, { blobBytes: MIB, level: 1, signed: true, pin: false });
  const bytes = await readFile(h.source);
  bytes[bytes.length - 1] ^= 1; await writeFile(h.source, bytes);
  const result = h.invoke('import', ['--file-backed']);
  assert.equal(result.status, 2);
  assert.equal(result.data.error, 'native_expected_sha256_mismatch');
  assert.deepEqual(await h.log('calls'), []);
  await assert.rejects(stat(h.recovery), { code: 'ENOENT' });
});
