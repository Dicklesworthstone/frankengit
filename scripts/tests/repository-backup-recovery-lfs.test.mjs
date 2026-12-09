// Operator composition with real signatures, HTTPS, files and reaped processes.
// The labelled peer supplies a test-only pair oracle, NOT native FGLF/Git proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { writeFile, readFile, readdir, unlink, lstat, mkdir, symlink, link } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { recoverRepositoryBackup, repositoryBackupRecoveryOptions } from '../lib/repository-backup-recovery.mjs';
import { BACKUP_CHUNK_BYTES as CHUNK, catalogRepositoryBackupChunks, catalogRepositoryBackupLfsChunks } from '../lib/repository-backup-chunks.mjs';
import { withRepositoryBackupWitness } from '../lib/repository-backup-witness.mjs';
import { replicateRepositoryBackup } from '../lib/repository-backup-replication.mjs';
import { recoveryArguments } from '../recover_repository_backup.mjs';
import { recoveryFixture, digest } from './backup-recovery-fixture.mjs';

const LFS = Buffer.alloc(131073, 0x6c);
const SOURCE = Buffer.from(JSON.stringify({ TEST_ONLY_EXPECTED_COMPANION: digest(LFS), padding: 's'.repeat(65536) }));
const CLI = fileURLToPath(new URL('../recover_repository_backup.mjs', import.meta.url));
const code = expected => error => { assert.equal(error.code, expected); return true; };
const missing = path => assert.rejects(lstat(path), { code: 'ENOENT' });
const snapshot = f => withRepositoryBackupWitness(f.witness, f.trustKey, f.options.policy, {}, witness => witness.snapshot());
async function fixture(t, format = 'sha256') {
  const f = await recoveryFixture(t, format), lfsArchive = join(f.root, 'independent.fglfs');
  await f.sign(SOURCE, { head_generation: '2' });
  f.setHandler((_, response) => { response.writeHead(200, { 'content-length': SOURCE.length }); response.end(SOURCE); });
  await writeFile(lfsArchive, LFS, { mode: 0o600 });
  Object.assign(f.options, { lfsArchive, expectedLfsSha256: digest(LFS), maximumBytes: LFS.length,
    maximumAcquisitionBytes: SOURCE.length * 4 });
  return f;
}
async function row(f, name, generation, extra = {}) {
  const signed = await f.sign(SOURCE, { head_generation: generation });
  const approval = join(f.root, name + '.approval'); await writeFile(approval, signed.envelope);
  return { approval, sourceFile: f.sourceFile, caFile: f.caFile, ...extra };
}
function selectedOptions(f, candidates, extra = {}) {
  const { approval, sourceFile, caFile, lfsArchive, expectedLfsSha256, ...base } = f.verifyOptions();
  return { ...base, candidates, ...extra };
}
const companion = f => ({ lfsArchive: f.options.lfsArchive, expectedLfsSha256: f.options.expectedLfsSha256 });
async function untouched(f) {
  assert.deepEqual(await f.events(), []); await missing(f.options.destination); await missing(f.options.approvalRecord);
}
async function unlocked(f) { await missing(join(f.witness, '.witness-lock')); }
function commonArgs(f, operation = 'restore') {
  const o = f.options;
  return [operation, '--cache-directory', o.cacheDirectory, '--trust-key', o.trustKey, '--witness', o.witness,
    '--fg', o.fg, '--trusted-local', '--verification-instance', o.verificationInstance,
    ...Object.entries(o.policy).flatMap(([key, value]) => ['--' + key.replaceAll('_', '-'), value]),
    '--max-archive-bytes', String(o.maximumBytes), '--max-acquisition-bytes', String(o.maximumAcquisitionBytes),
    ...(operation === 'restore' ? ['--destination', o.destination, '--destination-instance', o.destinationInstance,
      '--approval-record', o.approvalRecord] : [])];
}
function singletonArgs(f, operation = 'restore') {
  return [...commonArgs(f, operation), '--approval', f.approval, '--sources', f.sourceFile, '--ca-file', f.caFile,
    '--lfs-archive', f.options.lfsArchive, '--expected-lfs-sha256', digest(LFS)];
}
function launch(t, args) {
  const child = spawn(process.execPath, [CLI, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.on('data', bytes => { stdout += bytes; }); child.stderr.on('data', bytes => { stderr += bytes; });
  const done = new Promise((resolve, reject) => { child.once('error', reject); child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr })); });
  t.after(async () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); await done; });
  return { child, done };
}

for (const format of ['sha1', 'sha256']) test(`${format}: recovery restores source with its separately retained pinned companion`, async t => {
  const f = await fixture(t, format), before = (await lstat(f.options.lfsArchive)).ino;
  const result = await recoverRepositoryBackup(f.options);
  assert.equal(result.state, 'complete'); assert.equal(result.native.native.lfs_payloads_restored, true);
  assert.deepEqual(result.native.native.lfs_companion, { sha256: digest(LFS), bytes: String(LFS.length),
    objects: '1', payload_bytes: String(LFS.length), exact_snapshot: true });
  assert.equal(result.acquisition.receipt.streaming.total_payload_bytes_read, String(4 * SOURCE.length));
  assert.deepEqual(await readFile(join(f.options.destination, 'TEST_ONLY_COMPANION_BYTES')), LFS);
  assert.deepEqual(await readFile(f.options.lfsArchive), LFS); assert.equal((await lstat(f.options.lfsArchive)).ino, before);
  const record = JSON.parse(await readFile(f.options.approvalRecord));
  assert.equal(record.type, 'repository_backup_restore_approval_v3');
  assert.deepEqual(record.lfs_companion, { sha256: digest(LFS), bytes: String(LFS.length) });
  assert.deepEqual((await f.events()).map(event => event.operation), ['verify', 'restore']);
  assert((await f.events()).every(event => event.lfs_archive === f.options.lfsArchive && event.lfs_sha256 === digest(LFS)));
  assert((await readdir(f.destination)).every(name => !name.endsWith('.fglfs'))); await unlocked(f);
});

test('paired recovery verify proves the pair without reserving native restore paths', async t => {
  const f = await fixture(t), result = await recoverRepositoryBackup(f.verifyOptions());
  assert.equal(result.native.native.lfs_payloads_verified, true); assert.equal(result.native.destination_changed, false);
  assert.deepEqual((await f.events()).map(event => event.operation), ['verify']);
  await missing(f.options.destination); await missing(f.options.approvalRecord); await unlocked(f);
});

for (const mode of ['local', 'reconstructed']) test(`${mode} source acquisition forwards the retained companion without a network request`, async t => {
  const f = await fixture(t), { sourceFile, caFile, ...options } = f.options;
  if (mode === 'local') options.localInputs = [f.local];
  else {
    options.repairCatalog = join(f.root, 'source-chunks.json'); options.repairReplicas = [f.local];
    await catalogRepositoryBackupChunks({ input: f.local, output: options.repairCatalog, approval: f.approval,
      trustKey: f.trustKey, policy: f.options.policy, maximumBytes: LFS.length });
  }
  const result = await recoverRepositoryBackup(options);
  assert.equal(result.acquisition.mode, mode); assert.equal(result.native.native.lfs_payloads_restored, true);
  assert.deepEqual(f.requests, []); assert.deepEqual(await readFile(f.options.lfsArchive), LFS); await unlocked(f);
});

test('only the signed highest candidate companion is resolved, and caller mutation cannot retarget it', async t => {
  const f = await fixture(t), low = await row(f, 'low', '1', {
    lfsArchive: join(f.root, 'absent-parent', 'unused.fglfs'), expectedLfsSha256: '0'.repeat(64) });
  const high = await row(f, 'high', '9007199254740993', companion(f)), candidates = [low, high];
  let changed = false;
  const result = await recoverRepositoryBackup(selectedOptions(f, candidates, { onProgress(event) {
    if (event.stage === 'selection' && !changed) {
      changed = true; high.lfsArchive = low.lfsArchive; high.expectedLfsSha256 = low.expectedLfsSha256; candidates.reverse();
    }
  } }));
  assert(changed); assert.equal(result.checkpoint_selection.selected_index, 1);
  assert.equal(result.recovery_witness.highest_observed_generation, '9007199254740993');
  assert.equal(result.native.native.lfs_companion.sha256, digest(LFS)); assert.equal(f.requests.length, 1);
});

test('exact highest-envelope pin selects its own companion plan without borrowing from an alias', async t => {
  const f = await fixture(t), a = await row(f, 'a', '2', {
    lfsArchive: join(f.root, 'absent-parent', 'unused.fglfs'), expectedLfsSha256: digest(LFS) });
  const b = { ...a, ...companion(f), approval: join(f.root, 'b.approval') };
  await writeFile(b.approval, JSON.stringify(JSON.parse(await readFile(a.approval)), null, 2));
  const first = await recoverRepositoryBackup(selectedOptions(f, [b, a]));
  await assert.rejects(recoverRepositoryBackup(selectedOptions(f, [a, b])), { code: 'ENOENT' });
  const result = await recoverRepositoryBackup(selectedOptions(f, [a, b], { checkpoint: first.checkpoint }));
  assert.equal(result.checkpoint_selection.selected_index, 1); assert.deepEqual(result.checkpoint, first.checkpoint);
  assert.equal(result.acquisition.mode, 'cached'); assert.equal(f.requests.length, 1);
});

test('missing highest companion retains the new root and cannot fall back to an intact cached lower source', async t => {
  const f = await fixture(t), low = await row(f, 'low', '1');
  await recoverRepositoryBackup(selectedOptions(f, [low]));
  const high = await row(f, 'high', '2', { lfsArchive: join(f.root, 'absent-parent', 'missing.fglfs'), expectedLfsSha256: digest(LFS) });
  await assert.rejects(recoverRepositoryBackup(selectedOptions(f, [low, high])), { code: 'ENOENT' });
  assert.equal((await snapshot(f)).highest_observed_generation, '2');
  assert.equal(f.requests.length, 1); assert.equal((await f.events()).length, 1);
  await assert.rejects(recoverRepositoryBackup(selectedOptions(f, [low])), code('backup_below_witness')); await unlocked(f);
});

test('singleton missing companion is inspected only after signed evidence is retained', async t => {
  const f = await fixture(t);
  await assert.rejects(recoverRepositoryBackup({ ...f.options, lfsArchive: join(f.root, 'absent-parent', 'missing.fglfs') }), { code: 'ENOENT' });
  assert.equal((await snapshot(f)).highest_observed_generation, '2'); assert.deepEqual(f.requests, []); await untouched(f);
});

test('invalid source signature refuses before consulting a missing local companion', async t => {
  const f = await fixture(t), envelope = JSON.parse(await readFile(f.approval));
  envelope.signatures[0].sig = Buffer.alloc(64).toString('base64'); await writeFile(f.approval, JSON.stringify(envelope));
  await assert.rejects(recoverRepositoryBackup({ ...f.options, lfsArchive: join(f.root, 'absent-parent', 'missing.fglfs') }), code('backup_invalid_signature'));
  assert.deepEqual(f.requests, []); await untouched(f);
});

for (const defect of ['corrupt', 'wrong-pair', 'wrong-receipt']) test(`selected ${defect} companion refuses without a lower-checkpoint retry`, async t => {
  const f = await fixture(t), low = await row(f, 'low', '1'), high = await row(f, 'high', '2', companion(f));
  if (defect !== 'wrong-receipt') {
    const wrong = Buffer.alloc(LFS.length, 0x77); await writeFile(f.options.lfsArchive, wrong);
    if (defect === 'wrong-pair') high.expectedLfsSha256 = digest(wrong);
  } else await f.configure({ mode: 'wrong_lfs_receipt' });
  const expected = defect === 'corrupt' ? 'backup_lfs_digest_mismatch'
    : defect === 'wrong-pair' ? 'backup_native_refused' : 'backup_native_lfs_receipt_mismatch';
  await assert.rejects(recoverRepositoryBackup(selectedOptions(f, [low, high], { operation: 'restore',
    destination: f.options.destination, destinationInstance: '12', approvalRecord: f.options.approvalRecord })), error => {
    code(expected)(error); if (defect === 'wrong-pair') assert.equal(error.native_exit_code, 96); return true;
  });
  assert.equal((await snapshot(f)).highest_observed_generation, '2'); assert.equal(f.requests.length, 1);
  assert(!(await f.events()).some(event => event.operation === 'restore'));
  await missing(f.options.destination); await missing(f.options.approvalRecord); await unlocked(f);
});

for (const defect of ['oversized', 'directory', 'symlink']) test(`${defect} companion refuses before acquiring source bytes`, async t => {
  const f = await fixture(t); let lfsArchive = f.options.lfsArchive;
  if (defect === 'oversized') await writeFile(lfsArchive, Buffer.alloc(LFS.length + 1));
  if (defect === 'directory') { lfsArchive = join(f.root, 'lfs-directory'); await mkdir(lfsArchive); }
  if (defect === 'symlink') { lfsArchive = join(f.root, 'lfs-link'); await symlink(f.options.lfsArchive, lfsArchive); }
  await assert.rejects(recoverRepositoryBackup({ ...f.options, lfsArchive }), code('backup_file_size_or_type'));
  assert.equal((await snapshot(f)).highest_observed_generation, '2'); assert.deepEqual(f.requests, []); await untouched(f);
});

for (const field of ['cacheDirectory', 'witness', 'destination', 'approvalRecord']) test(`companion is physically separated from ${field}`, async t => {
  const f = await fixture(t), alias = join(f.root, 'alias');
  if (['cacheDirectory', 'witness'].includes(field)) {
    await symlink(f.options[field], alias);
    await assert.rejects(recoverRepositoryBackup({ ...f.options, lfsArchive: join(alias, 'companion') }), code('backup_recovery_separate_paths_required'));
  } else {
    const output = join(f.root, 'output-parent'); await mkdir(output, { mode: 0o700 }); await symlink(output, alias);
    const target = join(output, 'target');
    await assert.rejects(recoverRepositoryBackup({ ...f.options, [field]: target, lfsArchive: join(alias, 'target') }), code('backup_recovery_separate_paths_required'));
  }
  assert.deepEqual(f.requests, []); await untouched(f); await unlocked(f);
});

for (const control of ['approval', 'trustKey', 'sourceFile', 'caFile']) test(`companion hard-link alias of original ${control} refuses before acquisition`, async t => {
  const f = await fixture(t), alias = join(f.root, 'linked-companion'); await link(f.options[control], alias);
  await assert.rejects(recoverRepositoryBackup({ ...f.options, lfsArchive: alias }), code('backup_lfs_separate_path_required'));
  assert.deepEqual(f.requests, []); await untouched(f); await unlocked(f);
});

test('selected companion cannot alias a losing original approval through a hard link', async t => {
  const f = await fixture(t), low = await row(f, 'low', '1'), high = await row(f, 'high', '2', companion(f));
  high.lfsArchive = join(f.root, 'linked-lower-approval'); await link(low.approval, high.lfsArchive);
  await assert.rejects(recoverRepositoryBackup(selectedOptions(f, [low, high])), code('backup_lfs_separate_path_required'));
  assert.equal((await snapshot(f)).highest_observed_generation, '2'); assert.deepEqual(f.requests, []); await untouched(f);
});

for (const phase of ['checkpoint_pinned', 'acquisition_complete', 'preflight_verified']) test(`companion parent redirection at ${phase} refuses before subsequent native work`, async t => {
  const f = await fixture(t), one = join(f.root, 'one'), two = join(f.root, 'two'), alias = join(f.root, 'alias');
  await mkdir(one, { mode: 0o700 }); await mkdir(two, { mode: 0o700 });
  await writeFile(join(one, 'companion'), LFS); await writeFile(join(two, 'companion'), LFS); await symlink(one, alias);
  await assert.rejects(recoverRepositoryBackup({ ...f.options, lfsArchive: join(alias, 'companion'), async onProgress(event) {
    if (event.phase === phase) { await unlink(alias); await symlink(two, alias); }
  } }), code('backup_recovery_path_changed'));
  assert.equal((await f.events()).length, phase === 'preflight_verified' ? 1 : 0);
  await missing(f.options.destination); await missing(f.options.approvalRecord); await unlocked(f);
});

test('lost paired native reply resumes offline only with the original companion bytes and intent', async t => {
  const f = await fixture(t); await f.configure({ mode: 'lose_restore_response' }); let checkpoint, input;
  await assert.rejects(recoverRepositoryBackup(f.options), error => {
    assert.equal(error.state, 'restore_attempted_unknown'); checkpoint = error.recovery.checkpoint; input = error.recovery.candidate.input; return true;
  });
  const inode = (await lstat(input)).ino, originalRecord = await readFile(f.options.approvalRecord);
  await unlink(f.sourceFile); await unlink(f.caFile); await unlink(f.local);
  const { sourceFile, caFile, ...offline } = f.options;
  await assert.rejects(recoverRepositoryBackup({ ...offline, resume: true, checkpoint,
    lfsArchive: undefined, expectedLfsSha256: undefined }), code('backup_restore_approval_record_mismatch'));
  const changed = join(f.root, 'changed-companion'); const wrong = Buffer.alloc(LFS.length, 0x77); await writeFile(changed, wrong);
  await assert.rejects(recoverRepositoryBackup({ ...offline, resume: true, checkpoint,
    lfsArchive: changed, expectedLfsSha256: digest(wrong) }), code('backup_restore_approval_record_mismatch'));
  assert.equal((await f.events()).length, 2);
  const resumed = await recoverRepositoryBackup({ ...offline, resume: true, checkpoint });
  assert.equal(resumed.native.native.already_published, true); assert.equal(resumed.native.native.lfs_payloads_restored, true);
  assert.equal(resumed.acquisition.mode, 'cached'); assert.equal((await lstat(input)).ino, inode);
  assert.deepEqual(await readFile(f.options.approvalRecord), originalRecord);
  assert.deepEqual(await readFile(f.options.lfsArchive), LFS); assert.equal(f.requests.length, 1);
  assert.deepEqual((await f.events()).map(event => event.operation), ['verify', 'restore', 'verify', 'restore']); await unlocked(f);
});

test('cancelling paired native restore drains its child before releasing the witness', async t => {
  const f = await fixture(t), controller = new AbortController(); await f.configure({ mode: 'hold_restore' });
  const running = recoverRepositoryBackup({ ...f.options, signal: controller.signal });
  const refused = assert.rejects(running, error => {
    assert.equal(error.code, 'native_import_cancelled'); assert.equal(error.state, 'restore_attempted_unknown'); return true;
  });
  try {
    const until = Date.now() + 5000;
    while (!(await f.events()).some(event => event.operation === 'restore')) { assert(Date.now() < until, 'bounded native readiness'); await delay(10); }
    await assert.rejects(snapshot(f), code('backup_witness_locked')); controller.abort(); await refused;
  } finally { controller.abort(); await refused; }
  const events = await f.events(); assert(events.some(event => event.stopped === 'restore'));
  for (const event of events.filter(event => event.operation)) assert.throws(() => process.kill(event.pid, 0), { code: 'ESRCH' });
  assert.deepEqual(await readFile(f.options.lfsArchive), LFS); await unlocked(f);
});

test('CLI groups companion flags per candidate and preserves paired offline resume', async t => {
  const f = await fixture(t), low = await row(f, 'low', '1'), high = await row(f, 'high', '2');
  const args = [...commonArgs(f), '--candidate', low.approval,
    '--lfs-archive', join(f.root, 'absent-parent', 'unused'), '--expected-lfs-sha256', '0'.repeat(64),
    '--candidate', high.approval, '--sources', f.sourceFile, '--ca-file', f.caFile,
    '--lfs-archive', f.options.lfsArchive, '--expected-lfs-sha256', digest(LFS)];
  const parsed = recoveryArguments(args); assert.equal(parsed.options.candidates[1].expectedLfsSha256, digest(LFS));
  const first = await launch(t, args).done; assert.equal(first.code, 0, first.stderr);
  const result = JSON.parse(first.stdout); assert.equal(result.checkpoint_selection.selected_index, 1);
  assert.equal(result.native.native.lfs_payloads_restored, true); await unlink(f.sourceFile); await unlink(f.caFile);
  const retry = await launch(t, [...commonArgs(f), '--candidate', high.approval, '--lfs-archive', f.options.lfsArchive,
    '--expected-lfs-sha256', digest(LFS), '--resume', '--checkpoint', result.checkpoint.approval_sha256, result.checkpoint.trusted_key_id]).done;
  assert.equal(retry.code, 0, retry.stderr); assert.equal(JSON.parse(retry.stdout).native.native.already_published, true);
  assert.equal(f.requests.length, 1); await unlocked(f);
});

test('companion options reject incomplete pairs, mixed grouping, duplicate flags and malformed pins before I/O', async t => {
  const f = await fixture(t), base = singletonArgs(f, 'verify');
  for (const extra of [{ lfsArchive: undefined }, { expectedLfsSha256: undefined }, { expectedLfsSha256: 'A'.repeat(64) }]) {
    assert.throws(() => repositoryBackupRecoveryOptions({ ...f.verifyOptions(), ...extra }));
  }
  assert.throws(() => recoveryArguments([...base, '--lfs-archive', f.options.lfsArchive]), code('backup_duplicate_option'));
  assert.throws(() => recoveryArguments([...base, '--candidate', f.approval]), code('backup_recovery_mixed_candidates'));
  assert.throws(() => recoveryArguments([...commonArgs(f, 'verify'), '--candidate', f.approval, '--lfs-archive', f.options.lfsArchive]), code('backup_lfs_pair_required'));
  assert.throws(() => recoveryArguments([...commonArgs(f, 'verify'), '--candidate', f.approval,
    '--lfs-archive', f.options.lfsArchive, '--expected-lfs-sha256', digest(LFS), '--expected-lfs-sha256', digest(LFS)]), code('backup_duplicate_option'));
  assert.deepEqual(f.requests, []); await untouched(f);
});

test('a published source and LFS replica can be restored and resumed directly from its offline cache', async t => {
  const f = await fixture(t);
  await withRepositoryBackupWitness(f.witness, f.trustKey, f.options.policy, {}, () =>
    replicateRepositoryBackup({ candidates: [{ input: f.local, approval: f.approval }], destination: f.destination,
      trustKey: f.trustKey, policy: f.options.policy, fg: f.fg, trustedLocal: true,
      verificationInstance: '11', maximumBytes: LFS.length, ...companion(f) }));
  await Promise.all([f.local, f.options.lfsArchive, f.sourceFile, f.caFile].map(path => unlink(path)));
  const args = [...commonArgs(f), '--candidate', f.approval, '--cached-lfs-sha256', digest(LFS)];
  await f.configure({ mode: 'lose_restore_response' });
  const unknown = await launch(t, args).done;
  assert.equal(unknown.code, 1, unknown.stderr);
  const failure = JSON.parse(unknown.stderr);
  assert.equal(failure.state, 'restore_attempted_unknown');
  const pin = failure.recovery.checkpoint;
  await f.configure({});
  const resumed = await launch(t, [...args, '--resume', '--checkpoint', pin.approval_sha256, pin.trusted_key_id]).done;
  assert.equal(resumed.code, 0, resumed.stderr);
  const result = JSON.parse(resumed.stdout);
  assert.equal(result.acquisition.mode, 'cached');
  assert.equal(result.native.native.lfs_companion.sha256, digest(LFS));
  assert.deepEqual(await readFile(join(f.options.destination, 'TEST_ONLY_COMPANION_BYTES')), LFS);
  assert.deepEqual(f.requests, []);
  assert((await f.events()).slice(1).every(event => event.lfs_archive === join(f.destination, `lfs-sha256-${digest(LFS)}.fglf`)));
  await unlocked(f);
});

test('an unavailable or corrupt cached LFS pin refuses the selected restore', async t => {
  const f = await fixture(t);
  const { lfsArchive, expectedLfsSha256, ...base } = f.options;
  const options = { ...base, cachedLfsSha256: expectedLfsSha256 };
  const target = join(f.destination, `lfs-sha256-${expectedLfsSha256}.fglf`);
  await assert.rejects(recoverRepositoryBackup(options), { code: 'ENOENT' });
  await symlink(lfsArchive, target);
  await assert.rejects(recoverRepositoryBackup(options), code('backup_file_size_or_type'));
  await unlink(target);
  await writeFile(target, Buffer.alloc(LFS.length, 0xc3));
  await assert.rejects(recoverRepositoryBackup(options), code('backup_lfs_digest_mismatch'));
  await untouched(f); await unlocked(f);
  assert.throws(() => repositoryBackupRecoveryOptions({ ...options, lfsArchive }), code('backup_lfs_mixed_sources'));
  assert.throws(() => repositoryBackupRecoveryOptions({ ...options, expectedLfsSha256 }), code('backup_lfs_mixed_sources'));
  assert.throws(() => repositoryBackupRecoveryOptions({ ...options, cachedLfsSha256: '../x' }), code('backup_invalid_lfs_sha256'));
});

async function remotePair(f) {
  const lfsSourceFile = join(f.root, 'lfs-urls.json');
  const url = new URL('/companion?secret=private-lfs-capability', f.url);
  await writeFile(lfsSourceFile, JSON.stringify([url.href]), { mode: 0o600 });
  f.setHandler((request, response) => {
    const bytes = request.url.startsWith('/companion?') ? LFS : SOURCE;
    response.writeHead(200, { 'content-length': bytes.length }); response.end(bytes);
  });
  const { lfsArchive, ...base } = f.options;
  return { ...base, lfsSourceFile, expectedLfsBytes: String(LFS.length),
    maximumAcquisitionBytes: 4 * SOURCE.length + 3 * LFS.length };
}

test('witnessed recovery downloads both signed-source and pinned LFS components, then resumes offline', async t => {
  const f = await fixture(t), options = await remotePair(f);
  f.options.maximumAcquisitionBytes = options.maximumAcquisitionBytes;
  const low = await row(f, 'low', '1');
  const high = await row(f, 'high', '2');
  const args = [...commonArgs(f), '--candidate', low.approval, '--sources', join(f.root, 'missing', 'urls'),
    '--lfs-sources', join(f.root, 'missing', 'lfs-urls'), '--expected-lfs-bytes', '42', '--expected-lfs-sha256', '0'.repeat(64),
    '--candidate', high.approval, '--sources', f.sourceFile, '--lfs-sources', options.lfsSourceFile,
    '--expected-lfs-bytes', String(LFS.length), '--expected-lfs-sha256', digest(LFS), '--ca-file', f.caFile,
    '--max-objects', '123456', '--max-blob-bytes', '234567'];
  await f.configure({ mode: 'lose_restore_response' });
  const unknown = await launch(t, args).done; assert.equal(unknown.code, 1, unknown.stderr);
  const report = JSON.parse(unknown.stderr);
  assert.equal(report.state, 'restore_attempted_unknown', unknown.stderr);
  assert.equal(report.recovery.checkpoint_selection.selected_index, 1);
  assert.equal(report.recovery.acquisition.mode, 'downloaded');
  assert.equal(report.recovery.acquisition.receipt.lfs_payloads_verified, true);
  assert.doesNotMatch(unknown.stderr, /private-lfs-capability|capability-do-not-log/);
  assert.deepEqual(f.requests, ['/backup?secret=capability-do-not-log', '/companion?secret=private-lfs-capability']);
  assert.deepEqual((await f.events()).map(e => e.operation), ['verify', 'verify', 'restore']);
  assert((await f.events()).every(e => e.maxObjects === '123456' && e.maxBlobBytes === '234567'));
  await Promise.all([f.sourceFile, options.lfsSourceFile, f.caFile].map(path => unlink(path)));
  const pin = report.recovery.checkpoint, resumed = await launch(t, [...args, '--resume', '--checkpoint',
    pin.approval_sha256, pin.trusted_key_id]).done;
  assert.equal(resumed.code, 0, resumed.stderr); const result = JSON.parse(resumed.stdout);
  assert.equal(result.acquisition.mode, 'cached'); assert.equal(result.native.native.already_published, true);
  assert.equal(f.requests.length, 2);
  assert.deepEqual(await readFile(join(f.options.destination, 'TEST_ONLY_COMPANION_BYTES')), LFS); await unlocked(f);
});

test('a partial HTTPS pair can finish publication, while conflicting cache bytes survive a refusal', async t => {
  const f = await fixture(t), options = await remotePair(f);
  const archive = join(f.destination, 'archive-sha256-' + digest(SOURCE) + '.fgbackup');
  const lfs = join(f.destination, 'lfs-sha256-' + digest(LFS) + '.fglf');
  await writeFile(archive, Buffer.alloc(SOURCE.length), { mode: 0o600 });
  const original = (await lstat(archive)).ino;
  await assert.rejects(recoverRepositoryBackup(options));
  assert.equal((await lstat(archive)).ino, original); assert.deepEqual(await readFile(archive), Buffer.alloc(SOURCE.length));
  await missing(lfs); await missing(f.options.destination);
  await writeFile(archive, SOURCE);
  const done = await recoverRepositoryBackup(options);
  assert.equal(done.acquisition.mode, 'downloaded'); assert.equal(done.acquisition.receipt.publication.disposition.archive, 'reused');
  assert.equal((await lstat(archive)).ino, original); assert.deepEqual(await readFile(lfs), LFS); await unlocked(f);
});

test('paired HTTPS options require both pins and separate private capability files', async t => {
  const f = await fixture(t), options = await remotePair(f);
  for (const extra of [{ sourceFile: undefined }, { expectedLfsSha256: undefined }, { expectedLfsBytes: undefined },
    { lfsSourceFile: undefined }, { expectedLfsBytes: '0' }, { lfsArchive: f.options.lfsArchive },
    { cachedLfsSha256: digest(LFS) }, { lfsSourceFile: join(f.destination, 'inside-cache') }]) {
    assert.throws(() => repositoryBackupRecoveryOptions({ ...options, ...extra }));
  }
  await assert.rejects(recoverRepositoryBackup({ ...options, maximumAcquisitionBytes: options.maximumAcquisitionBytes - 1 }),
    code('backup_download_read_budget'));
  assert.deepEqual(f.requests, []); await untouched(f); await unlocked(f);
});

async function damagedCompanionFixture(t, format = 'sha256') {
  const f = await recoveryFixture(t, format), bytes = Buffer.alloc(CHUNK + 65536, 0x34);
  const source = Buffer.from(JSON.stringify({ TEST_ONLY_EXPECTED_COMPANION: digest(bytes) }));
  await f.sign(source, { head_generation: '2' });
  const input = join(f.root, 'source.fg'), good = join(f.root, 'good.fglf'), catalog = join(f.root, 'lfs.catalog');
  const a = join(f.root, 'a.fglf'), b = join(f.root, 'b.fglf'), first = Buffer.from(bytes), second = Buffer.from(bytes);
  first[0] ^= 3; second[CHUNK] ^= 7;
  await Promise.all([[input, source], [good, bytes], [a, first], [b, second]].map(([path, data]) => writeFile(path, data)));
  const pin = { expectedLfsBytes: String(bytes.length), expectedLfsSha256: digest(bytes) };
  await catalogRepositoryBackupLfsChunks({ input: good, output: catalog, ...pin, approval: f.approval, trustKey: f.trustKey,
    policy: f.options.policy, maximumBytes: bytes.length });
  await unlink(good);
  const { sourceFile, caFile, ...base } = f.options;
  const options = { ...base, ...pin, localInputs: [input], lfsRepairCatalog: catalog, lfsRepairReplicas: [a, b],
    maximumBytes: bytes.length, maximumAcquisitionBytes: 3 * source.length + 2 * bytes.length + CHUNK };
  return { ...f, a, b, catalog, options, bytes, input, source,
    cachedLfs: join(options.cacheDirectory, 'lfs-sha256-' + digest(bytes) + '.fglf') };
}

test('restore combines surviving LFS ranges, then resumes offline from the original cache', async t => {
  const f = await damagedCompanionFixture(t), result = await recoverRepositoryBackup(f.options);
  assert.equal(result.state, 'complete'); assert.equal(result.acquisition.mode, 'local');
  assert.equal(result.acquisition.lfs_mode, 'reconstructed');
  assert.equal(result.acquisition.streaming.total_payload_bytes_read, String(f.options.maximumAcquisitionBytes));
  assert.deepEqual(await readFile(f.cachedLfs), f.bytes);
  assert.equal(result.native.native.lfs_companion.sha256, digest(f.bytes));
  assert.equal(result.native.native.lfs_payloads_restored, true);
  const before = await lstat(f.cachedLfs);
  await Promise.all([f.input, f.a, f.b, f.catalog].map(path => unlink(path)));
  const retried = await recoverRepositoryBackup({ ...f.options, resume: true, checkpoint: result.checkpoint });
  assert.equal(retried.native.native.already_published, true);
  assert.equal(retried.acquisition.mode, 'cached'); assert.equal(retried.acquisition.lfs_mode, 'cached');
  assert.equal((await lstat(f.cachedLfs)).ino, before.ino); assert.equal(f.requests.length, 0);
});

test('one-byte-short aggregate grant or unrecoverable LFS chunk refuses before native admission', async t => {
  const f = await damagedCompanionFixture(t, 'sha1');
  await assert.rejects(recoverRepositoryBackup({ ...f.options, maximumAcquisitionBytes: f.options.maximumAcquisitionBytes - 1 }),
    code('backup_chunk_read_budget'));
  await missing(f.cachedLfs); assert.equal((await f.events()).length, 0);
  await writeFile(f.b, await readFile(f.a));
  await assert.rejects(recoverRepositoryBackup(f.options), err => err.code === 'backup_chunk_unrecoverable' && err.chunk_index === 0);
  await missing(f.options.destination); assert.equal((await f.events()).length, 0);
});

test('recovery CLI selects only the highest approved candidate companion repair plan', async t => {
  const f = await damagedCompanionFixture(t), low = await f.sign(f.source, { head_generation: '1' });
  const lowFile = join(f.root, 'lower.approval'); await writeFile(lowFile, low.envelope);
  await f.sign(f.source, { head_generation: '2' });
  const o = f.options;
  const group = (approval, input, catalog, replicas) => ['--candidate', approval, '--input', input, '--lfs-repair-catalog', catalog,
    ...replicas.flatMap(path => ['--lfs-repair-replica', path]), '--expected-lfs-bytes', o.expectedLfsBytes, '--expected-lfs-sha256', o.expectedLfsSha256];
  const absent = join(f.root, 'missing-parent', 'ignored');
  const args = [...commonArgs(f, 'verify'), ...group(lowFile, absent, absent, [absent]), ...group(f.approval, f.input, f.catalog, [f.a, f.b])];
  const run = await launch(t, args).done;
  assert.equal(run.code, 0, run.stderr);
  const receipt = JSON.parse(run.stdout);
  assert.equal(receipt.checkpoint_selection.selected_index, 1);
  assert.equal(receipt.native.native.lfs_payloads_verified, true);
  assert.throws(() => recoveryArguments([...args, '--lfs-sources', absent]), code('backup_lfs_mixed_sources'));
  assert.throws(() => recoveryArguments([...args, '--lfs-repair-replica', f.a]), code('backup_chunk_replica_limit'));
});
