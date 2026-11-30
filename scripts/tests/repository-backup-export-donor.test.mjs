// Production operator flow with actual files, owned child processes and Ed25519.
// The explicit protocol peer is not execution evidence for the Rust engine.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, readFile, lstat, rm, link, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { exportApprovedRepositoryBackup } from '../lib/repository-backup-export.mjs';
import { authenticateRepositoryBackupFile } from '../lib/repository-backup-approval.mjs';
import { approvalArguments, runApprovalCommand } from '../attest_repository_backup.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const declarations = { tenant_id: '11'.repeat(16), repository_id: '22'.repeat(16), incarnation_id: '33'.repeat(16),
  object_format: 'sha1', head_generation: '7' };
const donorBytes = Buffer.alloc(70005, 49), donorSha256 = hash(donorBytes);
const sourceBytes = Buffer.alloc(70001, 42), lfsBytes = Buffer.alloc(70003, 43);
const code = expected => error => { assert.equal(error.code, expected); return true; };
async function absent(path) { await assert.rejects(lstat(path), { code: 'ENOENT' }); }

async function fixture(action, mode = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'fg-donor-export-')), retained = new Set();
  const paths = { source: join(dir, 'source'), archive: join(dir, 'source.fgit'), output: join(dir, 'approval'),
    privateKey: join(dir, 'private.pem'), fg: join(dir, 'native-peer'), donorBackup: join(dir, 'donor.fgit'),
    donorScratch: join(dir, 'donor-verification'), lfsRoot: join(dir, 'lfs'), lfsOutput: join(dir, 'source.lfs') };
  await mkdir(paths.source, { mode: 0o700 }); await mkdir(paths.lfsRoot, { mode: 0o700 });
  await writeFile(paths.donorBackup, donorBytes, { mode: 0o600 });
  await writeFile(join(paths.source, 'current-state'), 'current forge state is preserved');
  const keys = generateKeyPairSync('ed25519'), publicPem = Buffer.from(keys.publicKey.export({ format: 'pem', type: 'spki' }));
  await writeFile(paths.privateKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  await writeFile(paths.fg, `#!${process.execPath}
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
const args = process.argv.slice(2), mode = ${JSON.stringify(mode)}, paths = ${JSON.stringify(paths)};
const value = name => args[args.indexOf(name) + 1], op = args[1];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(args[0], 'backup'); assert.equal(fs.readFileSync(0).length, 0);
assert.ok(!args.includes(paths.privateKey)); assert.ok(!args.includes(paths.output));
fs.appendFileSync(${JSON.stringify(join(dir, 'calls'))}, JSON.stringify(args) + '\\n');
const identity = { ...${JSON.stringify(declarations)}, object_format: mode.format ?? 'sha1', head_generation: 7 };
const counts = { objects: 2, references: 1, payload_bytes: 9, local_edges: 1, external_gitlinks: 0 };
const checkpoint = { transport_version: 1, retained_outcome_checkpoint_verified: false,
  retained_outcome_checkpoint_root: null, retained_outcome_objects: 0, retained_outcome_payload_bytes: 0 };
const companion = { sha256: '${hash(lfsBytes)}', bytes: 70003, objects: 1, payload_bytes: 60000, exact_snapshot: true };
let v;
if (op === 'export') {
  assert.equal(args.length, mode.lfs ? 27 : 23);
  assert.equal(value('--donor-backup'), paths.donorBackup);
  assert.equal(value('--donor-sha256'), hash(fs.readFileSync(paths.donorBackup)));
  assert.equal(value('--donor-scratch'), paths.donorScratch);
  assert.equal(value('--donor-verification-instance'), '18');
  assert.equal(value('--donor-max-ancestry-hops'), '32');
  fs.mkdirSync(paths.donorScratch, { mode: 0o700 });
  if (mode.lfs) {
    assert.equal(value('--lfs-root'), paths.lfsRoot); assert.equal(value('--lfs-output'), paths.lfsOutput);
    fs.writeFileSync(paths.lfsOutput, Buffer.alloc(70003, 43), { flag: 'wx', mode: 0o600 });
  }
  fs.writeFileSync(paths.archive, Buffer.alloc(70001, 42), { flag: 'wx', mode: 0o600 });
  if (!mode.retainScratch) fs.rmdirSync(paths.donorScratch);
  v = { type: 'repository_source_backup_export', schema_version: 1, sha256: '${hash(sourceBytes)}', bytes: 70001,
    ...identity, ...counts, ...checkpoint, complete: true, scope: 'authority_and_selected_git_objects',
    object_graph_verified: true, original_payload_commitments_verified: true, source_head_revalidated: true, node_closed: true,
    signature_verified: false, external_artifacts_included: false, physical_orphans_included: false,
    donor_backup: { sha256: '${donorSha256}', head_id: 'frankengit/authority-head/v1/v1.0/alg:2/' + 'aa'.repeat(32), head_generation: 4,
      ancestry_hops: 3, selected_objects_supplied: 1, payload_bytes_supplied: 4, local_objects_supplied: 1,
      source_objects_repaired: false, ...mode.donor },
    ...(mode.lfs ? { lfs_companion: companion, lfs_payloads_included: true } : {}) };
  if (mode.omitDonor) delete v.donor_backup;
} else {
  assert.equal(op, 'verify'); assert.equal(args.length, mode.lfs ? 17 : 13);
  assert.ok(!args.some(a => a.startsWith('--donor-')));
  const bytes = fs.readFileSync(args[2]); assert.equal(value('--expected-sha256'), hash(bytes));
  if (mode.lfs) {
    assert.equal(value('--lfs-archive'), paths.lfsOutput);
    assert.equal(value('--expected-lfs-sha256'), hash(fs.readFileSync(paths.lfsOutput)));
  }
  v = { type: 'repository_source_backup_verify', schema_version: 1, sha256: hash(bytes), archive_bytes: bytes.length,
    ...identity, ...counts, ...checkpoint, complete: true, scope: 'authority_and_selected_git_objects',
    object_graph_verified: true, original_payload_commitments_verified: true, node_closed: true, signature_verified: false,
    routing_published: false, verification_instance: Number(value('--verification-instance')), authority_import_verified: true,
    git_payloads_written: false, destination_authority_published: false, scratch_removed: true,
    destination_readback_verified: false, newest_checkpoint_verified: false, external_artifacts_verified: false,
    ...(mode.lfs ? { lfs_companion: companion, lfs_payloads_verified: true } : {}) };
}
if (mode.stall === op) setInterval(() => {}, 1000);
else { if (mode.exit === op) process.exitCode = 9; process.stdout.write(JSON.stringify(v) + '\\n'); }
`, { mode: 0o700 });
  const { lfsRoot, lfsOutput, ...base } = paths;
  const options = { ...base, ...(mode.lfs ? { lfsRoot, lfsOutput } : {}), declarations: { ...declarations, object_format: mode.format ?? 'sha1' },
    verificationInstance: '19', donorVerificationInstance: '18', donorSha256, donorMaxAncestryHops: '32',
    trustedLocal: true, maximumBytes: 100000, timeoutMs: 10000 };
  const run = async extra => {
    try { return await exportApprovedRepositoryBackup({ ...options, ...extra }); }
    catch (error) { if (error.verification_scratch) retained.add(error.verification_scratch); throw error; }
  };
  const calls = async () => { try { return (await readFile(join(dir, 'calls'), 'utf8')).trim().split('\n').map(JSON.parse); }
    catch (error) { if (error.code === 'ENOENT') return []; throw error; } };
  try { await action({ dir, paths, options, run, calls, publicPem }); }
  finally { for (const p of retained) await rm(p, { recursive: true, force: true }); await rm(dir, { recursive: true, force: true }); }
}

function cliArgs(paths, lfs = false) {
  return ['export-sign', paths.source, paths.archive, paths.output, '--fg', paths.fg,
    '--private-key', paths.privateKey, '--verification-instance', '19', '--trusted-local',
    '--tenant-id', declarations.tenant_id, '--repository-id', declarations.repository_id,
    '--incarnation-id', declarations.incarnation_id, '--object-format', 'sha1', '--head-generation', '7',
    '--donor-backup', paths.donorBackup, '--donor-sha256', donorSha256,
    '--donor-scratch', paths.donorScratch, '--donor-verification-instance', '18', '--donor-max-ancestry-hops', '32',
    ...(lfs ? ['--lfs-root', paths.lfsRoot, '--lfs-output', paths.lfsOutput] : [])];
}

for (const format of ['sha1', 'sha256']) for (const lfs of [false, true]) {
  test(`donor export verifies current snapshot before signing (${format}, LFS=${lfs})`, async () => fixture(async ({ run, calls, paths, publicPem }) => {
    const result = await run();
    assert.equal(result.state, 'complete'); assert.equal(result.donor_backup.sha256, donorSha256);
    assert.equal(result.donor_backup.head_generation, '4'); assert.equal(result.donor_backup.source_objects_repaired, false);
    assert.equal(result.donor_backup.selected_objects_supplied, '1'); assert.equal(result.donor_backup.local_objects_supplied, '1');
    const { head_generation, ...identity } = { ...declarations, object_format: format };
    const approved = await authenticateRepositoryBackupFile(paths.archive, await readFile(paths.output), publicPem,
      { ...identity, minimum_head_generation: head_generation });
    assert.equal(approved.authentication.signature_verified, true);
    assert.equal(approved.authentication.statement.head_generation, '7');
    assert.equal(Object.hasOwn(approved.authentication.statement, 'donor_backup'), false);
    assert.deepEqual(await readFile(paths.donorBackup), donorBytes);
    assert.equal(await readFile(join(paths.source, 'current-state'), 'utf8'), 'current forge state is preserved');
    assert.deepEqual((await calls()).map(args => args[1]), ['export', 'verify']);
    if (lfs) {
      assert.equal(result.lfs_companion.sha256, hash(lfsBytes));
      assert.equal(result.approval_result.lfs_exact_snapshot_verified, true);
      assert.equal(result.lfs_companion_signed, false);
    }
  }, { format, lfs }));
}

for (const [label, donor] of [
  ['different pin', { sha256: 'bb'.repeat(32) }], ['invalid head', { head_id: 'aa'.repeat(32) }],
  ['digest-only head', { head_id: '2:' + 'aa'.repeat(32) }],
  ['future head', { head_generation: 8 }], ['too many hops', { ancestry_hops: 33 }],
  ['incomplete selected inventory', { local_objects_supplied: 0 }],
  ['excessive payload', { payload_bytes_supplied: 10 }], ['false live repair claim', { source_objects_repaired: true }],
  ['string native counter', { selected_objects_supplied: '1' }], ['unknown semantics', { extra: true }],
]) test(`${label} refuses before verifier or signing-key access`, async () => fixture(async ({ run, paths, calls }) => {
  await rm(paths.privateKey); await assert.rejects(run(), code('backup_native_donor_receipt_mismatch'));
  assert.deepEqual((await calls()).map(args => args[1]), ['export']); await absent(paths.output);
  assert.deepEqual(await readFile(paths.archive), sourceBytes);
}, { donor }));
test('omitted donor provenance never becomes an ordinary-export success', async () => fixture(async ({ run, calls, paths }) => {
  await assert.rejects(run(), code('backup_native_export_receipt_mismatch'));
  assert.deepEqual((await calls()).map(args => args[1]), ['export']); await absent(paths.output);
}, { omitDonor: true }));

test('wrong independent donor pin refuses before starting native export', async () => fixture(async ({ run, calls, paths }) => {
  await assert.rejects(run({ donorSha256: 'bb'.repeat(32) }), code('backup_donor_artifact_mismatch'));
  assert.deepEqual(await calls(), []); await absent(paths.archive); await absent(paths.output); await absent(paths.donorScratch);
}));
test('partial donor controls and noncanonical bounds refuse before I/O', async () => fixture(async ({ run, calls, paths }) => {
  for (const key of ['donorBackup', 'donorSha256', 'donorScratch', 'donorVerificationInstance']) {
    await assert.rejects(run({ [key]: undefined }), code('backup_donor_options_required'));
  }
  await assert.rejects(run({ donorSha256: donorSha256.toUpperCase() }), code('backup_invalid_donor_sha256'));
  for (const value of ['0', '01', '65537']) await assert.rejects(run({ donorMaxAncestryHops: value }), code('backup_invalid_decimal'));
  await assert.rejects(run({ donorVerificationInstance: '9223372036854775808' }), code('backup_invalid_decimal'));
  const args = cliArgs(paths);
  const at = args.indexOf('--donor-backup'); args.splice(at, 2);
  assert.throws(() => approvalArguments(args), code('backup_donor_options_required'));
  for (const op of ['sign', 'verify-sign', 'check']) assert.throws(() => approvalArguments([op, '--donor-backup', paths.donorBackup]), code('backup_unknown_or_duplicate_option'));
  assert.deepEqual(await calls(), []);
}));
test('donor, scratch, inputs and all outputs are physically separate', async () => fixture(async ({ run, calls, paths, dir }) => {
  for (const extra of [{ archive: paths.donorBackup }, { donorScratch: paths.archive }, { donorScratch: paths.output },
    { donorScratch: paths.lfsOutput }, { donorScratch: join(paths.source, 'scratch') },
    { donorScratch: join(paths.lfsRoot, 'scratch') }, { lfsOutput: paths.donorBackup }]) {
    await assert.rejects(run(extra), error => ['backup_existing_path', 'backup_donor_paths_must_be_separate'].includes(error.code));
  }
  const alias = join(dir, 'alias'); await symlink(dir, alias);
  await assert.rejects(run({ donorScratch: join(alias, 'source.fgit') }), code('backup_donor_paths_must_be_separate'));
  await mkdir(paths.donorScratch, { mode: 0o700 }); await writeFile(join(paths.donorScratch, 'retained'), 'never remove');
  await assert.rejects(run(), code('backup_existing_path'));
  assert.equal(await readFile(join(paths.donorScratch, 'retained'), 'utf8'), 'never remove');
  assert.deepEqual(await calls(), []);
}, { lfs: true }));
test('a donor cannot be a leaf symlink or any alias of the private signing key', async () => fixture(async ({ run, calls, paths, dir }) => {
  const alias = join(dir, 'donor-alias'); await symlink(paths.donorBackup, alias);
  await assert.rejects(run({ donorBackup: alias }), code('backup_donor_regular_file_required'));
  const hard = join(dir, 'key-hardlink'); await link(paths.privateKey, hard);
  const pin = hash(await readFile(paths.privateKey));
  for (const donorBackup of [paths.privateKey, hard]) {
    await assert.rejects(run({ donorBackup, donorSha256: pin }), code('backup_donor_paths_must_be_separate'));
  }
  assert.deepEqual(await calls(), []); await absent(paths.archive);
}));
test('CLI carries the explicit donor and companion into native export only', async () => fixture(async ({ paths }) => {
  const args = cliArgs(paths, true), parsed = approvalArguments(args);
  assert.equal(parsed.donorVerificationInstance, '18'); assert.equal(parsed.donorMaxAncestryHops, '32');
  const result = JSON.parse(await runApprovalCommand(args));
  assert.equal(result.donor_backup.sha256, donorSha256); assert.equal(result.lfs_companion.sha256, hash(lfsBytes));
}, { lfs: true }));
test('failed export retains donor scratch and output custody without a blind retry', async () => fixture(async ({ run, calls, paths }) => {
  await assert.rejects(run(), error => {
    assert.equal(error.code, 'backup_native_export_refused'); assert.equal(error.archive_state, 'export_attempted_unknown');
    assert.equal(error.donor_scratch_path, paths.donorScratch); return true;
  });
  assert.ok((await lstat(paths.donorScratch)).isDirectory()); assert.deepEqual(await readFile(paths.archive), sourceBytes);
  assert.deepEqual(await readFile(paths.lfsOutput), lfsBytes); await absent(paths.output);
  assert.deepEqual((await calls()).map(args => args[1]), ['export']);
}, { lfs: true, exit: 'export', retainScratch: true }));
test('a success receipt cannot hide retained donor verification custody', async () => fixture(async ({ run, calls, paths }) => {
  await rm(paths.privateKey);
  await assert.rejects(run(), code('backup_donor_scratch_retained'));
  assert.ok((await lstat(paths.donorScratch)).isDirectory());
  assert.deepEqual(await readFile(paths.archive), sourceBytes); await absent(paths.output);
  assert.deepEqual((await calls()).map(args => args[1]), ['export']);
}, { retainScratch: true }));
test('cancelled donor export drains its child and retains all unapproved outputs', async () => fixture(async ({ run, calls, paths }) => {
  const controller = new AbortController(), caught = run({ signal: controller.signal }).catch(error => error);
  for (let i = 0; i < 300; i++) { if ((await calls()).length) break; await delay(10); }
  assert.equal((await calls()).length, 1); controller.abort();
  const error = await caught; assert.equal(error.code, 'native_import_cancelled');
  assert.equal(error.donor_scratch_path, paths.donorScratch); await absent(paths.output);
  assert.deepEqual(await readFile(paths.donorBackup), donorBytes);
  assert.deepEqual((await calls()).map(args => args[1]), ['export']);
}, { lfs: true, stall: 'export', retainScratch: true }));
