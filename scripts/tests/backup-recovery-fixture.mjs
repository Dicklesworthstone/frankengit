// Test-only native-schema executable peer. It is NOT fg, an archive parser,
// repository authority, or evidence of native Git/forge restoration.
import { writeFile, readFile, appendFile, mkdir, lstat, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { tlsFixture, DATA, ID, digest } from './backup-download-fixture.mjs';
import { initializeRepositoryBackupWitness } from '../lib/repository-backup-witness.mjs';
import { verifyRepositoryBackupApproval } from '../lib/repository-backup-approval.mjs';
import { nativeBackupApprovalBinding } from '../lib/repository-backup-native-approval.mjs';

export { DATA, ID, digest };
const stringify = value => JSON.stringify(value, (_, x) => typeof x === 'bigint' ? `~u64:${x}` : x).replace(/"~u64:([0-9]+)"/g, '$1');
const time = value => new Date(Math.floor(value / 1000) * 1000).toISOString().replace('.000Z', 'Z');
export async function recoveryFixture(t, format = 'sha256') {
  const f = await tlsFixture(t);
  const sign = (data = DATA, meta = {}) => f.sign(data, { object_format: format,
    issued_at: time(Date.now() - 60000), expires_at: time(Date.now() + 3600000), ...meta },
    // Produce formerly valid signatures at their signing time, not by weakening verification.
    meta.expires_at && Date.parse(meta.expires_at) < Date.now() ? Date.parse(meta.issued_at) + 1000 : Date.now());
  await sign();
  const witness = join(f.root, 'witness'), sourceFile = join(f.root, 'sources.json'), config = join(f.root, 'peer-config.json');
  const log = join(f.root, 'peer-events.jsonl'), fg = join(f.root, 'fg-schema-peer');
  const policy = { ...ID, object_format: format, minimum_head_generation: '1' };
  await initializeRepositoryBackupWitness(witness, f.trustKey, policy);
  await writeFile(sourceFile, JSON.stringify([f.url]), { mode: 0o600 });
  const configure = extra => writeFile(config, JSON.stringify({ log, witness, mode: 'normal', ...extra }));
  await configure({});
  await writeFile(fg, `#!${process.execPath}\nimport { runNativeRecoveryPeer } from ${JSON.stringify(import.meta.url)};\nawait runNativeRecoveryPeer(${JSON.stringify(config)}, process.argv.slice(2));\n`, { mode: 0o700 });
  const options = { operation: 'restore', cacheDirectory: f.destination, sourceFile, caFile: f.caFile,
    approval: f.approval, trustKey: f.trustKey, policy, witness, fg, verificationInstance: '11',
    destination: join(f.root, 'restored'), destinationInstance: '12', approvalRecord: join(f.root, 'restore-approval.json'),
    trustedLocal: true, maximumBytes: DATA.length, maximumAcquisitionBytes: DATA.length * 4, timeoutMs: 10000 };
  const events = async (logPath = log) => { try { return (await readFile(logPath, 'utf8')).trim().split('\n').filter(Boolean).map(JSON.parse); }
    catch (e) { if (e.code === 'ENOENT') return []; throw e; } };
  return { ...f, sign, witness, sourceFile, config, fg, log, configure, events, options,
    verifyOptions: () => { const { destination, destinationInstance, approvalRecord, ...rest } = options; return { ...rest, operation: 'verify' }; } };
}

export async function runNativeRecoveryPeer(configPath, args) {
  const config = JSON.parse(await readFile(configPath, 'utf8'));
  if (args[0] !== 'backup' || !['verify', 'restore'].includes(args[1])) process.exit(90);
  const operation = args[1], input = args[2], output = args[3], flags = {};
  const callTag = typeof config.call_id === 'string' && config.call_id ? { call_id: config.call_id } : {};
  let entered = false;
  let termSignal = false;
  let resolveStopped = null;
  const holdMode = config.mode === `hold_${operation}`;
  const gateMode = config.mode === `wait_gate_${operation}` && typeof config.gate_file === 'string';
  const stopped = (holdMode || gateMode) ? new Promise(resolve => { resolveStopped = resolve; }) : null;
  if (holdMode || gateMode) {
    process.once('SIGTERM', () => {
      termSignal = true;
      if (entered) { resolveStopped?.(); return; }
      appendFile(config.log, JSON.stringify({ ...callTag, stopped: operation, pid: process.pid, mono_ns: String(process.hrtime.bigint()), phase: 'starting' }) + '\n')
        .finally(() => process.exit(92));
    });
  }
  for (let at = 4; at < args.length; at++) {
    const name = args[at]; flags[name] = ['--resume', '--trusted-local'].includes(name) ? true : args[++at];
  }
  const policy = Object.fromEntries(['tenant_id', 'repository_id', 'incarnation_id', 'object_format', 'minimum_head_generation']
    .map(k => [k, flags['--' + k.replaceAll('_', '-')]]));
  const envelope = await readFile(flags['--approval']), key = await readFile(flags['--trust-key']);
  const authentication = (await verifyRepositoryBackupApproval(envelope, key, policy)).authentication;
  const statement = authentication.statement, bytes = await readFile(input);
  if (digest(bytes) !== statement.artifact.sha256 || String(bytes.length) !== statement.artifact.bytes) process.exit(91);
  let lfs;
  if (flags['--lfs-archive'] !== undefined) {
    // An opaque test-only source marker supplies this peer's pair oracle. This
    // is deliberately not an implementation of the native FGLF inventory.
    lfs = await readFile(flags['--lfs-archive']);
    if (digest(lfs) !== flags['--expected-lfs-sha256']
      || JSON.parse(bytes).TEST_ONLY_EXPECTED_COMPANION !== digest(lfs)) process.exit(96);
  }
  await lstat(join(config.witness, '.witness-lock')); // must be held through BOTH native commands
  const record = { ...callTag, operation, input, output, maxObjects: flags['--max-objects'], maxBlobBytes: flags['--max-blob-bytes'], pid: process.pid, resume: Boolean(flags['--resume']),
    approval: flags['--approval'], trustKey: flags['--trust-key'], envelope_sha256: digest(envelope), mono_ns: String(process.hrtime.bigint()),
    ...(lfs ? { lfs_archive: flags['--lfs-archive'], lfs_sha256: digest(lfs) } : {}) };
  // Publishing the entered-operation record lets the parent send SIGTERM.
  // Own that signal before exposing readiness, including while append drains.
  entered = true;
  const keepalive = (holdMode || gateMode) ? setInterval(() => {}, 1000) : null;
  await appendFile(config.log, JSON.stringify(record) + '\n');
  if (holdMode) {
    if (!termSignal) await stopped;
    clearInterval(keepalive);
    await appendFile(config.log, JSON.stringify({ ...callTag, stopped: operation, pid: process.pid, mono_ns: String(process.hrtime.bigint()), phase: 'held' }) + '\n');
    process.exit(92);
  }
  if (gateMode) {
    while (!termSignal) {
      try { await lstat(config.gate_file); break; }
      catch (e) { if (e.code !== 'ENOENT') throw e; }
      await delay(5);
    }
    clearInterval(keepalive);
    if (termSignal) {
      await appendFile(config.log, JSON.stringify({ ...callTag, stopped: operation, pid: process.pid, mono_ns: String(process.hrtime.bigint()), phase: 'gated' }) + '\n');
      process.exit(92);
    }
  }
  if (config.mode === `refuse_${operation}`) process.exit(93);
  let already = false;
  if (operation === 'restore') {
    try {
      await mkdir(output, { mode: 0o700 }); await writeFile(join(output, 'TEST_ONLY_NOT_A_NATIVE_REPOSITORY'), envelope);
      if (lfs) await writeFile(join(output, 'TEST_ONLY_COMPANION_BYTES'), lfs);
    }
    catch (e) {
      if (e.code !== 'EEXIST' || !flags['--resume'] || !(await readFile(join(output, 'TEST_ONLY_NOT_A_NATIVE_REPOSITORY'))).equals(envelope)) process.exit(94);
      if (lfs && !(await readFile(join(output, 'TEST_ONLY_COMPANION_BYTES'))).equals(lfs)) process.exit(97);
      already = true;
    }
    if (config.mode === 'lose_restore_response' && !already) process.exit(95);
  }
  if (operation === 'restore' && config.mode === 'move_witness_lock') await rename(join(config.witness, '.witness-lock'), join(config.witness, '.moved-test-lock'));
  if (operation === 'restore' && config.mode === 'fail_approval_cleanup') await writeFile(join(flags['--approval'], '..', 'TEST_ONLY_EXTRA_CHILD'), 'diagnostic');
  if (config.mode === 'delay_verify' && operation === 'verify') await delay(config.delay ?? 100);
  const pins = nativeBackupApprovalBinding(envelope, key, policy);
  const v = { type: `repository_source_backup_${operation}`, schema_version: 1, sha256: statement.artifact.sha256,
    ...Object.fromEntries(['tenant_id', 'repository_id', 'incarnation_id', 'object_format'].map(k => [k, statement[k]])),
    head_generation: BigInt(statement.head_generation), objects: 2, references: 1, payload_bytes: bytes.length - 9,
    complete: true, scope: 'authority_and_selected_git_objects', object_graph_verified: true,
    original_payload_commitments_verified: true, node_closed: true, signature_verified: true, routing_published: false,
    archive_bytes: bytes.length, transport_version: 1, retained_outcome_checkpoint_verified: false,
    retained_outcome_checkpoint_root: null, retained_outcome_objects: 0, retained_outcome_payload_bytes: 0,
    ...(operation === 'verify' ? { local_edges: 1, external_gitlinks: 0, verification_instance: BigInt(flags['--verification-instance']),
      authority_import_verified: true, git_payloads_written: false, destination_authority_published: false,
      scratch_removed: true, destination_readback_verified: false, newest_checkpoint_verified: false, external_artifacts_verified: false }
      : { destination_instance: BigInt(flags['--destination-instance']), source_tokens_preserved: false,
        reopened_and_verified: true, external_artifacts_restored: false, streaming: true,
        resume_requested: Boolean(flags['--resume']), already_published: already }),
    approval: { type: 'repository_backup_approval_authentication', signature_verified: true, ...pins,
      minimum_head_generation: policy.minimum_head_generation, statement, newest_checkpoint_verified: false, complete_capsule_verified: false } };
  if (lfs) {
    v.lfs_companion = { sha256: digest(lfs), bytes: lfs.length, objects: 1,
      payload_bytes: lfs.length, exact_snapshot: config.mode !== 'wrong_lfs_receipt' };
    v[operation === 'verify' ? 'lfs_payloads_verified' : 'lfs_payloads_restored'] = true;
  }
  if (config.mode === `wrong_digest_${operation}`) v.sha256 = '0'.repeat(64);
  if (config.mode === 'wrong_restore_counts' && operation === 'restore') v.objects++;
  process.stdout.write(stringify(v) + '\n');
}
