// Compose detached operator trust with the existing native fg backup protocol.
// Never decode archives, import SQL, publish authority, or replay external effects.
import { createHash } from 'node:crypto';
import { mkdtemp, lstat, realpath, rmdir, open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, resolve, dirname, basename, join, sep } from 'node:path';
import { runImportProcess, importJson } from './native-import-process.mjs';
import { BACKUP_LIMITS, backupInventoryArguments, checkBackupInventoryLimits, backupError, backupPath, backupLifetime, exact, hashRepositoryBackup, readBackupControl, publishBackupControl } from './repository-backup-io.mjs';
import { backupDecimal, backupPolicy, authenticateRepositoryBackupFile } from './repository-backup-approval.mjs';
import { stageNativeBackupApproval, assertNativeBackupApproval, nativeBackupApprovalBinding } from './repository-backup-native-approval.mjs';
import { backupLfsSha256, validateBackupLfsReceipt } from './repository-backup-lfs.mjs';

const IDENTITY = ['tenant_id', 'repository_id', 'incarnation_id', 'object_format'];
export const BACKUP_CHECKPOINT_FIELDS = Object.freeze(['transport_version', 'retained_outcome_checkpoint_verified',
  'retained_outcome_checkpoint_root', 'retained_outcome_objects', 'retained_outcome_payload_bytes']);
const COMMON = ['type', 'schema_version', 'sha256', ...IDENTITY, 'head_generation', 'objects', 'references', 'payload_bytes',
  'complete', 'scope', 'object_graph_verified', 'original_payload_commitments_verified', 'node_closed', 'signature_verified', 'routing_published', 'archive_bytes',
  ...BACKUP_CHECKPOINT_FIELDS];
const VERIFY = ['local_edges', 'external_gitlinks', 'verification_instance', 'authority_import_verified', 'git_payloads_written',
  'destination_authority_published', 'scratch_removed', 'destination_readback_verified', 'newest_checkpoint_verified', 'external_artifacts_verified'];
const RESTORE = ['destination_instance', 'source_tokens_preserved', 'reopened_and_verified', 'external_artifacts_restored',
  'streaming', 'resume_requested', 'already_published'];
function fail(code) { throw backupError(code); }
const nativeInteger = (v, minimum, maximum) => (typeof v === 'bigint' || Number.isSafeInteger(v)) && BigInt(v) >= minimum && BigInt(v) <= maximum;
// repository/checkpoint.rs::receipt always emits this envelope, including v1.
// These are native verification observations, never checkpoint freshness or an
// alternative publication authority. Every retained payload is inside the
// independently authenticated archive; its counters cannot exceed those bytes.
export function validBackupCheckpoint(value, archiveBytes) {
  const objects = value.retained_outcome_objects, bytes = value.retained_outcome_payload_bytes;
  if (!nativeInteger(objects, 0n, archiveBytes) || !nativeInteger(bytes, 0n, archiveBytes)) return false;
  if (value.transport_version === 1) return value.retained_outcome_checkpoint_verified === false
    && value.retained_outcome_checkpoint_root === null && BigInt(objects) === 0n && BigInt(bytes) === 0n;
  return value.transport_version === 2 && value.retained_outcome_checkpoint_verified === true
    && typeof value.retained_outcome_checkpoint_root === 'string'
    && /^2:[0-9a-f]{64}$/.test(value.retained_outcome_checkpoint_root)
    && BigInt(objects) > 0n && BigInt(bytes) > 0n;
}
export function repositoryBackupReceipt(process, operation, statement, instance, resume = false, approval, lfs, maximumObjects = BACKUP_LIMITS.defaultObjects) {
  checkBackupInventoryLimits({ maximumObjects });
  if (process.code !== 0) { const e = backupError('backup_native_refused'); e.native_exit_code = process.code; e.native_diagnostic = process.stderr?.subarray(0, 4096).toString('utf8') ?? ''; throw e; }
  const v = importJson(process.stdout);
  const lfsFlag = operation === 'verify' ? 'lfs_payloads_verified' : 'lfs_payloads_restored';
  if (!exact(v, [...COMMON, ...(operation === 'verify' ? VERIFY : RESTORE), ...(approval ? ['approval'] : []),
    ...(lfs ? ['lfs_companion', lfsFlag] : [])])
    || v.type !== `repository_source_backup_${operation}` || v.schema_version !== 1
    || IDENTITY.some(k => v[k] !== statement[k]) || v.sha256 !== statement.artifact.sha256
    || !nativeInteger(v.head_generation, 1n, 18446744073709551615n) || String(v.head_generation) !== statement.head_generation
    || !nativeInteger(v.archive_bytes, 1n, BigInt(BACKUP_LIMITS.maximumArchiveBytes)) || String(v.archive_bytes) !== statement.artifact.bytes
    || !nativeInteger(v.objects, 0n, BigInt(maximumObjects)) || !nativeInteger(v.references, 0n, 100000n)
    || !nativeInteger(v.payload_bytes, 0n, BigInt(statement.artifact.bytes))
    || !validBackupCheckpoint(v, BigInt(statement.artifact.bytes))
    || ['complete', 'object_graph_verified', 'original_payload_commitments_verified', 'node_closed'].some(k => v[k] !== true)
    || v.signature_verified !== Boolean(approval) || v.routing_published !== false || v.scope !== 'authority_and_selected_git_objects') fail('backup_native_receipt_mismatch');
  if (approval) assertNativeBackupApproval(v.approval, approval);
  const field = operation === 'verify' ? 'verification_instance' : 'destination_instance';
  if (!nativeInteger(v[field], 1n, 9223372036854775807n) || String(v[field]) !== instance) fail('backup_native_instance_mismatch');
  if (operation === 'verify') {
    if (!nativeInteger(v.local_edges, 0n, 134217728n) || !nativeInteger(v.external_gitlinks, 0n, 134217728n)
      || v.authority_import_verified !== true || v.scratch_removed !== true
      || ['git_payloads_written', 'destination_authority_published', 'destination_readback_verified', 'newest_checkpoint_verified', 'external_artifacts_verified'].some(k => v[k] !== false)) fail('backup_native_receipt_mismatch');
  } else if (v.source_tokens_preserved !== false || v.external_artifacts_restored !== false || v.reopened_and_verified !== true
    || v.streaming !== true || v.resume_requested !== resume || typeof v.already_published !== 'boolean'
    || (!resume && v.already_published)) fail('backup_native_receipt_mismatch');
  let companion;
  if (lfs) {
    if (v[lfsFlag] !== true) fail('backup_native_receipt_mismatch');
    companion = validateBackupLfsReceipt(v.lfs_companion, BACKUP_LIMITS.maximumArchiveBytes, lfs, maximumObjects);
  }
  // Stable lossless operator JSON without pretending these counters are JS-safe.
  return Object.freeze(Object.fromEntries(Object.entries(v).map(([k, value]) =>
    [k, k === 'lfs_companion' ? companion : typeof value === 'bigint' ? String(value) : value])));
}
export function repositoryBackupOptions(value) {
  const keys = ['operation', 'fg', 'input', 'approval', 'trustKey', 'policy', 'verificationInstance', 'destination',
    'destinationInstance', 'approvalRecord', 'resume', 'trustedLocal', 'maximumBytes', 'timeoutMs', 'signal', 'onProgress', 'checkpoint',
    'lfsArchive', 'expectedLfsSha256', 'maximumObjects', 'maximumBlobBytes'];
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !keys.includes(k))
    || !['verify', 'restore'].includes(value.operation) || value.trustedLocal !== true) fail('backup_explicit_local_operation_required');
  const result = { ...value, policy: backupPolicy(value.policy), resume: value.resume ?? false, onProgress: value.onProgress ?? (() => {}) };
  // Optional equality pins from a prior selection only NARROW this operation.
  // They never replace independent key/signature/policy or native verification.
  if (value.checkpoint !== undefined) {
    const pin = value.checkpoint;
    if (!exact(pin, ['approval_sha256', 'trusted_key_id'])
      || typeof pin.approval_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pin.approval_sha256)
      || typeof pin.trusted_key_id !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(pin.trusted_key_id)) fail('backup_invalid_checkpoint');
    result.checkpoint = Object.freeze({ approval_sha256: pin.approval_sha256, trusted_key_id: pin.trusted_key_id });
  }
  if (typeof result.resume !== 'boolean' || typeof result.onProgress !== 'function') fail('backup_invalid_options');
  for (const k of ['fg', 'input', 'approval', 'trustKey']) result[k] = backupPath(result[k]);
  if (!isAbsolute(result.fg)) fail('backup_absolute_fg_required');
  result.input = resolve(result.input); result.approval = resolve(result.approval); result.trustKey = resolve(result.trustKey);
  if ((result.lfsArchive !== undefined) !== (result.expectedLfsSha256 !== undefined)) fail('backup_lfs_pair_required');
  if (result.lfsArchive !== undefined) {
    result.lfsArchive = resolve(backupPath(result.lfsArchive));
    result.expectedLfsSha256 = backupLfsSha256(result.expectedLfsSha256);
    if ([result.fg, result.input, result.approval, result.trustKey].includes(result.lfsArchive)) fail('backup_lfs_separate_path_required');
  }
  result.verificationInstance = backupDecimal(result.verificationInstance, 9223372036854775807n);
  if (result.operation === 'restore') {
    result.destination = resolve(backupPath(result.destination)); result.approvalRecord = resolve(backupPath(result.approvalRecord));
    result.destinationInstance = backupDecimal(result.destinationInstance, 9223372036854775807n);
    if (dirname(result.destination) === result.destination || result.approvalRecord === result.destination
      || result.approvalRecord.startsWith(result.destination + sep)
      || [result.fg, result.input, result.approval, result.trustKey, result.lfsArchive].includes(result.approvalRecord)) fail('backup_record_must_be_separate');
    if (result.lfsArchive && (overlaps(result.lfsArchive, result.destination)
      || overlaps(result.lfsArchive, result.approvalRecord))) fail('backup_lfs_separate_path_required');
  } else if (result.resume || ['destination', 'destinationInstance', 'approvalRecord'].some(k => value[k] !== undefined)) fail('backup_inapplicable_restore_option');
  checkBackupInventoryLimits(result);
  // Validate every lifetime field before any file, process or temporary directory.
  backupLifetime({ maximumBytes: result.maximumBytes, timeoutMs: result.timeoutMs, signal: result.signal });
  return result;
}
const same = (a, b) => a.dev === b.dev && a.ino === b.ino;
const overlaps = (a, b) => a === b || a.startsWith(b + sep) || b.startsWith(a + sep);
async function absent(path) {
  try { await lstat(path); fail('backup_existing_path'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
}
async function privateCanonicalPath(path) {
  const parent = await realpath(dirname(path)), stat = await lstat(parent, { bigint: true });
  if (!stat.isDirectory() || typeof process.getuid !== 'function' || stat.uid !== BigInt(process.getuid()) || (stat.mode & 0o077n)) fail('backup_private_parent_required');
  return join(parent, basename(path));
}
// A companion is read-only input. Resolve physical parents and hard-link aliases
// before reserving output paths; lexical separation alone does not protect it.
async function requireLfsSeparation(options, live) {
  if (!options.lfsArchive) return;
  const companion = join(await realpath(dirname(options.lfsArchive)), basename(options.lfsArchive));
  const identity = await lstat(companion, { bigint: true });
  for (const path of [options.fg, options.input, options.approval, options.trustKey,
    options.destination, options.approvalRecord].filter(Boolean)) {
    live.check();
    const physical = join(await realpath(dirname(path)), basename(path));
    if (overlaps(companion, physical)) fail('backup_lfs_separate_path_required');
    let stat;
    try { stat = await lstat(physical, { bigint: true }); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (stat && same(identity, stat)) fail('backup_lfs_separate_path_required');
  }
  live.check();
}
async function checkLfsArtifact(options, lfs, live) {
  if (!lfs) return;
  const artifact = await hashRepositoryBackup(options.lfsArchive, live);
  if (artifact.sha256 !== lfs.sha256 || artifact.bytes !== lfs.bytes) fail('backup_lfs_changed_after_verification');
}
function nativeArgs(operation, input, output, statement, instance, live, approval, options, lfs) {
  const args = ['backup', operation, input, output, '--trusted-local', '--expected-sha256', statement.artifact.sha256,
    operation === 'verify' ? '--verification-instance' : '--destination-instance', instance,
    '--max-archive-bytes', String(live.maximumBytes), '--timeout-secs', String(Math.ceil(live.remaining() / 1000))];
  args.push(...approval.args, ...backupInventoryArguments(options));
  if (lfs) args.push('--lfs-archive', options.lfsArchive, '--expected-lfs-sha256', lfs.sha256);
  if (operation === 'restore' && options.resume) args.push('--resume');
  return args;
}
async function checkRecord(path, bytes, live) {
  const actual = await readBackupControl(path, BACKUP_LIMITS.envelopeBytes, live, true);
  if (!actual.equals(bytes)) fail('backup_restore_approval_record_mismatch');
}
export async function runApprovedRepositoryBackup(raw) {
  const options = repositoryBackupOptions(raw), live = backupLifetime({ maximumBytes: options.maximumBytes, timeoutMs: options.timeoutMs, signal: options.signal });
  let state = options.resume ? 'existing_unknown' : 'not_started', scratch = null, record = null, nativeReceipt = null;
  let nativeApproval = null, failure = null;
  const progress = async phase => { await options.onProgress(Object.freeze({ phase })); live.check(); };
  try {
    const encoded = await readBackupControl(options.approval, BACKUP_LIMITS.envelopeBytes, live);
    if (options.checkpoint && createHash('sha256').update(encoded).digest('hex') !== options.checkpoint.approval_sha256) fail('backup_selected_approval_changed');
    const key = await readBackupControl(options.trustKey, BACKUP_LIMITS.keyBytes, live);
    const verified = await authenticateRepositoryBackupFile(options.input, encoded, key, options.policy,
      { maximumBytes: live.maximumBytes, timeoutMs: live.remaining(), signal: live.signal });
    const authentication = verified.authentication, statement = authentication.statement;
    if (options.checkpoint && authentication.trusted_key_id !== options.checkpoint.trusted_key_id) fail('backup_selected_signer_changed');
    let lfs;
    if (options.lfsArchive) {
      const artifact = await hashRepositoryBackup(options.lfsArchive, live);
      if (artifact.sha256 !== options.expectedLfsSha256) fail('backup_lfs_digest_mismatch');
      lfs = Object.freeze({ sha256: artifact.sha256, bytes: artifact.bytes });
      verified.checkCurrent();
    }
    await progress('authenticated'); verified.checkCurrent();
    // Resolve the actual trusted parent names before binding a destination.
    if (options.operation === 'restore') {
      options.destination = await privateCanonicalPath(options.destination);
      options.approvalRecord = await privateCanonicalPath(options.approvalRecord);
      if (options.approvalRecord === options.destination || options.approvalRecord.startsWith(options.destination + sep)) fail('backup_record_must_be_separate');
      await requireLfsSeparation(options, live);
      // Version 2 explicitly binds native signed mode and the exact original
      // envelope/key/policy preimage. Never reinterpret a legacy unsigned run.
      const pins = nativeBackupApprovalBinding(encoded, key, authentication.policy);
      // A paired record also binds the exact independently pinned companion.
      // Source-only v2 bytes remain unchanged, including their property order.
      record = Buffer.from(JSON.stringify({ type: lfs ? 'repository_backup_restore_approval_v3' : 'repository_backup_restore_approval_v2', destination: options.destination,
        native_signed_mode: true, approval_binding_sha256: pins.binding_sha256,
        destination_instance: options.destinationInstance, trusted_key_id: authentication.trusted_key_id,
        policy: authentication.policy, statement, ...(lfs ? { lfs_companion: lfs } : {}) }) + '\n');
      if (options.resume) await checkRecord(options.approvalRecord, record, live);
      else { await absent(options.destination); await absent(options.approvalRecord); }
    } else await requireLfsSeparation(options, live);
    nativeApproval = await stageNativeBackupApproval(encoded, key, authentication, live);
    live.check(); verified.checkCurrent(); await nativeApproval.check();
    // The native verifier needs a fresh scratch root. The adapter owns only its
    // private parent; unknown native children are NEVER recursively removed.
    scratch = await mkdtemp(join(tmpdir(), 'fg-approved-backup-'));
    const directory = await open(scratch, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    let identity, verifyDispatched = false, verifyProblem = null;
    try {
      identity = await directory.stat({ bigint: true });
      if (!identity.isDirectory() || (identity.mode & 0o077n)) fail('backup_private_parent_required');
      const path = join(scratch, 'native'); live.check(); verified.checkCurrent();
      await nativeApproval.check();
      const verifyArgs = nativeArgs('verify', options.input, path, statement, options.verificationInstance,
        live, nativeApproval, options, lfs);
      live.check();
      verifyDispatched = true;
      const result = await runImportProcess(options.fg, verifyArgs, live);
      nativeReceipt = repositoryBackupReceipt(result, 'verify', statement, options.verificationInstance, false, nativeApproval.expected, lfs, options.maximumObjects);
      await absent(path);
      const current = await lstat(scratch, { bigint: true });
      if (!current.isDirectory() || !same(current, identity)) fail('backup_scratch_changed');
      await rmdir(scratch); scratch = null;
    } catch (error) {
      verifyProblem = error; throw error;
    } finally {
      await directory.close();
      // Pre-spawn expiry/cancellation never launched a child; remove only our empty scratch dir.
      if (scratch && (!verifyDispatched || ['backup_deadline', 'backup_cancelled'].includes(verifyProblem?.code))) {
        try { await rmdir(scratch); scratch = null; } catch {}
      }
    }
    await progress('preflight_verified'); verified.checkCurrent();
    await checkLfsArtifact(options, lfs, live); verified.checkCurrent();
    if (options.operation === 'verify') { state = 'complete'; return { type: 'approved_repository_backup_verify', state: 'complete', authentication,
      native: nativeReceipt, signed_identity_matched_native: true, archive_bytes_authenticated: true, destination_changed: false }; }
    if (options.resume) await checkRecord(options.approvalRecord, record, live);
    else await publishBackupControl(options.approvalRecord, record, live);
    await progress('approval_recorded'); verified.checkCurrent();
    await checkRecord(options.approvalRecord, record, live);
    const preflight = nativeReceipt;
    await progress('restore_starting'); await checkRecord(options.approvalRecord, record, live); verified.checkCurrent();
    await checkLfsArtifact(options, lfs, live); verified.checkCurrent();
    await nativeApproval.check();
    const restoreArgs = nativeArgs('restore', options.input, options.destination, statement,
      options.destinationInstance, live, nativeApproval, options, lfs);
    live.check();
    state = 'restore_attempted_unknown';
    // Native restore independently rechecks the signed digest before directory
    // creation and on every pass of its pinned handle. A prior pathname read
    // never authorizes changed bytes. Only the owned approval and public-key
    // snapshots are passed; no signing/private key enters the native process.
    const result = await runImportProcess(options.fg, restoreArgs, live);
    nativeReceipt = repositoryBackupReceipt(result, 'restore', statement, options.destinationInstance, options.resume, nativeApproval.expected, lfs, options.maximumObjects);
    if (['objects', 'references', 'payload_bytes'].some(k => String(nativeReceipt[k]) !== String(preflight[k]))) fail('backup_restore_preflight_mismatch');
    if (lfs && ['sha256', 'bytes', 'objects', 'payload_bytes'].some(k => nativeReceipt.lfs_companion[k] !== preflight.lfs_companion[k])) fail('backup_restore_preflight_mismatch');
    state = 'complete';
    // Confirmed native publication wins over cancellation/expiry at completion.
    // Native signed mode checks approval again before authority publication.
    // This is expiry enforcement, not an external key-revocation lease.
    return { type: 'approved_repository_backup_restore', state, destination: options.destination,
      approval_record: options.approvalRecord, approval_record_sha256: createHash('sha256').update(record).digest('hex'),
      authentication, native: nativeReceipt, signed_identity_matched_native: true, approval_checked_before_restore: true,
      approval_effect_time_enforced: true, cancellation_requested: Boolean(live.signal?.aborted),
      complete_capsule_restored: false, external_effects_replayed: false };
  } catch (caught) {
    const error = caught instanceof Error ? caught : backupError('backup_observer_failed');
    failure = error;
    error.state = state; error.verification_scratch = scratch; error.approval_record = options.approvalRecord ?? null;
    if (state === 'complete') error.native_receipt = nativeReceipt;
    throw error;
  } finally {
    if (nativeApproval) {
      // Failed containment does not establish that the child stopped using its
      // inputs. Retain them for diagnosis instead of claiming successful cleanup.
      if (failure?.code === 'native_import_containment_failed') {
        failure.approval_scratch = nativeApproval.directory;
        // Release our descriptors but retain the immutable child inputs.
        try { await nativeApproval.retain(); } catch (error) { failure.cleanup_error = error.code; }
      }
      else {
        try { await nativeApproval.close(); }
        catch (error) {
          if (failure) { failure.cleanup_error = error.code; failure.approval_scratch = nativeApproval.directory; }
          else {
            error.state = state; error.native_receipt = nativeReceipt;
            error.approval_record = options.approvalRecord ?? null;
            error.verification_scratch = scratch; throw error;
          }
        }
      }
    }
  }
}
