// One owned offsite-acquisition -> signed-native-verify/restore lifetime.
// Reuse the existing engines; a cached byte replica is never restore authority.
import { constants } from 'node:fs';
import { open, lstat, realpath } from 'node:fs/promises';
import { resolve, dirname, basename, join, sep, isAbsolute } from 'node:path';
import { createHash } from 'node:crypto';
import { BACKUP_LIMITS, checkBackupInventoryLimits, backupError, backupPath, backupLifetime, readBackupControl } from './repository-backup-io.mjs';
import { backupDecimal, backupPolicy, inspectRepositoryBackupApproval } from './repository-backup-approval.mjs';
import { MAX_DOWNLOAD_SOURCES, downloadRepositoryBackup, repositoryBackupDownloadOptions } from './repository-backup-download.mjs';
import { replicateRepositoryBackup, repositoryBackupReplicationCheckpoint } from './repository-backup-replication.mjs';
import { repositoryBackupOptions, runApprovedRepositoryBackup } from './repository-backup-native.mjs';
import { backupLfsReplicaName, backupLfsSha256 } from './repository-backup-lfs.mjs';
import { MAX_REPAIR_REPLICAS, reconstructRepositoryBackup, reconstructRepositoryBackupLfs, validateRepositoryBackupChunkOptions } from './repository-backup-chunks.mjs';
import { withRepositoryBackupWitness } from './repository-backup-witness.mjs';
import { MAX_BACKUP_APPROVALS, selectRepositoryBackupApprovals } from './repository-backup-checkpoints.mjs';
import { MAX_BACKUP_CANDIDATES, repositoryBackupCandidates } from './repository-backup-selection.mjs';

const fail = code => { throw backupError(code); };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const overlap = (a, b) => a === b || a.startsWith(b + sep) || b.startsWith(a + sep);
const same = (a, b) => a.dev === b.dev && a.ino === b.ino;
const acquisitionControls = ['sourceFile', 'lfsSourceFile', 'repairSourceFile', 'lfsRepairSourceFile', 'caFile', 'repairCatalog', 'lfsRepairCatalog'];
const ACQUISITION = ['approval', 'sourceFile', 'caFile', 'repairSourceFile', 'repairCatalog', 'repairReplicas', 'localInputs',
  'lfsArchive', 'expectedLfsSha256', 'cachedLfsSha256', 'lfsSourceFile', 'expectedLfsBytes', 'lfsRepairSourceFile', 'lfsRepairCatalog', 'lfsRepairReplicas'];
export const MAX_RECOVERY_ACQUISITION_BYTES = (MAX_DOWNLOAD_SOURCES + 3) * BACKUP_LIMITS.maximumArchiveBytes;

function separated(paths) {
  const writes = ['witness', 'cacheDirectory', 'destination', 'approvalRecord'].filter(k => paths[k] !== undefined);
  const reads = ['fg', 'approval', 'trustKey', ...acquisitionControls]
    .filter(k => paths[k] !== undefined).map(k => paths[k]).concat(paths.repairReplicas ?? [], paths.lfsRepairReplicas ?? [], paths.localInputs ?? [], paths.candidates?.map(row => row.approval) ?? []);
  if (paths.lfsArchive !== undefined) {
    if (reads.some(path => overlap(paths.lfsArchive, path))) fail('backup_lfs_separate_path_required');
    reads.push(paths.lfsArchive);
  }
  for (let i = 0; i < writes.length; i++) {
    if (writes.slice(i + 1).some(k => overlap(paths[writes[i]], paths[k]))
      || reads.some(path => overlap(paths[writes[i]], path))) fail('backup_recovery_separate_paths_required');
  }
}

function defaultAcquisitionPasses(plan) {
  if (plan.lfsRepairCatalog) return 8;
  if (plan.lfsSourceFile) return 7;
  return plan.repairSourceFile ? 5 : 4;
}

/** All arguments are snapshotted before the first await. Restore is explicit;
 * resume additionally requires the original independent checkpoint equality pin.
 * There is no arbitrary callback/native implementation injection or clock override.
 */
export function repositoryBackupRecoveryOptions(raw) {
  const keys = [...ACQUISITION, 'operation', 'cacheDirectory', 'trustKey', 'policy', 'witness',
    'fg', 'verificationInstance', 'destination', 'destinationInstance', 'approvalRecord', 'resume', 'trustedLocal',
    'checkpoint', 'maximumBytes', 'maximumObjects', 'maximumBlobBytes', 'maximumAcquisitionBytes', 'timeoutMs', 'signal', 'onProgress', 'candidates'];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(k => !keys.includes(k))
    || !['verify', 'restore'].includes(raw.operation) || raw.trustedLocal !== true) fail('backup_explicit_recovery_required');
  checkBackupInventoryLimits(raw);
  if (raw.candidates !== undefined) {
    if (ACQUISITION.some(k => raw[k] !== undefined)) fail('backup_recovery_mixed_candidates');
    if (!Array.isArray(raw.candidates) || !raw.candidates.length || raw.candidates.length > MAX_BACKUP_APPROVALS) fail('backup_candidate_limit');
    const { candidates, ...common } = raw;
    // Reuse the complete singleton grammar on REAL candidate paths. No dummy
    // native inputs and no deferred validation of a losing candidate's options.
    let normalized, pathBytes = 0;
    const fixed = Object.freeze(Array.from(candidates, candidate => {
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)
        || Object.keys(candidate).some(k => !ACQUISITION.includes(k))) fail('backup_recovery_invalid_candidate');
      const valid = repositoryBackupRecoveryOptions({ ...common, ...candidate });
      normalized ??= valid;
      const row = Object.fromEntries(ACQUISITION.filter(k => valid[k] !== undefined).map(k => [k, valid[k]]));
      for (const value of Object.values(row)) {
        for (const path of Array.isArray(value) ? value : [value]) pathBytes += Buffer.byteLength(path);
      }
      if (pathBytes > 256 * 1024) fail('backup_candidate_path_limit');
      return Object.freeze(row);
    }));
    const result = Object.fromEntries(Object.entries(normalized).filter(([k]) => !ACQUISITION.includes(k)));
    if (raw.maximumAcquisitionBytes === undefined) {
      const passes = Math.max(...fixed.map(defaultAcquisitionPasses));
      result.maximumAcquisitionBytes = passes * result.maximumBytes;
    }
    return Object.freeze({ ...result, candidates: fixed });
  }
  const result = { ...raw, policy: backupPolicy(raw.policy), resume: raw.resume ?? false,
    checkpoint: repositoryBackupReplicationCheckpoint(raw.checkpoint) };
  if (typeof result.resume !== 'boolean') fail('backup_invalid_options');
  if (result.resume && !result.checkpoint) fail('backup_recovery_resume_checkpoint_required');
  if (!isAbsolute(backupPath(raw.fg))) fail('backup_absolute_fg_required');
  for (const k of ['fg', 'cacheDirectory', 'witness', 'approval', 'trustKey']) result[k] = resolve(backupPath(raw[k]));
  for (const k of ['sourceFile', 'lfsSourceFile', 'repairSourceFile', 'lfsRepairSourceFile', 'caFile']) if (raw[k] !== undefined) result[k] = resolve(backupPath(raw[k]));
  const repairLfs = raw.lfsRepairCatalog !== undefined || raw.lfsRepairReplicas !== undefined || raw.lfsRepairSourceFile !== undefined;
  if (repairLfs && raw.lfsSourceFile !== undefined) fail('backup_lfs_mixed_sources');
  if (raw.lfsSourceFile !== undefined || raw.expectedLfsBytes !== undefined || repairLfs) {
    if (raw.lfsArchive !== undefined || raw.cachedLfsSha256 !== undefined) fail('backup_lfs_mixed_sources');
    if ((!repairLfs && (raw.sourceFile === undefined || raw.lfsSourceFile === undefined)) || raw.expectedLfsSha256 === undefined
      || raw.expectedLfsBytes === undefined) fail('backup_lfs_pair_required');
    result.expectedLfsBytes = backupDecimal(raw.expectedLfsBytes, BigInt(BACKUP_LIMITS.maximumArchiveBytes));
    result.expectedLfsSha256 = backupLfsSha256(raw.expectedLfsSha256);
  }
  if (raw.cachedLfsSha256 !== undefined) {
    if (raw.lfsArchive !== undefined || raw.expectedLfsSha256 !== undefined) fail('backup_lfs_mixed_sources');
    result.cachedLfsSha256 = backupLfsSha256(raw.cachedLfsSha256);
  }
  if ((raw.lfsArchive !== undefined || raw.lfsSourceFile !== undefined || repairLfs) !== (raw.expectedLfsSha256 !== undefined)) fail('backup_lfs_pair_required');
  if (raw.lfsArchive !== undefined) {
    result.lfsArchive = resolve(backupPath(raw.lfsArchive));
    result.expectedLfsSha256 = backupLfsSha256(raw.expectedLfsSha256);
  }
  result.verificationInstance = backupDecimal(raw.verificationInstance, 9223372036854775807n);
  if (raw.operation === 'restore') {
    for (const k of ['destination', 'approvalRecord']) result[k] = resolve(backupPath(raw[k]));
    result.destinationInstance = backupDecimal(raw.destinationInstance, 9223372036854775807n);
  } else if (result.resume || ['destination', 'destinationInstance', 'approvalRecord'].some(k => raw[k] !== undefined)) {
    fail('backup_inapplicable_restore_option');
  }
  for (const k of ['cacheDirectory', 'witness', 'destination', 'approvalRecord']) {
    if (result[k] !== undefined && dirname(result[k]) === result[k]) fail('backup_recovery_separate_paths_required');
  }
  if (raw.localInputs !== undefined) {
    if (['sourceFile', 'repairSourceFile', 'repairCatalog', 'repairReplicas'].some(k => raw[k] !== undefined)
      || (raw.caFile !== undefined && raw.lfsRepairSourceFile === undefined)) fail('backup_recovery_mixed_acquisition');
    if (!Array.isArray(raw.localInputs) || !raw.localInputs.length
      || raw.localInputs.length > MAX_BACKUP_CANDIDATES) fail('backup_candidate_limit');
    // Reuse canonical replica ordering, duplicate/path bounds and owned inputs.
    // These files all claim the selected approval; they cannot choose a checkpoint.
    result.localInputs = Object.freeze(repositoryBackupCandidates(Array.from(raw.localInputs,
      input => ({ input, approval: result.approval }))).map(row => row.input));
  }
  if (raw.repairCatalog !== undefined || raw.repairReplicas !== undefined || raw.repairSourceFile !== undefined) {
    if (raw.sourceFile !== undefined || (raw.caFile !== undefined && !raw.repairSourceFile && !raw.lfsRepairSourceFile)) {
      fail('backup_recovery_mixed_acquisition');
    }
  }
  for (const [catalog, replicas, sources] of [
    ['repairCatalog', 'repairReplicas', 'repairSourceFile'], ['lfsRepairCatalog', 'lfsRepairReplicas', 'lfsRepairSourceFile'],
  ]) {
    if ([catalog, replicas, sources].every(k => raw[k] === undefined)) continue;
    if (raw[sources] !== undefined && raw[replicas] !== undefined) fail('backup_recovery_mixed_acquisition');
    result[catalog] = resolve(backupPath(raw[catalog])); backupPath(result[catalog]);
    if (raw[sources] !== undefined) continue;
    if (!Array.isArray(raw[replicas]) || !raw[replicas].length || raw[replicas].length > MAX_REPAIR_REPLICAS) fail('backup_chunk_replica_limit');
    result[replicas] = Object.freeze(Array.from(raw[replicas], path => {
      const fixed = resolve(backupPath(path)); backupPath(fixed); return fixed;
    }).sort());
    if (new Set(result[replicas]).size !== result[replicas].length
      || result[replicas].reduce((n, path) => n + Buffer.byteLength(path), 0) > 256 * 1024) fail('backup_chunk_replica_limit');
  }
  separated(result);
  const live = backupLifetime({ maximumBytes: raw.maximumBytes, timeoutMs: raw.timeoutMs,
    signal: raw.signal, onProgress: raw.onProgress });
  result.maximumBytes = live.maximumBytes; result.onProgress = live.onProgress;
  result.maximumAcquisitionBytes = raw.maximumAcquisitionBytes ?? defaultAcquisitionPasses(result) * live.maximumBytes;
  if (!Number.isSafeInteger(result.maximumAcquisitionBytes) || result.maximumAcquisitionBytes < 1
    || result.maximumAcquisitionBytes > MAX_RECOVERY_ACQUISITION_BYTES) fail('backup_recovery_acquisition_limit');
  return Object.freeze(result);
}

async function physicalLocalInput(path, live) {
  const suffix = [];
  for (;;) {
    live.check();
    try { return join(await realpath(path), ...suffix.slice().reverse()); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      // Refuse an existing but unresolved link rather than guessing its target.
      try { await lstat(path); fail('backup_recovery_local_path_unresolved'); }
      catch (named) { if (named.code !== 'ENOENT') throw named; }
      const parent = dirname(path);
      if (parent === path) throw error;
      suffix.push(basename(path)); path = parent;
    }
  }
}

async function physicalPaths(options, live, acquisitionSelected) {
  const paths = {};
  for (const k of ['witness', 'cacheDirectory', 'destination', 'approvalRecord', 'fg', 'approval', 'trustKey', ...acquisitionControls]) {
    if (options[k] === undefined) continue;
    if (acquisitionControls.includes(k)) {
      // Acquisition evidence cannot choose (or suppress) an approved checkpoint.
      // On cache reuse, entire former acquisition directories may be offline.
      if (acquisitionSelected) paths[k] = await physicalLocalInput(options[k], live);
      continue;
    }
    live.check();
    try { paths[k] = await realpath(options[k]); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      // Missing capability files are allowed for offline cache reuse. Their
      // existing parent must still be separate from witness/cache/native output.
      paths[k] = join(await realpath(dirname(options[k])), basename(options[k]));
    }
  }
  if (acquisitionSelected) {
    for (const k of ['repairReplicas', 'lfsRepairReplicas', 'localInputs']) {
      if (!options[k]) continue;
      paths[k] = [];
      for (const path of options[k]) paths[k].push(await physicalLocalInput(path, live));
    }
  }
  if (options.candidates) {
    // Only approvals participate in pre-selection I/O. Losing payload/control
    // paths may be unavailable, including their parents, without blocking a winner.
    paths.candidates = [];
    for (const row of options.candidates) {
      live.check(); paths.candidates.push({ approval: await realpath(row.approval) });
    }
  }
  // Availability of a local companion cannot discard higher signed evidence.
  // Do not even resolve a companion (or its parents) until selection/observation
  // has retained the winning source. Losing companions remain entirely unopened.
  if (acquisitionSelected && options.lfsArchive) paths.lfsArchive = await physicalLocalInput(options.lfsArchive, live);
  separated(paths);
  // The only companion inside the writable cache is its exact publisher-owned
  // filename. Do not resolve the leaf: the existing lstat and native no-follow
  // checks must still see replacement symlinks.
  if (acquisitionSelected && (options.cachedLfsSha256 || options.lfsSourceFile || options.lfsRepairCatalog)) {
    paths.lfsArchive = join(paths.cacheDirectory, backupLfsReplicaName(options.cachedLfsSha256 ?? options.expectedLfsSha256));
  }
  live.check(); return paths;
}
async function checkCompanionPaths(options, paths, live, allowMissing) {
  if (!paths.lfsArchive) return;
  live.check();
  let identity;
  try { identity = await lstat(options.lfsArchive ?? paths.lfsArchive, { bigint: true }); }
  catch (error) { if (allowMissing && error.code === 'ENOENT') return false; throw error; }
  if (!identity.isFile() || identity.size < 1n || identity.size > BigInt(live.maximumBytes)) fail('backup_file_size_or_type');
  if (options.expectedLfsBytes && identity.size !== BigInt(options.expectedLfsBytes)) fail('backup_recovery_lfs_size_mismatch');
  // The native adapter protects its own cache/control inputs. This composition
  // also owns original acquisition controls and ALL observed approval files.
  // Protect those from hard-link aliasing before acquisition and after observers.
  const otherPaths = ['fg', 'approval', 'trustKey', ...acquisitionControls,
    'witness', 'cacheDirectory', 'destination', 'approvalRecord']
    .filter(k => paths[k] !== undefined).map(k => paths[k])
    .concat(paths.repairReplicas ?? [], paths.lfsRepairReplicas ?? [], paths.localInputs ?? [], paths.candidates?.map(row => row.approval) ?? []);
  for (const path of new Set(otherPaths)) {
    live.check();
    let stat;
    try { stat = await lstat(path, { bigint: true }); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (stat && same(identity, stat)) fail('backup_lfs_separate_path_required');
  }
  live.check(); return true;
}

async function repairDonors(options, sourceFile, replicas, live) {
  if (!sourceFile) return { replicas };
  return { sources: await recoverySourceUrls(sourceFile, live),
    ...(options.caFile === undefined ? {} : { caFile: options.caFile }) };
}

async function recoverySourceUrls(path, live) {
  const bytes = await readBackupControl(path, BACKUP_LIMITS.envelopeBytes, live, true);
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
  catch { fail('backup_recovery_invalid_sources'); }
}

function privateDirectory(stat) {
  if (!stat.isDirectory() || stat.uid !== BigInt(process.getuid()) || (stat.mode & 0o077n)) fail('backup_recovery_private_cache_required');
}

/** The witness owns network drain, cached-byte publication, native preflight,
 * native restore/resume, and child/control cleanup as ONE operation. Cache reuse
 * reauthenticates and synchronizes through the existing publisher; no directory
 * listing, remote re-selection, automatic native retry or alternate engine.
 */
export async function recoverRepositoryBackup(raw) {
  let options = repositoryBackupRecoveryOptions(raw);
  const live = backupLifetime({ maximumBytes: options.maximumBytes, timeoutMs: options.timeoutMs, signal: options.signal });
  // Selection drops losing acquisition plans, not the independent approvals
  // that constrained it. Protect ALL supplied approval paths until native work
  // and cache publication finish, without opening losing payload/control paths.
  const retainedCandidates = options.candidates;
  let acquisitionSelected = false;
  const protectedPaths = () => physicalPaths(retainedCandidates ? { ...options, candidates: retainedCandidates } : options, live, acquisitionSelected);
  if (typeof process.getuid !== 'function' || constants.O_NOFOLLOW === undefined || constants.O_DIRECTORY === undefined) fail('backup_unsupported_filesystem');
  let phase = 'validating', checkpoint = null, candidate = null, acquisition = null, native = null, complete = null;
  let reconstruction = null, lfsReconstruction = null, checkpointSelection = null;
  const knowledge = () => Object.freeze({ phase, checkpoint, candidate, acquisition, native,
    operation: options.operation, resume_requested: options.resume, ...(options.repairCatalog ? { reconstruction } : {}),
    ...(options.lfsRepairCatalog ? { lfs_reconstruction: lfsReconstruction } : {}),
    ...(checkpointSelection ? { checkpoint_selection: checkpointSelection } : {}) });
  try {
    const initialPaths = await protectedPaths();
    return await withRepositoryBackupWitness(options.witness, options.trustKey, options.policy,
      { maximumBytes: live.maximumBytes, timeoutMs: live.remaining(), signal: live.signal }, async witness => {
        phase = 'authenticating';
        let inspected;
        if (options.candidates) {
          const selection = await selectRepositoryBackupApprovals(options.candidates.map(row => row.approval),
            options.trustKey, options.policy, { maximumBytes: live.maximumBytes, timeoutMs: live.remaining(), signal: live.signal,
              async onProgress(event) {
                await options.onProgress(Object.freeze({ stage: 'selection', ...event }));
                const current = await protectedPaths();
                for (const k of ['witness', 'cacheDirectory', 'destination', 'approvalRecord', 'fg']) {
                  if (current[k] !== initialPaths[k]) fail('backup_recovery_path_changed');
                }
                live.check();
              },
            }, witness);
          checkpointSelection = selection.report;
          let index = selection.report.selected_index;
          if (options.checkpoint) {
            // Equality pins may disambiguate byte serializations ONLY within the
            // highest identical statement set. They cannot override newer evidence.
            index = selection.report.highest_indices.find(i =>
              selection.inspected[i].observation.approval_sha256 === options.checkpoint.approval_sha256);
            if (index === undefined || options.checkpoint.trusted_key_id !== selection.report.checkpoint.trusted_key_id) {
              fail('backup_recovery_checkpoint_mismatch');
            }
          }
          const selected = selection.inspected[index]; inspected = selected.verified;
          checkpoint = Object.freeze({ approval_sha256: selected.observation.approval_sha256,
            trusted_key_id: selection.report.checkpoint.trusted_key_id });
          checkpointSelection = Object.freeze({ ...selection.report, selected: selected.observation, selected_index: index,
            checkpoint, original_checkpoint_pin_enforced: Boolean(options.checkpoint) });
          const { candidates, ...common } = options;
          options = Object.freeze({ ...common, ...candidates[index] });
        } else {
          const envelope = await readBackupControl(options.approval, BACKUP_LIMITS.envelopeBytes, live);
          const key = await readBackupControl(options.trustKey, BACKUP_LIMITS.keyBytes, live);
          inspected = await inspectRepositoryBackupApproval(envelope, key, options.policy, {
            maximumBytes: BACKUP_LIMITS.maximumArchiveBytes, timeoutMs: live.remaining(), signal: live.signal,
          });
          // Signed higher/conflicting evidence survives later size, expiry, I/O
          // and native failures. A cache hit or resume pin never bypasses it.
          await witness.observe(envelope);
          checkpoint = Object.freeze({ approval_sha256: digest(envelope), trusted_key_id: inspected.checkpoint.trusted_key_id });
        }
        const statement = inspected.checkpoint.statement;
        witness.require(statement);
        if (options.checkpoint && (options.checkpoint.approval_sha256 !== checkpoint.approval_sha256
          || options.checkpoint.trusted_key_id !== checkpoint.trusted_key_id)) fail('backup_recovery_checkpoint_mismatch');
        const gate = () => { live.check(); inspected.checkCurrent(); witness.require(statement); };
        gate();
        if (BigInt(statement.artifact.bytes) > BigInt(live.maximumBytes)) fail('backup_selected_archive_limit');
        if (options.expectedLfsBytes && BigInt(options.expectedLfsBytes) > BigInt(live.maximumBytes)) fail('backup_download_lfs_archive_limit');
        acquisitionSelected = true;
        const paths = await protectedPaths();
        let mayAcquireCompanion = Boolean(options.lfsSourceFile || options.lfsRepairCatalog);
        await checkCompanionPaths(options, paths, live, mayAcquireCompanion);
        privateDirectory(await lstat(options.cacheDirectory, { bigint: true }));
        const directory = await open(paths.cacheDirectory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
        let identity, problem;
        async function checkPaths() {
          const current = await protectedPaths();
          if (current.witness !== witness.snapshot().directory || current.cacheDirectory !== paths.cacheDirectory) fail('backup_recovery_path_changed');
          // Native output must not be redirected between acquisition and submission.
          for (const k of ['destination', 'approvalRecord', 'fg', 'lfsArchive']) if (current[k] !== paths[k]) fail('backup_recovery_path_changed');
          await checkCompanionPaths(options, current, live, mayAcquireCompanion);
          const named = await lstat(options.cacheDirectory, { bigint: true }), opened = await directory.stat({ bigint: true });
          privateDirectory(named); privateDirectory(opened);
          if (!same(named, identity) || !same(opened, identity)) fail('backup_recovery_cache_changed');
          gate();
        }
        const progress = async (stage, event) => {
          gate(); await options.onProgress(Object.freeze({ stage, ...event, checkpoint }));
          await checkPaths(); gate();
        };
        try {
          identity = await directory.stat({ bigint: true }); privateDirectory(identity);
          candidate = Object.freeze({ input: join(paths.cacheDirectory, `archive-sha256-${statement.artifact.sha256}.fgbackup`),
            approval: join(paths.cacheDirectory, `checkpoint-sha256-${checkpoint.approval_sha256}.approval.json`) });
          // Validate the ACTUAL content-addressed paths and complete native grammar
          // before opening a remote connection, not invented placeholder paths.
          const nativeOptions = repositoryBackupOptions({ operation: options.operation, fg: options.fg,
            input: candidate.input, approval: candidate.approval, trustKey: options.trustKey, policy: options.policy,
            verificationInstance: options.verificationInstance, trustedLocal: true,
            ...(paths.lfsArchive ? { lfsArchive: paths.lfsArchive, expectedLfsSha256: options.expectedLfsSha256 ?? options.cachedLfsSha256 } : {}),
            ...(options.operation === 'restore' ? { destination: paths.destination, approvalRecord: paths.approvalRecord,
              destinationInstance: options.destinationInstance, resume: options.resume } : {}),
            maximumObjects: options.maximumObjects, maximumBlobBytes: options.maximumBlobBytes,
            checkpoint, maximumBytes: live.maximumBytes, timeoutMs: live.remaining(), signal: live.signal });
          await progress('recovery', { phase: 'checkpoint_pinned' });
          phase = 'acquiring';
          let cached;
          try { await lstat(candidate.input); cached = true; }
          catch (error) { if (error.code !== 'ENOENT') throw error; cached = false; }
          if (cached && options.lfsSourceFile) cached = await checkCompanionPaths(options, paths, live, true);
          const repairMissingLfs = options.lfsRepairCatalog && !await checkCompanionPaths(options, paths, live, true);
          // Source discovery/copy and both reconstruction passes spend one grant.
          const reserveLfs = repairMissingLfs ? 2 * Number(options.expectedLfsBytes) : 0;
          const sourceBudget = options.maximumAcquisitionBytes - reserveLfs;
          if (sourceBudget < 1) fail('backup_recovery_acquisition_budget');
          let receipt;
          if (!cached && options.repairCatalog) {
            // Reserve both mandatory repair passes plus the publisher's cache
            // authentication/readback before staging. Failed fragment probes
            // share the remaining budget; they cannot consume publication work.
            const size = Number(statement.artifact.bytes), publicationBudget = 2 * size;
            if (sourceBudget < 4 * size) fail('backup_recovery_acquisition_budget');
            const repairOptions = { ...await repairDonors(options, options.repairSourceFile, options.repairReplicas, live),
              catalog: options.repairCatalog,
              output: candidate.input, approval: options.approval, trustKey: options.trustKey, policy: options.policy,
              checkpoint, maximumBytes: live.maximumBytes, maximumReadBytes: sourceBudget - publicationBudget,
              timeoutMs: live.remaining(), signal: live.signal, onProgress: event => progress('reconstruction', event) };
            validateRepositoryBackupChunkOptions(repairOptions, 'repair');
            phase = 'reconstructing';
            reconstruction = await reconstructRepositoryBackup(repairOptions);
            // Preserve confirmed bytes even if publication/observers/native work
            // fail next. Never delete the result or retry reconstruction over it.
            phase = 'reconstructed';
            await progress('recovery', { phase: 'reconstruction_complete', candidate });
          }
          if (cached || reconstruction) {
            // Existing wrong bytes/symlinks/refused permissions are fatal, not
            // permission to overwrite the cache or try a different checkpoint.
            receipt = await replicateRepositoryBackup({ candidates: [{ input: candidate.input, approval: options.approval }],
              trustKey: options.trustKey, policy: options.policy, destination: paths.cacheDirectory, checkpoint,
              maximumBytes: live.maximumBytes, maximumTotalBytes: Math.min(sourceBudget
                - Number(reconstruction?.streaming.payload_bytes_read ?? 0), 4 * BACKUP_LIMITS.maximumArchiveBytes),
              timeoutMs: live.remaining(), signal: live.signal, onProgress: event => progress('cache', event) });
          } else if (options.localInputs) {
            // Authenticate at least one complete source and reserve copy/readback.
            // The existing selector may reject damaged copies of this SAME signed
            // artifact; it never selects a different approval or acquisition plan.
            if (sourceBudget < 3 * Number(statement.artifact.bytes)) fail('backup_recovery_acquisition_budget');
            try {
              receipt = await replicateRepositoryBackup({
                candidates: options.localInputs.map(input => ({ input, approval: options.approval })),
                trustKey: options.trustKey, policy: options.policy, destination: paths.cacheDirectory, checkpoint,
                maximumBytes: live.maximumBytes,
                maximumTotalBytes: Math.min(sourceBudget, 4 * BACKUP_LIMITS.maximumArchiveBytes),
                timeoutMs: live.remaining(), signal: live.signal, onProgress: event => {
                  // Repeated approval intake and absent-copy metadata do no
                  // source/destination publication. Avoid a full N-path scan
                  // for each of N such records; payload and handoff callbacks
                  // still recheck every declared path after external observers.
                  if (['approval_inspected', 'replica_unavailable'].includes(event.phase)) { gate(); return; }
                  return progress('local', event);
                },
              });
            } catch (error) {
              error.local_acquisition = Object.freeze({ inputs: options.localInputs,
                replica_attempts: error.replica_attempts ?? null, selection: error.selection ?? null,
                streaming: error.streaming ?? null });
              throw error;
            }
          } else {
            if (!options.sourceFile) fail('backup_recovery_sources_required');
            const sources = await recoverySourceUrls(options.sourceFile, live);
            const pair = options.lfsSourceFile ? {
              lfsSources: await recoverySourceUrls(options.lfsSourceFile, live),
              expectedLfsSha256: options.expectedLfsSha256, expectedLfsBytes: options.expectedLfsBytes,
              fg: options.fg, verificationInstance: options.verificationInstance, trustedLocal: true,
              maximumObjects: options.maximumObjects, maximumBlobBytes: options.maximumBlobBytes,
            } : {};
            const download = { sources, ...pair, approval: options.approval, trustKey: options.trustKey, policy: options.policy,
              destination: paths.cacheDirectory, checkpoint, maximumBytes: live.maximumBytes,
              maximumTotalBytes: sourceBudget, timeoutMs: live.remaining(), signal: live.signal,
              ...(options.caFile === undefined ? {} : { caFile: options.caFile }), onProgress: event => progress('download', event) };
            repositoryBackupDownloadOptions(download); // No raw URL escapes on refusal.
            receipt = await downloadRepositoryBackup(download);
            if (options.lfsSourceFile && (receipt.lfs_archive !== paths.lfsArchive || receipt.lfs_companion?.sha256 !== options.expectedLfsSha256
              || receipt.lfs_companion?.bytes !== options.expectedLfsBytes || receipt.lfs_payloads_verified !== true)) fail('backup_recovery_handoff_mismatch');
          }
          const sourceReads = Number(reconstruction?.streaming.payload_bytes_read ?? 0) + Number(receipt.streaming.total_payload_bytes_read);
          const mode = cached ? 'cached' : reconstruction ? 'reconstructed' : options.localInputs ? 'local' : 'downloaded';
          acquisition = Object.freeze({ mode, receipt, ...(reconstruction ? { reconstruction, streaming: Object.freeze({
            total_payload_bytes_read: String(sourceReads), total_payload_byte_budget: String(options.maximumAcquisitionBytes), maximum_read_bytes: 65536 }) } : {}) });
          if (receipt.candidate.input !== candidate.input || receipt.candidate.approval !== candidate.approval
            || receipt.checkpoint.approval_sha256 !== checkpoint.approval_sha256
            || receipt.checkpoint.trusted_key_id !== checkpoint.trusted_key_id) fail('backup_recovery_handoff_mismatch');
          if (options.lfsRepairCatalog) {
            if (!Number.isSafeInteger(sourceReads) || sourceReads < 0 || sourceReads > sourceBudget) fail('backup_recovery_acquisition_budget');
            if (repairMissingLfs) {
              phase = 'reconstructing_lfs';
              lfsReconstruction = await reconstructRepositoryBackupLfs({
                ...await repairDonors(options, options.lfsRepairSourceFile, options.lfsRepairReplicas, live), catalog: options.lfsRepairCatalog,
                output: paths.lfsArchive, approval: options.approval, trustKey: options.trustKey, policy: options.policy, checkpoint,
                expectedLfsSha256: options.expectedLfsSha256, expectedLfsBytes: options.expectedLfsBytes, maximumBytes: live.maximumBytes,
                maximumReadBytes: options.maximumAcquisitionBytes - sourceReads, timeoutMs: live.remaining(), signal: live.signal,
                onProgress: event => progress('lfs_reconstruction', event) });
              if (lfsReconstruction.output !== paths.lfsArchive || lfsReconstruction.sha256 !== options.expectedLfsSha256
                || String(lfsReconstruction.bytes) !== options.expectedLfsBytes) fail('backup_recovery_handoff_mismatch');
            }
            const total = sourceReads + Number(lfsReconstruction?.streaming.payload_bytes_read ?? 0);
            acquisition = Object.freeze({ ...acquisition, lfs_mode: lfsReconstruction ? 'reconstructed' : 'cached',
              lfs_reconstruction: lfsReconstruction, streaming: Object.freeze({ total_payload_bytes_read: String(total),
                total_payload_byte_budget: String(options.maximumAcquisitionBytes), maximum_read_bytes: 65536 }) });
          }
          mayAcquireCompanion = false;
          phase = 'acquired'; await progress('recovery', { phase: 'acquisition_complete', candidate });
          const nativeTimeoutMs = live.remaining();
          phase = 'native';
          native = await runApprovedRepositoryBackup({ ...nativeOptions, timeoutMs: nativeTimeoutMs,
            onProgress: event => progress('native', event) });
          // The native adapter and its process owner have drained. Do not add an
          // expiry/cancellation check after a confirmed native publication.
          phase = 'complete';
          complete = Object.freeze({ type: `remote_repository_backup_${options.operation}`, schema_version: 1, state: 'complete',
            checkpoint, candidate, acquisition, native, recovery_witness: witness.snapshot(),
            ...(checkpointSelection ? { checkpoint_selection: checkpointSelection } : {}),
            highest_retained_generation_enforced: true, complete_capsule_restored: false, external_effects_replayed: false });
          return complete;
        } catch (error) { problem = error; throw error; }
        finally {
          try { await directory.close(); }
          catch (error) {
            if (problem) problem.recovery_cleanup_error = error.code ?? 'backup_recovery_cache_close_failed';
            else { error.completed_result = complete; error.state = native?.state ?? 'not_started'; throw error; }
          }
        }
      });
  } catch (caught) {
    const error = caught instanceof Error ? caught : backupError('backup_recovery_observer_failed');
    error.state ??= native?.state ?? (options.resume ? 'existing_unknown' : 'not_started');
    error.recovery = knowledge();
    throw error;
  }
}
