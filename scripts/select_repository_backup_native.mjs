#!/usr/bin/env node
// Explicit candidates and independent trust; same-checkpoint replica failover
// never retries a native mutation or selects an older checkpoint.
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { backupError, BACKUP_LIMITS } from './lib/repository-backup-io.mjs';
import { MAX_BACKUP_CANDIDATES } from './lib/repository-backup-selection.mjs';
import { backupDecimal } from './lib/repository-backup-approval.mjs';
import { selectedRepositoryBackupOptions, runSelectedRepositoryBackup } from './lib/repository-backup-selected.mjs';

export const SELECTION_USAGE = `Usage: node scripts/select_repository_backup_native.mjs select|verify|restore [OPTIONS]
  --candidate ARCHIVE APPROVAL    Repeat for 1..64 explicitly selected pairs
  --trust-key PUBLIC_PEM          Independently trusted Ed25519 key
  --tenant-id HEX --repository-id HEX --incarnation-id HEX --object-format sha1|sha256
  --minimum-head-generation N     Independently retained minimum checkpoint
  --expected-lfs-sha256 HEX --expected-lfs-bytes N   Find verified companion bytes at the selected checkpoint
  --max-objects N                  Git and LFS object count per inventory (verify/restore, max 1,000,000)
  --max-blob-bytes N               Per Git blob ceiling (verify/restore, max 1 TiB)
  --max-archive-bytes N           Per-archive ceiling (default 1 GiB)
  --max-replica-bytes N           Aggregate selection read ceiling (default archive ceiling)
  --timeout-secs N                Whole selection/native operation, 1..3600
  --witness DIRECTORY             Existing independently retained recovery witness
Native verify/restore additionally require:
  --fg ABSOLUTE_PATH --trusted-local --verification-instance N
Restore additionally requires:
  --destination NEW_ROOT --destination-instance N --approval-record NEW_FILE
  --resume                       Match the exact existing native intent/approval

Rank signed generations before checking winner availability or expiry. A newer
ambiguous checkpoint refuses, never falls back to an older archive. Missing or
corrupt copies may fail over only to the EXACT SAME signed statement, in stable
path order and within the shared read/time budget. All-copy failure refuses.
Selection is only within the supplied set, NOT proof of the newest global head.
Native checks remain required; select itself neither opens a node nor restores.
Resume never switches checkpoints or weakens the original approval policy.
Initialize witness storage with scripts/repository_backup_witness.mjs init.
With --witness, retain signed newer observations across runs and hold its exclusive
lease through native verification, restore and child cleanup. Missing/corrupt
witnesses and crash-held leases refuse; they are never automatically reset.
Unwitnessed operations retain their previous supplied-set-only semantics.
--max-replica-bytes is shared across replica attempts (at most 64 TiB for source alone, 128 TiB with LFS). It
bounds selection reads only, not --max-archive-bytes or native operation budgets.
`;
const FIELDS = { '--expected-lfs-sha256': 'expectedLfsSha256', '--expected-lfs-bytes': 'expectedLfsBytes', '--witness': 'witness', '--trust-key': 'trustKey', '--fg': 'fg', '--verification-instance': 'verificationInstance',
  '--destination': 'destination', '--destination-instance': 'destinationInstance', '--approval-record': 'approvalRecord' };
const POLICY = { '--tenant-id': 'tenant_id', '--repository-id': 'repository_id', '--incarnation-id': 'incarnation_id',
  '--object-format': 'object_format', '--minimum-head-generation': 'minimum_head_generation' };
const fail = code => { throw backupError(code); };
export function selectionArguments(args) {
  if (!Array.isArray(args) || !args.length || args.length > 300 || args.some(a => typeof a !== 'string' || a.length > 8192 || a.includes('\0'))
    || args.reduce((n, a) => n + Buffer.byteLength(a), 0) > 320 * 1024) fail('backup_selection_argument_limit');
  const result = { operation: args[0], candidates: [], policy: {} }, seen = new Set();
  const next = index => { const v = args[index]; if (!v || v.startsWith('--')) fail('backup_missing_option_value'); return v; };
  for (let at = 1; at < args.length; at++) {
    const flag = args[at];
    if (flag === '--candidate') {
      if (result.candidates.length === 64) fail('backup_candidate_limit');
      const input = next(++at), approval = next(++at); result.candidates.push({ input, approval }); continue;
    }
    if (seen.has(flag)) fail('backup_duplicate_option'); seen.add(flag);
    if (flag === '--trusted-local') { result.trustedLocal = true; continue; }
    if (flag === '--resume') { result.resume = true; continue; }
    if (!Object.hasOwn(FIELDS, flag) && !Object.hasOwn(POLICY, flag) && !['--max-objects', '--max-blob-bytes', '--max-archive-bytes', '--max-replica-bytes', '--timeout-secs'].includes(flag)) fail('backup_unknown_option');
    const value = next(++at);
    if (Object.hasOwn(FIELDS, flag)) result[FIELDS[flag]] = value;
    else if (Object.hasOwn(POLICY, flag)) result.policy[POLICY[flag]] = value;
    else if (flag === '--max-objects') result.maximumObjects = Number(backupDecimal(value, BigInt(BACKUP_LIMITS.maximumObjects)));
    else if (flag === '--max-blob-bytes') result.maximumBlobBytes = Number(backupDecimal(value, BigInt(BACKUP_LIMITS.maximumBlobBytes)));
    else if (flag === '--timeout-secs') result.timeoutMs = Number(backupDecimal(value, 3600n)) * 1000;
    else if (flag === '--max-replica-bytes') result.maximumReplicaBytes = Number(backupDecimal(value, BigInt(BACKUP_LIMITS.maximumArchiveBytes * MAX_BACKUP_CANDIDATES * 2)));
    else result.maximumBytes = Number(backupDecimal(value, BigInt(BACKUP_LIMITS.maximumArchiveBytes)));
  }
  selectedRepositoryBackupOptions(result); // Complete validation before any I/O.
  return result;
}
export async function runSelectionCommand(args, output = process.stdout, signal = undefined) {
  let result = null;
  const text = args.length === 1 && args[0] === '--help' ? SELECTION_USAGE
    : JSON.stringify(result = await runSelectedRepositoryBackup({ ...selectionArguments(args), signal })) + '\n';
  try { await new Promise((resolve, reject) => output.write(text, error => error ? reject(error) : resolve())); }
  catch (error) { error.state = result?.state ?? (result ? 'selection_complete' : 'not_started'); error.completed_result = result; throw error; }
  return result;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const controller = new AbortController(), stop = () => controller.abort();
  const pipe = () => { controller.abort(); process.exitCode = 1; };
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  process.stdout.on('error', pipe); process.stderr.on('error', pipe);
  try { await runSelectionCommand(process.argv.slice(2), process.stdout, controller.signal); }
  catch (error) {
    process.exitCode = 1;
    process.stderr.write(JSON.stringify({ type: 'repository_backup_selection_error', code: error.code ?? 'backup_selection_failed',
      state: error.state ?? 'not_started', selected: error.selection?.selected ?? null,
      selected_head_generation: error.selected_head_generation ?? null,
      replica_attempts: error.replica_attempts ?? [], ...(error.lfs_replica_attempts ? { lfs_replica_attempts: error.lfs_replica_attempts } : {}),
      replica_bytes_read: error.replica_bytes_read ?? null,
      approval_record: error.approval_record ?? null, verification_scratch: error.verification_scratch ?? null,
      witness: error.witness ?? null, witness_lock_retained: error.witness_lock_retained ?? false,
      witness_cleanup_error: error.witness_cleanup_error ?? null, witness_publication_state: error.witness_publication_state ?? null,
      approval_scratch: error.approval_scratch ?? null, cleanup_error: error.cleanup_error ?? null,
      native_receipt: error.native_receipt ?? null,
      completed_result: error.completed_result ?? null }) + '\n');
  } finally { process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop); }
}
