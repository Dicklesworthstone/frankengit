#!/usr/bin/env node
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BACKUP_LIMITS, backupError } from './lib/repository-backup-io.mjs';
import { backupDecimal } from './lib/repository-backup-approval.mjs';
import { MAX_REPAIR_REPLICAS, catalogRepositoryBackupPair, catalogRepositoryBackupLfsChunks, reconstructRepositoryBackupLfs } from './lib/repository-backup-chunks.mjs';

const usage = `Usage: node scripts/repair_repository_backup_lfs.mjs catalog --input COMPANION --output NEW_CATALOG [OPTIONS]
       node scripts/repair_repository_backup_lfs.mjs catalog-pair --input SOURCE --output NEW_SOURCE_CATALOG --lfs-input COMPANION --lfs-output NEW_LFS_CATALOG [OPTIONS]
       node scripts/repair_repository_backup_lfs.mjs reconstruct --catalog CATALOG --replica COMPANION_COPY ... --output NEW_COMPANION [OPTIONS]

All commands require --approval SOURCE_APPROVAL --trust-key PUBLIC_KEY,
--tenant-id HEX --repository-id HEX --incarnation-id HEX --object-format sha1|sha256
--minimum-head-generation N --expected-lfs-bytes N --expected-lfs-sha256 HEX.
catalog-pair scans both originals before publishing either catalog. Both scans share one read budget and deadline.
Supply the original independently retained companion size and digest. The approval signs the source archive.
Optional bounds are --max-archive-bytes N, --max-read-bytes N and --timeout-secs N.
Optional --checkpoint APPROVAL_SHA256 TRUSTED_KEY_ID pins the original approval and signing key.
Every output uses a new name in a private directory. Supply the reconstructed companion to native paired verification or restore.
`;
const fields = { '--lfs-input': 'lfsInput', '--lfs-output': 'lfsOutput', '--input': 'input', '--output': 'output', '--catalog': 'catalog', '--approval': 'approval',
  '--trust-key': 'trustKey', '--expected-lfs-bytes': 'expectedLfsBytes', '--expected-lfs-sha256': 'expectedLfsSha256' };
const policyFlags = { '--tenant-id': 'tenant_id', '--repository-id': 'repository_id', '--incarnation-id': 'incarnation_id',
  '--object-format': 'object_format', '--minimum-head-generation': 'minimum_head_generation' };

export async function runLfsChunkCommand(args, signal) {
  const [operation] = args;
  if (!['catalog', 'catalog-pair', 'reconstruct'].includes(operation) || args.length > 2 * MAX_REPAIR_REPLICAS + 32) throw backupError('backup_chunk_operation');
  const options = { policy: {}, signal }, seen = new Set();
  function value(i) {
    if (!args[i] || args[i].startsWith('--') || args[i].length > 4096) throw backupError('backup_invalid_option');
    return args[i];
  }
  for (let i = 1; i < args.length; i++) {
    const flag = args[i];
    if (flag !== '--replica' && seen.has(flag)) throw backupError('backup_duplicate_option');
    seen.add(flag);
    const arg = value(++i);
    if (Object.hasOwn(fields, flag)) options[fields[flag]] = arg;
    else if (Object.hasOwn(policyFlags, flag)) options.policy[policyFlags[flag]] = arg;
    else if (flag === '--checkpoint') options.checkpoint = { approval_sha256: arg, trusted_key_id: value(++i) };
    else if (flag === '--replica') (options.replicas ??= []).push(arg);
    else if (flag === '--max-archive-bytes') options.maximumBytes = Number(backupDecimal(arg, BigInt(BACKUP_LIMITS.maximumArchiveBytes)));
    else if (flag === '--max-read-bytes') options.maximumReadBytes = Number(backupDecimal(arg, BigInt((MAX_REPAIR_REPLICAS + 1) * BACKUP_LIMITS.maximumArchiveBytes)));
    else if (flag === '--timeout-secs') options.timeoutMs = 1000 * Number(backupDecimal(arg, 3600n));
    else throw backupError('backup_unknown_option');
  }
  if (operation === 'catalog-pair') return catalogRepositoryBackupPair(options);
  return operation === 'catalog' ? catalogRepositoryBackupLfsChunks(options) : reconstructRepositoryBackupLfs(options);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const controller = new AbortController(), stop = () => controller.abort();
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  process.stdout.on('error', () => { stop(); process.exitCode = 1; });
  process.stderr.on('error', () => { stop(); process.exitCode = 1; });
  try {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--help') process.stdout.write(usage);
    else {
      const receipt = await runLfsChunkCommand(args, controller.signal);
      process.stdout.write(JSON.stringify(receipt) + '\n');
    }
  } catch (error) {
    process.exitCode = 1;
    process.stderr.write(JSON.stringify({ type: 'repository_backup_lfs_chunk_error', code: error.code ?? 'backup_chunk_failed',
      publication_state: error.publication_state ?? null, chunk_index: error.chunk_index ?? null, replicas: error.replicas ?? null,
      retained_staging: error.staging_path ?? null, cleanup_error: error.cleanup_error ?? null, completed_result: error.completed_result ?? null, source_catalog: error.source_catalog ?? null }) + '\n');
  } finally { process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop); }
}
