// Explicit donor inputs and equality-only export receipts. Native fg owns
// archive verification, authenticated ancestry and current-source composition.
import { lstat, realpath } from 'node:fs/promises';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { backupDecimal } from './repository-backup-approval.mjs';
import { backupError, backupPath, exact, hashRepositoryBackup } from './repository-backup-io.mjs';

export const BACKUP_DONOR_OPTIONS = Object.freeze(['donorBackup', 'donorSha256', 'donorScratch',
  'donorVerificationInstance', 'donorMaxAncestryHops']);
const REQUIRED = BACKUP_DONOR_OPTIONS.slice(0, 4);
const FIELDS = ['sha256', 'head_id', 'head_generation', 'ancestry_hops', 'selected_objects_supplied',
  'payload_bytes_supplied', 'local_objects_supplied', 'source_objects_repaired'];
const integer = (v, minimum, maximum) => (typeof v === 'bigint' || Number.isSafeInteger(v))
  && BigInt(v) >= minimum && BigInt(v) <= maximum;
const overlaps = (a, b) => a === b || a.startsWith(b.endsWith(sep) ? b : b + sep)
  || b.startsWith(a.endsWith(sep) ? a : a + sep);
function fail(code) { throw backupError(code); }

// Snapshot every caller input before any await. No donor is inferred from a
// sibling checksum file, and a standalone ancestry option cannot enable one.
export function backupDonorOptions(raw) {
  if (!BACKUP_DONOR_OPTIONS.some(k => raw[k] !== undefined)) return undefined;
  if (REQUIRED.some(k => raw[k] === undefined)) fail('backup_donor_options_required');
  if (typeof raw.donorSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(raw.donorSha256)) fail('backup_invalid_donor_sha256');
  return Object.freeze({ donorBackup: resolve(backupPath(raw.donorBackup)), donorSha256: raw.donorSha256,
    donorScratch: resolve(backupPath(raw.donorScratch)),
    donorVerificationInstance: backupDecimal(raw.donorVerificationInstance, 9223372036854775807n),
    donorMaxAncestryHops: backupDecimal(raw.donorMaxAncestryHops ?? '4096', 65536n) });
}

/** Refuse namespace collisions and a wrong independent pin before export.
 * This is operator preflight only. Native fg repeats donor verification and
 * holds namespace custody through both archive publications. Inputs are never
 * modified and a retained scratch from an earlier attempt is never reused.
 */
export async function prepareBackupDonor(donor, sources, outputs, privateKey, live) {
  if (!donor) return undefined;
  live.check();
  const input = await lstat(donor.donorBackup, { bigint: true });
  if (!input.isFile()) fail('backup_donor_regular_file_required');
  const donorBackup = await realpath(donor.donorBackup);
  const parent = await realpath(dirname(donor.donorScratch));
  const owner = await lstat(parent, { bigint: true });
  if (!owner.isDirectory() || typeof process.getuid !== 'function'
    || owner.uid !== BigInt(process.getuid()) || (owner.mode & 0o077n)) fail('backup_private_parent_required');
  const donorScratch = join(parent, basename(donor.donorScratch));
  const paths = [donorBackup, donorScratch, ...outputs];
  if (paths.some((path, i) => sources.some(source => overlaps(path, source))
    || paths.slice(0, i).some(other => overlaps(path, other)))) fail('backup_donor_paths_must_be_separate');
  try { await lstat(donorScratch); fail('backup_existing_path'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  // Do not send a signing-key alias to the child or read its secret bytes as a
  // donor. A missing key remains diagnosed after independent verification.
  let key;
  try { key = await lstat(await realpath(privateKey), { bigint: true }); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (key && key.dev === input.dev && key.ino === input.ino) fail('backup_donor_paths_must_be_separate');
  live.check();
  const actual = await hashRepositoryBackup(donorBackup, live);
  if (key && actual.file_identity.device === String(key.dev)
    && actual.file_identity.inode === String(key.ino)) fail('backup_donor_paths_must_be_separate');
  if (actual.sha256 !== donor.donorSha256) fail('backup_donor_artifact_mismatch');
  live.check();
  return Object.freeze({ ...donor, donorBackup, donorScratch });
}

export function backupDonorArguments(donor) {
  return donor ? ['--donor-backup', donor.donorBackup, '--donor-sha256', donor.donorSha256,
    '--donor-scratch', donor.donorScratch, '--donor-verification-instance', donor.donorVerificationInstance,
    '--donor-max-ancestry-hops', donor.donorMaxAncestryHops] : [];
}

export function validateBackupDonorReceipt(value, expected, exported) {
  if (!exact(value, FIELDS) || value.sha256 !== expected.donorSha256
    || typeof value.head_id !== 'string' || !/^frankengit\/authority-head\/v1\/v1\.0\/alg:2\/[0-9a-f]{64}$/.test(value.head_id)
    || !integer(value.head_generation, 1n, BigInt(exported.head_generation))
    || !integer(value.ancestry_hops, 0n, BigInt(expected.donorMaxAncestryHops))
    || !integer(value.selected_objects_supplied, 0n, BigInt(exported.objects))
    || !integer(value.local_objects_supplied, 0n, BigInt(exported.objects))
    || !integer(value.payload_bytes_supplied, 0n, BigInt(exported.payload_bytes))
    || BigInt(value.selected_objects_supplied) + BigInt(value.local_objects_supplied) !== BigInt(exported.objects)
    || (BigInt(value.selected_objects_supplied) === 0n && BigInt(value.payload_bytes_supplied) !== 0n)
    || value.source_objects_repaired !== false) fail('backup_native_donor_receipt_mismatch');
  return Object.freeze({ ...value, ...Object.fromEntries(FIELDS.slice(2, 7).map(k => [k, String(value[k])])) });
}
