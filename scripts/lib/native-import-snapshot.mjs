// Durable file-backed bundle custody. Hashes are measured on the bytes copied
// and independently on the private file reopened for publication or retry.
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { importError } from './native-import-process.mjs';

const CHUNK = 65536;
export const sameImportFile = (a, b) => ['dev', 'ino', 'size', 'mode', 'uid', 'nlink', 'mtimeNs', 'ctimeNs']
  .every(key => a[key] === b[key]);

function matchArtifact(actual, expected) {
  if (actual.bytes !== expected.bytes || actual.sha256 !== expected.sha256) throw importError('native_import_snapshot_mismatch');
}

export async function measurePrivateSnapshot(path, expected, live, original = null) {
  live.check();
  const named = await lstat(path, { bigint: true });
  if (!named.isFile() || named.uid !== BigInt(process.getuid()) || (named.mode & 0o777n) !== 0o600n || named.nlink !== 1n) {
    throw importError('unsafe_native_import_file');
  }
  if (named.size !== BigInt(expected.bytes)) throw importError('native_import_snapshot_mismatch');
  if (original !== null && !sameImportFile(named, original)) throw importError('native_import_snapshot_changed');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat({ bigint: true });
    if (!sameImportFile(named, before)) throw importError('native_import_snapshot_changed');
    const digest = createHash('sha256'), buffer = Buffer.alloc(CHUNK);
    let offset = 0;
    while (offset < expected.bytes) {
      live.check();
      const { bytesRead } = await file.read(buffer, 0, Math.min(CHUNK, expected.bytes - offset), offset);
      if (!bytesRead) throw importError('native_import_snapshot_changed');
      digest.update(buffer.subarray(0, bytesRead)); offset += bytesRead;
    }
    if ((await file.read(buffer, 0, 1, offset)).bytesRead) throw importError('native_import_snapshot_changed');
    const stat = await file.stat({ bigint: true }), current = await lstat(path, { bigint: true });
    live.check();
    if (!sameImportFile(before, stat) || !sameImportFile(stat, current)) throw importError('native_import_snapshot_changed');
    const artifact = { bytes: offset, sha256: digest.digest('hex') };
    matchArtifact(artifact, expected);
    return { artifact, stat };
  } finally { await file.close(); }
}

export async function persistVerifiedSnapshot(path, snapshot, live) {
  live.check();
  const file = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  let writtenStat;
  const expected = { bytes: snapshot.size, sha256: snapshot.report.artifact_sha256 };
  try {
    await file.chmod(0o600);
    const digest = createHash('sha256');
    let offset = 0;
    while (offset < snapshot.size) {
      live.check();
      const length = Math.min(CHUNK, snapshot.size - offset), chunk = await snapshot.read(offset, length);
      if (chunk.length !== length) throw importError('native_import_snapshot_changed');
      digest.update(chunk);
      let written = 0;
      while (written < length) {
        live.check();
        const { bytesWritten } = await file.write(chunk, written, length - written, offset + written);
        if (!bytesWritten) throw importError('native_import_short_write');
        written += bytesWritten;
      }
      offset += length;
    }
    matchArtifact({ bytes: offset, sha256: digest.digest('hex') }, expected);
    await file.sync(); live.check();
    writtenStat = await file.stat({ bigint: true });
  } finally { await file.close(); }
  return await measurePrivateSnapshot(path, expected, live, writtenStat);
}
