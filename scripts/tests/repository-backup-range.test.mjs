import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { BACKUP_CHUNK_BYTES, catalogRepositoryBackupChunks, reconstructRepositoryBackup } from '../lib/repository-backup-chunks.mjs';
import { tlsFixture, NOW, DATA } from './backup-download-fixture.mjs';

async function fixture(t, bytes) {
  const f = await tlsFixture(t);
  await f.sign(bytes);
  const base = { approval: f.approval, trustKey: f.trustKey, policy: f.options.policy, now: NOW, maximumBytes: bytes.length };
  const catalog = join(f.root, 'catalog'), output = join(f.destination, 'recovered');
  await catalogRepositoryBackupChunks({ ...base, input: f.local, output: catalog });
  return { f, catalog, output, options: { ...base, catalog, output, caFile: f.caFile,
    sources: [f.url, f.url.replace('/backup', '/other')] } };
}

// A static file server reports its own representation size and clips a request
// past EOF. The operator must assemble only complete cataloged ranges.
for (const tail of [0, 29]) test(`truncated HTTPS donor with ${tail} trailing bytes combines with a damaged full donor`, async t => {
  const chunk = BACKUP_CHUNK_BYTES, original = Buffer.alloc(chunk + 131, 0x5a);
  original.fill(0x39, chunk);
  const { f, options, output } = await fixture(t, original);
  const damaged = Buffer.from(original); damaged[0] ^= 0xff;
  const requests = [];
  f.setHandler((req, res) => {
    const [, left, right] = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range);
    const start = Number(left), first = req.url.startsWith('/backup');
    const stored = first ? original.subarray(0, chunk + tail) : damaged;
    requests.push([first, start, Number(right)]);
    if (start >= stored.length) {
      res.writeHead(416, { 'content-range': `bytes */${stored.length}` }).end();
      return;
    }
    const end = Math.min(Number(right), stored.length - 1);
    res.writeHead(206, { 'content-range': `bytes ${start}-${end}/${stored.length}`, 'content-length': end - start + 1 });
    res.end(stored.subarray(start, end + 1));
  });
  const result = await reconstructRepositoryBackup({ ...options, maximumReadBytes: 2 * original.length });
  assert.deepEqual(requests, [[true, 0, chunk - 1], [true, chunk, original.length - 1], [false, chunk, original.length - 1]]);
  assert.deepEqual(await readFile(output), original);
  assert.equal(result.streaming.network_payload_bytes_read, String(original.length));
  assert.equal(result.streaming.payload_bytes_read, String(2 * original.length));
  assert.equal(result.streaming.range_requests, 3);
  assert.deepEqual(result.replicas.map(({ chunks_used, chunks_rejected }) => [chunks_used, chunks_rejected]), [[1, 1], [1, 0]]);
  assert.equal(result.replicas[0].last_rejection, tail ? 'backup_download_range_truncated' : 'backup_download_http_status');
  assert(!JSON.stringify(result).includes('capability-do-not-log'));
});

const end = DATA.length - 1;
for (const [label, contentRange, extraHeaders, expectedCode] of [
  ['wrong starting byte', `bytes 1-${end}/${DATA.length}`, {}, 'backup_download_invalid_range'],
  ['larger total', `bytes 0-${end}/${DATA.length + 1}`, {}, 'backup_download_invalid_range'],
  ['partial interval before EOF', `bytes 0-17/${DATA.length}`, {}, 'backup_download_invalid_range'],
  ['end outside representation', `bytes 0-${end}/${end}`, {}, 'backup_download_invalid_range'],
  ['ambiguous range field', [`bytes 0-${end}/${DATA.length}`, `bytes 0-${end}/${DATA.length}`], {}, 'backup_download_invalid_range'],
  ['multipart', `bytes 0-${end}/${DATA.length}`, { 'content-type': 'multipart/byteranges; boundary=abc' }, 'backup_download_invalid_range'],
  ['chunked without length', `bytes 0-${end}/${DATA.length}`, { 'transfer-encoding': 'chunked' }, 'backup_download_range_length'],
]) test(`rejects ${label} before consuming bytes or opening another mirror`, async t => {
  const { f, options } = await fixture(t, DATA);
  f.setHandler((_, res) => {
    const headers = { 'content-range': contentRange, ...extraHeaders };
    if (!headers['transfer-encoding']) headers['content-length'] = DATA.length;
    res.writeHead(206, headers).end(DATA);
  });
  await assert.rejects(reconstructRepositoryBackup(options), error => {
    assert.equal(error.code, expectedCode);
    assert.equal(error.streaming.network_payload_bytes_read, '0');
    assert.equal(error.streaming.range_requests, 1);
    assert(!JSON.stringify(error).includes('capability-do-not-log'));
    return true;
  });
  assert.equal(f.requests.length, 1);
  assert.deepEqual(await readdir(f.destination), []);
});
