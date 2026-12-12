import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { createServer } from 'node:http';
import { listenForFetch } from '../fetch-peer.mjs';
import { uploadLfsPointer, MAX_LFS_UPLOAD_BYTES } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-lfs.mjs';
import { parseLfsPointer } from '../../crates/fgit-node/src/smart_http/server/browser/source-lfs.mjs';

const token = 'c'.repeat(64), media = 'application/vnd.git-lfs+json';
const href = 'https://forge.example/org/repo.git/ui/source/';
function upload(overrides = {}) {
  return uploadLfsPointer({ href, token, file: new Blob(['payload']), signal: AbortSignal.timeout(5000),
    checkpoint() {}, checkPointer() {}, cryptoImpl: webcrypto, ...overrides });
}
function ok(body) {
  return new Response(body, { headers: { 'Content-Type': media, 'Content-Length': String(body.length), 'Cache-Control': 'no-store' } });
}

test('native basic upload and verification use the same byte identity over HTTP, including empty payloads', async t => {
  const calls = [], objects = new Map();
  const server = createServer(async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks), route = req.url.split('/');
    const oid = route[6], size = Number(route[7]);
    calls.push([req.method, req.url, req.headers.authorization]);
    let status = 400, result = '';
    if (req.method === 'PUT' && body.length === size && createHash('sha256').update(body).digest('hex') === oid) {
      objects.set(oid, body); status = 200;
    } else if (req.method === 'POST' && route[8] === 'verify' && objects.get(oid)?.length === size &&
        body.toString() === JSON.stringify({ oid, size })) { status = 200; result = '{}'; }
    res.writeHead(status, { 'Content-Type': media, 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(result) }); res.end(result);
  });
  await listenForFetch(server);
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  for (const payload of [Buffer.alloc(0), Buffer.from([0,255,13,10,0])]) {
    const oid = createHash('sha256').update(payload).digest('hex');
    const pointer = await upload({ href: `http://127.0.0.1:${server.address().port}/org/repo.git/ui/source/`, file: new Blob([payload]) });
    assert.deepEqual(parseLfsPointer(pointer), { oid, size: String(payload.length) });
    assert.deepEqual(objects.get(oid), payload);
    const path = `/org/repo.git/info/lfs/objects/${oid}/${payload.length}`;
    assert.deepEqual(calls.splice(0), [['PUT', path, 'Bearer ' + token], ['POST', path + '/verify', 'Bearer ' + token]]);
  }
});

test('route, token, file and draft checks refuse before any upload', async () => {
  let sends = 0, reads = 0;
  const file = { size: 2, arrayBuffer() { reads++; return new ArrayBuffer(2); } };
  const fetchImpl = () => { sends++; throw Error('unexpected request'); };
  for (const url of [href + '?query', href + '#anchor', href.replace('https:', 'http:'),
    href.replace('/org/', '/other/../org/'), href.replace('/repo.git/', '/%72epo.git/'), href.replace('forge.', 'user@forge.')]) {
    await assert.rejects(upload({ href: url, file, fetchImpl }));
  }
  for (const credential of ['', token + '\n', token.toUpperCase()]) await assert.rejects(upload({ token: credential, file, fetchImpl }));
  await assert.rejects(upload({ file: { ...file, size: MAX_LFS_UPLOAD_BYTES + 1 }, fetchImpl }));
  assert.equal(reads, 0);
  await assert.rejects(upload({ file, fetchImpl, checkPointer() { throw Error('full draft'); } }), /full draft/);
  assert.equal(reads, 1); assert.equal(sends, 0);
});

test('an uncertain or rejected store/verification never releases a pointer or retries', async () => {
  for (const [stage, reply] of [
    [0, () => { throw Error('lost response'); }], [0, () => new Response('', { status: 403 })],
    [0, () => ok('extra')], [1, () => new Response('{}', { headers: { 'Content-Type': 'text/html' } })],
    [1, () => ok('x')], [1, () => { const r = ok('{}'); Object.defineProperty(r, 'redirected', { value: true }); return r; }],
  ]) {
    let count = 0; await assert.rejects(upload({ fetchImpl: async () => count++ === stage ? reply() : ok('') }));
    assert.equal(count, stage + 1);
  }
  const controller = new AbortController(); let sends = 0;
  await assert.rejects(upload({ signal: controller.signal, fetchImpl: async () => { sends++; controller.abort(); return ok(''); } }));
  assert.equal(sends, 1);
});
