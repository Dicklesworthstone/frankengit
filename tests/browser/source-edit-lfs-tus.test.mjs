import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { uploadLfsPointer, LFS_TUS_CHUNK_BYTES, MAX_LFS_UPLOAD_BYTES } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-lfs.mjs';
import { parseLfsPointer } from '../../crates/fgit-node/src/smart_http/server/browser/source-lfs.mjs';
import { crypto, token, media, href, sha256, jsonReply, tusReply, tusPeer, deferred } from './source-edit-lfs-tus-fixtures.mjs';

function run(peer, options = {}) {
  return uploadLfsPointer({ href, token, file: new Blob([peer.payload]), transfer: 'tus', signal: AbortSignal.timeout(10_000),
    cryptoImpl: crypto, fetchImpl: peer.fetchImpl, checkpoint() {}, checkPointer() {}, ...options });
}
const methods = peer => peer.calls.map(c => c.kind);
const reaches = (pending, entered) => Promise.race([entered.promise, pending.then(() => { throw Error('Upload ended before the expected pause'); })]);
const changedHeaders = (response, change) => {
  const headers = new Headers(response.headers); change(headers);
  return new Response(null, { status: response.status, headers });
};

test('resumable authoring sends bounded exact chunks from a fresh unaligned durable offset', async () => {
  const payload = new Uint8Array(2 * LFS_TUS_CHUNK_BYTES + 59);
  for (let i = 0; i < payload.length; i++) payload[i] = i % 251;
  const peer = tusPeer(payload, { prefix: 31 }), progress = [];
  let pointerChecked = false;
  const pointer = await run(peer, { checkPointer(bytes) { pointerChecked = true; assert.equal(parseLfsPointer(bytes).oid, peer.oid); },
    onProgress(value) { assert(Object.isFrozen(value)); progress.push(value); } });
  assert(pointerChecked); assert.deepEqual(parseLfsPointer(pointer), { oid: peer.oid, size: String(peer.size) });
  assert.deepEqual(methods(peer), ['batch', 'head', 'patch', 'patch', 'patch', 'verify']);
  const chunks = peer.calls.filter(c => c.kind === 'patch');
  assert.deepEqual(chunks.map(c => c.body.length), [LFS_TUS_CHUNK_BYTES, LFS_TUS_CHUNK_BYTES, 28]);
  assert.deepEqual(chunks.map(c => Number(c.init.headers['Upload-Offset'])), [31, 31 + LFS_TUS_CHUNK_BYTES, 31 + 2 * LFS_TUS_CHUNK_BYTES]);
  assert.deepEqual(peer.state.stored, Buffer.from(payload));
  assert.deepEqual(progress.filter(p => p.phase === 'uploading').map(p => p.offset), [31, 31 + LFS_TUS_CHUNK_BYTES, 31 + 2 * LFS_TUS_CHUNK_BYTES, payload.length]);
  assert.equal(progress.at(-1).phase, 'complete'); assert.equal(progress.at(-1).resumedBytes, 31);
  assert(!JSON.stringify(progress).includes(token));
});

for (const empty of [false, true]) test(`${empty ? 'empty' : 'already stored'} payload still needs explicit final verification`, async () => {
  const peer = tusPeer(empty ? new Uint8Array() : new Uint8Array([0, 255]), { complete: !empty });
  const progress = []; const pointer = await run(peer, { onProgress: p => progress.push(p) });
  assert.deepEqual(methods(peer), ['batch', 'verify']);
  assert.deepEqual(parseLfsPointer(pointer), { oid: peer.oid, size: String(peer.size) });
  assert.equal(progress.at(-1).resumedBytes, peer.size);
});

// This real TCP peer independently retains received bytes across a stopped and
// restarted HTTP server. It is a protocol fixture, not the native Rust service.
async function listenPeer(state, port = 0) {
  const server = createServer(async (req, res) => {
    state.calls.push([req.method, req.url, req.headers.authorization]);
    const reply = (status, body, headers = {}) => {
      res.writeHead(status, { 'Cache-Control': 'no-store', ...headers }); res.end(body);
    };
    const objectPath = `/repo.git/info/lfs/objects/${state.oid}/${state.payload.length}`;
    try {
      assert([token, 'd'.repeat(64)].includes(req.headers.authorization?.slice(7)));
      if (req.url.endsWith('/objects/batch')) {
        const chunks = []; for await (const chunk of req) chunks.push(chunk);
        assert.deepEqual(JSON.parse(Buffer.concat(chunks)), { operation: 'upload', transfers: ['tus'], hash_algo: 'sha256',
          objects: [{ oid: state.oid, size: state.payload.length }] });
        const object = `http://127.0.0.1:${server.address().port}${objectPath}`;
        const body = JSON.stringify({ transfer: 'tus', hash_algo: 'sha256', objects: [{ oid: state.oid, size: state.payload.length,
          ...(state.complete ? {} : { actions: { upload: { href: object + '/tus' }, verify: { href: object + '/verify' } } }) }] });
        return reply(200, body, { 'Content-Type': media, 'Content-Length': Buffer.byteLength(body) });
      }
      if (req.url === objectPath + '/verify') {
        const chunks = []; for await (const chunk of req) chunks.push(chunk);
        assert.deepEqual(JSON.parse(Buffer.concat(chunks)), { oid: state.oid, size: state.payload.length });
        assert(state.complete); assert.equal(sha256(state.stored), state.oid);
        if (state.dropVerify) { state.dropVerify = false; res.destroy(); return; }
        return reply(200, '{}', { 'Content-Type': media, 'Content-Length': '2' });
      }
      assert.equal(req.url, objectPath + '/tus'); assert.equal(req.headers['tus-resumable'], '1.0.0');
      if (req.method === 'PATCH') {
        assert.equal(req.headers['content-type'], 'application/offset+octet-stream');
        assert.equal(req.headers['upload-offset'], String(state.stored.length));
        const start = state.stored.length; let count = 0;
        for await (const chunk of req) {
          const retained = state.dropPatch ? chunk.subarray(0, Math.min(12345, chunk.length)) : chunk;
          assert.deepEqual(retained, state.payload.subarray(state.stored.length, state.stored.length + retained.length));
          state.stored = Buffer.concat([state.stored, retained]); count += retained.length;
          if (state.dropPatch) { state.dropPatch = false; req.destroy(); return; }
        }
        state.ranges.push([start, count]);
        if (state.stored.length === state.payload.length) { assert.equal(sha256(state.stored), state.oid); state.complete = true; }
      } else assert.equal(req.method, 'HEAD');
      reply(req.method === 'HEAD' ? 200 : 204, undefined, { 'Tus-Resumable': '1.0.0', 'Tus-Version': '1.0.0',
        'Upload-Offset': String(state.stored.length), ...(req.method === 'HEAD' ? { 'Upload-Length': String(state.payload.length) } : {}) });
    } catch (error) { state.error = error; res.destroy(); }
  });
  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve));
  return { port: server.address().port, href: `http://127.0.0.1:${server.address().port}/repo.git/ui/source/`,
    close: () => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }) };
}
test('real HTTP interrupted PATCH resumes after peer restart, rotated token, reselected file and lost verify reply', async t => {
  const payload = Buffer.alloc(2 * LFS_TUS_CHUNK_BYTES + 37, 0x9a);
  const state = { payload, oid: sha256(payload), stored: Buffer.alloc(0), complete: false, dropPatch: true, calls: [], ranges: [] };
  let server = await listenPeer(state); t.after(() => server.close());
  let reads = 0;
  const file = () => ({ size: payload.length, async arrayBuffer() { reads++; return Uint8Array.from(payload).buffer; } });
  const options = () => ({ href: server.href, file: file(), fetchImpl: globalThis.fetch });
  await assert.rejects(run({ payload }, options()));
  assert.equal(state.error, undefined); assert.equal(state.calls.length, 3);
  const retained = state.stored.length; assert(retained > 0 && retained < LFS_TUS_CHUNK_BYTES);
  const port = server.port; await server.close(); server = await listenPeer(state, port);
  state.dropVerify = true; const beforeRetry = state.calls.length;
  await assert.rejects(run({ payload }, { ...options(), token: 'd'.repeat(64) }));
  assert.equal(state.error, undefined); assert(state.complete); assert.deepEqual(state.stored, payload);
  assert.deepEqual(state.calls.slice(beforeRetry).map(c => c[0]), ['POST', 'HEAD', 'PATCH', 'PATCH', 'POST']);
  assert.equal(state.ranges[0][0], retained); assert(state.ranges.every(([, length]) => length <= LFS_TUS_CHUNK_BYTES));
  const beforeVerify = state.calls.length;
  const pointer = await run({ payload }, { ...options(), token: 'd'.repeat(64) });
  assert.deepEqual(state.calls.slice(beforeVerify).map(c => c[0]), ['POST', 'POST']); assert.equal(reads, 3);
  assert.deepEqual(parseLfsPointer(pointer), { oid: state.oid, size: String(payload.length) });
});

const badNegotiations = [
  ['different transfer', v => { v.transfer = 'basic'; }], ['different hash', v => { v.hash_algo = 'sha1'; }],
  ['no object', v => { v.objects = []; }], ['extra object', v => { v.objects.push(v.objects[0]); }],
  ['different OID', v => { v.objects[0].oid = '0'.repeat(64); }], ['different size', v => { v.objects[0].size++; }],
  ['numeric size string', v => { v.objects[0].size = String(v.objects[0].size); }], ['extra root authority', v => { v.authenticated = true; }],
  ['extra object field', v => { v.objects[0].authenticated = true; }], ['missing verify action', v => { delete v.objects[0].actions.verify; }],
  ['download action', v => { v.objects[0].actions.download = v.objects[0].actions.upload; }],
  ['injected action headers', v => { v.objects[0].actions.upload.header = { Authorization: 'Bearer other' }; }],
  ['cross origin', v => { v.objects[0].actions.upload.href = v.objects[0].actions.upload.href.replace('127.0.0.1', 'attacker.example'); }],
  ['cross repository', v => { v.objects[0].actions.upload.href = v.objects[0].actions.upload.href.replace('/repo.git/', '/other.git/'); }],
  ['wrong verify object', v => { v.objects[0].actions.verify.href = v.objects[0].actions.verify.href.replace('/objects/', '/objects/extra/'); }],
  ['query credential', v => { v.objects[0].actions.upload.href += '?token=secret'; }],
  ['fragment', v => { v.objects[0].actions.upload.href += '#ignored'; }],
  ['normalized path', v => { v.objects[0].actions.upload.href = v.objects[0].actions.upload.href.replace('/repo.git/', '/x/../repo.git/'); }],
  ['expiring action', v => { v.objects[0].actions.upload.expires_in = 999; }],
  ['unknown error shape', v => { delete v.objects[0].actions; v.objects[0].error = { code: '429', message: 'quota' }; }],
];
for (const [name, alter] of badNegotiations) test(`negotiation refuses ${name} before any upload action`, async () => {
  const peer = tusPeer(); peer.hooks.response = (response, call) => {
    if (call.kind !== 'batch') return response;
    const value = peer.negotiation(); alter(value); return jsonReply(value);
  };
  await assert.rejects(run(peer)); assert.deepEqual(methods(peer), ['batch']); assert.equal(peer.state.stored.length, 0);
});

for (const kind of ['head', 'patch']) for (const [name, alter] of [
  ['missing offset', h => h.delete('Upload-Offset')], ['negative offset', h => h.set('Upload-Offset', '-1')],
  ['leading zero offset', h => h.set('Upload-Offset', '00')], ['combined duplicate offset', h => h.set('Upload-Offset', '0, 0')],
  ['oversized offset', h => h.set('Upload-Offset', '67108865')], ['fractional offset', h => h.set('Upload-Offset', '0.0')],
  ['changed version', h => h.set('Tus-Resumable', '2.0.0')], ['absent version list', h => h.delete('Tus-Version')],
  ['cached acknowledgement', h => h.delete('Cache-Control')], ['nonempty acknowledgement', h => h.set('Content-Length', '1')],
]) test(`${kind} refuses ${name} without follow-up or a pointer`, async () => {
  const peer = tusPeer(); peer.hooks.response = (response, call) => call.kind === kind ? changedHeaders(response, alter) : response;
  await assert.rejects(run(peer)); assert.equal(peer.calls.at(-1).kind, kind);
  assert(!methods(peer).includes('verify'));
});
for (const [kind, offset, length] of [['head', '0', '3'], ['head', '0', null], ['patch', '3', null], ['patch', '0', null], ['patch', '4', '3']]) {
  test(`${kind} binds exact selected length and acknowledged range (${offset}/${length})`, async () => {
    const peer = tusPeer(); peer.hooks.response = (response, call) => call.kind !== kind ? response : changedHeaders(response, h => {
      h.set('Upload-Offset', offset); if (length === null) h.delete('Upload-Length'); else h.set('Upload-Length', length);
    });
    await assert.rejects(run(peer)); assert.equal(peer.calls.at(-1).kind, kind);
  });
}

test('quota refusal, wrong media, oversized or invalid UTF-8 Batch bodies fail without leaking server messages', async () => {
  const peers = [
    () => jsonReply({ transfer: 'tus', hash_algo: 'sha256', objects: [{ oid: sha256(Buffer.from([0, 255, 13, 10])), size: 4,
      error: { code: 429, message: 'untrusted secret text' } }] }),
    () => new Response('{}', { headers: { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' } }),
    () => jsonReply(' '.repeat(4097)),
    () => new Response(new Uint8Array([255]), { headers: { 'Content-Type': media, 'Cache-Control': 'no-store' } }),
  ];
  for (const response of peers) {
    const peer = tusPeer(); peer.hooks.response = response;
    await assert.rejects(run(peer), error => !error.message.includes('untrusted secret text'));
    assert.equal(peer.calls.length, 1);
  }
});

test('lost PATCH acknowledgement never retries speculatively; another explicit call hashes and HEADs again', async () => {
  const peer = tusPeer(new Uint8Array(LFS_TUS_CHUNK_BYTES + 9)); let reads = 0;
  const file = { size: peer.size, async arrayBuffer() { reads++; return Uint8Array.from(peer.payload).buffer; } };
  peer.hooks.afterStore = () => { throw Error('lost acknowledgement'); };
  await assert.rejects(run(peer, { file }), /lost acknowledgement/);
  assert.deepEqual(methods(peer), ['batch', 'head', 'patch']); assert.equal(peer.state.stored.length, LFS_TUS_CHUNK_BYTES);
  delete peer.hooks.afterStore; const before = peer.calls.length;
  await run(peer, { file }); assert.equal(reads, 2);
  assert.deepEqual(methods(peer).slice(before), ['batch', 'head', 'patch', 'verify']);
  assert.equal(peer.calls[before + 2].init.headers['Upload-Offset'], String(LFS_TUS_CHUNK_BYTES));
});

test('cancellation after a durable chunk retains its bytes and stops before another request', async () => {
  const peer = tusPeer(new Uint8Array(LFS_TUS_CHUNK_BYTES + 9)), controller = new AbortController(), seen = [];
  await assert.rejects(run(peer, { signal: controller.signal, onProgress(value) {
    seen.push(value.phase); if (value.phase === 'uploading' && value.offset > 0) controller.abort();
  } }));
  assert.deepEqual(methods(peer), ['batch', 'head', 'patch']); assert.equal(peer.state.stored.length, LFS_TUS_CHUNK_BYTES);
  assert(!seen.includes('complete')); await run(peer); assert(peer.state.complete);
});

test('cancellation drains selected-file reads and refuses all later network work', async () => {
  const peer = tusPeer(), controller = new AbortController(), gate = deferred(), entered = deferred();
  const pending = run(peer, { signal: controller.signal, file: { size: peer.size, arrayBuffer() { entered.resolve(); return gate.promise; } } });
  await reaches(pending, entered); controller.abort(); gate.resolve(Uint8Array.from(peer.payload).buffer);
  await assert.rejects(pending); assert.equal(peer.calls.length, 0);
});

for (const kind of ['batch', 'head', 'patch', 'verify']) test(`late ${kind} response after cancellation cannot return a pointer`, async () => {
  const peer = tusPeer(), controller = new AbortController(), gate = deferred(), entered = deferred();
  peer.hooks.response = async (response, call) => { if (call.kind === kind) { entered.resolve(); await gate.promise; } return response; };
  const pending = run(peer, { signal: controller.signal }); await reaches(pending, entered); controller.abort(); gate.resolve();
  await assert.rejects(pending); assert.equal(peer.calls.at(-1).kind, kind);
});

test('source changes, exhausted pointer budget and invalid profiles refuse before upload or further chunks', async () => {
  const peer = tusPeer(new Uint8Array(LFS_TUS_CHUNK_BYTES + 1)); let current = true;
  peer.hooks.afterStore = () => { current = false; };
  await assert.rejects(run(peer, { checkpoint() { if (!current) throw Error('source moved'); } }), /source moved/);
  assert.deepEqual(methods(peer), ['batch', 'head', 'patch']);
  for (const options of [{ checkPointer() { throw Error('draft full'); } }, { transfer: 'guess' }, { onProgress: 'not callable' },
    { file: { size: MAX_LFS_UPLOAD_BYTES + 1, arrayBuffer() { throw Error('must not read'); } } }]) {
    const p = tusPeer(); await assert.rejects(run(p, options)); assert.equal(p.calls.length, 0);
  }
});

test('file identity comes from bytes on every attempt, including a changed file with the same name', async () => {
  const a = tusPeer(new Uint8Array([1, 2, 3])), b = tusPeer(new Uint8Array([1, 2, 4]));
  const file = payload => ({ name: 'same.bin', size: 3, arrayBuffer: async () => Uint8Array.from(payload).buffer });
  await run(a, { file: file(a.payload) }); await run(b, { file: file(b.payload) });
  assert.notEqual(a.oid, b.oid); assert.notEqual(a.calls[0].init.body, b.calls[0].init.body);
  assert.deepEqual(methods(b), ['batch', 'head', 'patch', 'verify']);
});

test('forged nonempty Tus bodies and incomplete verification never count as custody', async () => {
  for (const kind of ['head', 'patch', 'verify']) {
    const peer = tusPeer(); peer.hooks.response = (response, call) => {
      if (call.kind !== kind) return response;
      if (kind === 'verify') return jsonReply('{');
      return { ...response, status: response.status, url: '', redirected: false, headers: response.headers,
        body: new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array([1])); controller.close(); } }) };
    };
    await assert.rejects(run(peer)); assert.equal(peer.calls.at(-1).kind, kind);
  }
});
