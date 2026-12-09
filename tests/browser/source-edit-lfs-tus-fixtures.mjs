// A strict in-memory peer for the existing native wire grammar. This fixture
// exercises the real browser transport; it is not a Rust server or browser.
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
export const crypto = webcrypto, token = 'c'.repeat(64), media = 'application/vnd.git-lfs+json';
export const href = 'http://127.0.0.1:9418/repo.git/ui/source/';
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
export function jsonReply(value, status = 200) {
  const body = typeof value === 'string' ? value : JSON.stringify(value);
  return new Response(body, { status, headers: { 'Content-Type': media, 'Cache-Control': 'no-store', 'Content-Length': String(Buffer.byteLength(body)) } });
}
export function tusReply(offset, size, method) {
  return new Response(null, { status: method === 'HEAD' ? 200 : 204, headers: {
    'Tus-Resumable': '1.0.0', 'Tus-Version': '1.0.0', 'Cache-Control': 'no-store', 'Upload-Offset': String(offset),
    ...(method === 'HEAD' ? { 'Upload-Length': String(size) } : {}) } });
}
export function tusPeer(bytes = new Uint8Array([0, 255, 13, 10]), { prefix = 0, complete = false, page = href } = {}) {
  const payload = Buffer.from(bytes), oid = sha256(payload), size = payload.length;
  const base = page.slice(0, -'/ui/source/'.length) + '/info/lfs', object = `${base}/objects/${oid}/${size}`;
  const state = { stored: Buffer.from(payload.subarray(0, prefix)), complete }, calls = [], hooks = {};
  if (complete) state.stored = Buffer.from(payload);
  const negotiation = () => ({ transfer: 'tus', hash_algo: 'sha256', objects: [{ oid, size,
    ...(state.complete ? {} : { actions: { upload: { href: object + '/tus' }, verify: { href: object + '/verify' } } }) }] });
  async function fetchImpl(url, init) {
    const kind = url === base + '/objects/batch' ? 'batch' : url === object + '/verify' ? 'verify' : init.method.toLowerCase();
    const call = { url, init, kind, body: typeof init.body === 'string' ? init.body : init.body ? Buffer.from(init.body) : null };
    calls.push(call);
    assert.equal(init.mode, 'same-origin'); assert.equal(init.credentials, 'omit'); assert.equal(init.redirect, 'error');
    assert.equal(init.cache, 'no-store'); assert.equal(init.referrerPolicy, 'no-referrer');
    assert.match(init.headers.Authorization, /^Bearer [0-9a-f]{64}$/);
    await hooks.before?.(call);
    let response;
    if (kind === 'batch') {
      assert.equal(init.method, 'POST'); assert.equal(init.headers['Content-Type'], media);
      assert.deepEqual(JSON.parse(init.body), { operation: 'upload', transfers: ['tus'], hash_algo: 'sha256', objects: [{ oid, size }] });
      if (size === 0) state.complete = true;
      response = jsonReply(negotiation());
    } else if (kind === 'verify') {
      assert.equal(url, object + '/verify'); assert.equal(init.method, 'POST');
      assert.deepEqual(JSON.parse(init.body), { oid, size });
      assert(state.complete); assert.equal(sha256(state.stored), oid); response = jsonReply('{}');
    } else {
      assert.equal(url, object + '/tus'); assert.equal(init.headers['Tus-Resumable'], '1.0.0');
      if (kind === 'patch') {
        assert.equal(init.headers['Content-Type'], 'application/offset+octet-stream');
        const offset = Number(init.headers['Upload-Offset']); assert.equal(offset, state.stored.length);
        assert(call.body.length > 0); assert.deepEqual(call.body, payload.subarray(offset, offset + call.body.length));
        state.stored = Buffer.concat([state.stored, call.body]);
        if (state.stored.length === size) { assert.equal(sha256(state.stored), oid); state.complete = true; }
        await hooks.afterStore?.(call);
      } else assert.equal(kind, 'head');
      response = tusReply(state.stored.length, size, init.method);
    }
    return hooks.response ? await hooks.response(response, call) : response;
  }
  return { payload, oid, size, base, object, calls, state, hooks, negotiation, fetchImpl };
}
