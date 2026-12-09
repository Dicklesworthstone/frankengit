import test from 'node:test';
import assert from 'node:assert/strict';
import { setup, current, queued } from './source-draft-view-fixtures.mjs';
import { upload, pathHex, bytes } from './source-import-fixtures.mjs';
import { fixture, metadata, actor } from './source-edit-fixtures.mjs';
import { crypto, token, href, tusPeer, deferred } from './source-edit-lfs-tus-fixtures.mjs';
import { LFS_TUS_CHUNK_BYTES } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-lfs.mjs';

async function prepare(peer, options = {}) {
  const s = await setup({ ...options, options: { href, cryptoImpl: crypto, fetchImpl: peer.fetchImpl } });
  return s;
}
async function choose(s, peer, file = upload('payload.bin', Uint8Array.from(peer.payload))) {
  s.el('lfs-resumable').checked = true; await s.el('lfs-resumable').fire('change');
  s.el('lfs-file').files = [file]; await s.el('lfs-file').fire('change');
  s.el('lfs-token').value = token; return file;
}
const canonicalPointer = peer => `version https://git-lfs.github.com/spec/v1\noid sha256:${peer.oid}\nsize ${peer.size}\n`;
const kinds = peer => peer.calls.map(c => c.kind);
const reaches = (s, pending, entered) => Promise.race([entered.promise, pending.then(() => {
  throw new Error(`Upload ended before the expected pause: ${s.el('status').textContent}`);
})]);

for (const algorithm of ['sha1', 'sha256']) test(`${algorithm}: resumable payload becomes a reviewed pointer in the ordinary confirmed candidate flow`, async () => {
  const peer = tusPeer(new Uint8Array([0, 255, 13, 10, 0]), { prefix: 2 }), pointer = canonicalPointer(peer);
  const effect = { path_hex: pathHex('model.bin'), before: null, after: { mode: 0o100644, bytes: bytes(pointer) } };
  const source = await fixture(algorithm, [effect]), s = await prepare(peer, { algorithm, source });
  await current(s, { kind: 'create', path: effect.path_hex });
  const file = await choose(s, peer);
  assert.equal(s.el('lfs-upload').textContent, 'Upload / resume and use verified pointer');
  await s.el('lfs-upload').fire();
  assert.deepEqual(kinds(peer), ['batch', 'head', 'patch', 'verify']); assert.equal(file.reads, 1);
  assert.equal(s.el('lfs-token').value, ''); assert.equal(s.el('lfs-file').files.length, 0);
  assert.equal(s.el('file-text').value, pointer); assert.equal(s.app.queued.length, 0);
  assert.equal(Number(s.el('lfs-progress').value), peer.size); assert.equal(s.el('lfs-progress').hidden, false);
  assert.match(s.el('lfs-progress-status').textContent, /Payload verified/);
  assert(s.el('lfs-progress-status').textContent.includes(peer.oid));
  assert.match(s.el('lfs-progress-status').textContent, /2 bytes reused/);
  assert(!source.calls.some(call => call.endpoint === 'source/apply'));
  await s.el('queue-file').fire();
  for (const [id, value] of Object.entries(metadata)) s.el(id).value = value;
  await s.el('prepare-edits').fire(); assert(s.client.candidate, s.el('status').textContent);
  await s.el('stage').fire(); assert(s.client.pending, s.el('status').textContent);
  for (const id of ['lfs-file', 'lfs-token', 'lfs-resumable', 'lfs-upload']) assert(s.el(id).disabled);
  const attempts = peer.calls.length; await s.el('lfs-upload').fire('click', true); assert.equal(peer.calls.length, attempts);
  await s.el('send').fire(); assert(!source.calls.some(call => call.endpoint === 'source/apply'));
  s.el('confirm-send').checked = true; await s.el('send').fire();
  assert.equal(source.calls.at(-1).endpoint, 'source/apply'); assert.equal(s.client.pending, null);
  assert(s.el('lfs-progress').hidden); assert.equal(s.el('lfs-progress-status').textContent, '');
});

test('cancel retains the exact editor and queue while a later explicit retry resumes acknowledged custody', async () => {
  const peer = tusPeer(new Uint8Array(LFS_TUS_CHUNK_BYTES + 7).fill(0xfe)), s = await prepare(peer);
  await queued(s, { content: 'queued earlier\n' });
  await current(s, { kind: 'create', path: pathHex('model.bin'), content: 'my unsent draft' });
  const old = structuredClone(s.app.queued), oldHex = s.el('file-hex').value, file = await choose(s, peer);
  const entered = deferred(), release = deferred();
  peer.hooks.afterStore = async () => { entered.resolve(); await release.promise; };
  const pending = s.el('lfs-upload').fire(); await reaches(s, pending, entered);
  assert.equal(s.el('lfs-token').value, ''); assert(!s.el('lfs-cancel').disabled);
  assert(s.el('lfs-resumable').disabled); assert(s.el('queue-file').disabled);
  await s.el('lfs-cancel').fire(); release.resolve(); await pending;
  assert.deepEqual(s.app.queued, old); assert.equal(s.el('file-hex').value, oldHex);
  assert.equal(s.el('lfs-file').files[0], file); assert.equal(peer.state.stored.length, LFS_TUS_CHUNK_BYTES);
  assert.match(s.el('status').textContent, /pointer was not applied.*cancelled/i);
  assert.match(s.el('lfs-progress-status').textContent, /may have retained additional bytes/);
  assert.deepEqual(kinds(peer), ['batch', 'head', 'patch']);
  delete peer.hooks.afterStore; s.el('lfs-token').value = 'd'.repeat(64);
  await s.el('lfs-upload').fire(); assert.equal(file.reads, 2);
  assert.equal(s.el('file-text').value, canonicalPointer(peer)); assert.deepEqual(s.app.queued, old);
  assert.match(s.el('lfs-progress-status').textContent, new RegExp(`${LFS_TUS_CHUNK_BYTES} bytes reused`));
  assert.deepEqual(kinds(peer).slice(3), ['batch', 'head', 'patch', 'verify']);
});

test('a lost verification reply leaves edited bytes unchanged and does not trigger background recovery', async () => {
  const peer = tusPeer(), s = await prepare(peer);
  await current(s, { content: 'retained editor' }); const oldHex = s.el('file-hex').value;
  const file = await choose(s, peer);
  peer.hooks.response = (response, call) => { if (call.kind === 'verify') throw Error('verify reply lost'); return response; };
  await s.el('lfs-upload').fire(); assert.equal(s.el('file-hex').value, oldHex);
  assert.equal(s.app.queued.length, 0); assert.equal(peer.calls.length, 4); assert.equal(file.reads, 1);
  assert.match(s.el('status').textContent, /pointer was not applied.*verify reply lost/);
  delete peer.hooks.response; s.el('lfs-token').value = token;
  await s.el('lfs-upload').fire(); assert.deepEqual(kinds(peer).slice(4), ['batch', 'verify']);
  assert.equal(file.reads, 2); assert.equal(s.el('file-text').value, canonicalPointer(peer));
});

test('resuming after page reload requires a reselected, rehashed file and newly entered credential', async () => {
  const peer = tusPeer(new Uint8Array([1, 0, 255, 13, 10]), { prefix: 3 });
  const previous = await prepare(peer); await current(previous, { kind: 'create', path: pathHex('asset.bin') });
  await choose(previous, peer); previous.events.callbacks.get('pagehide')();
  assert.equal(previous.el('lfs-token').value, ''); assert.equal(previous.el('lfs-file').files.length, 0);
  assert(previous.el('lfs-progress').hidden); assert.equal(peer.calls.length, 0);
  const next = await prepare(peer); await current(next, { kind: 'create', path: pathHex('asset.bin') });
  assert.equal(next.el('lfs-resumable').checked, false); assert.equal(next.el('lfs-token').value, '');
  const file = await choose(next, peer); await next.el('lfs-upload').fire();
  assert.equal(file.reads, 1); assert.equal(next.el('file-text').value, canonicalPointer(peer));
  assert.equal(peer.calls.find(c => c.kind === 'patch').body.length, 2);
});

for (const change of ['file', 'mode', 'metadata', 'path', 'disconnect', 'pagehide']) test(`${change} change cancels a late LFS response without inserting a pointer`, async () => {
  const peer = tusPeer(), s = await prepare(peer); await current(s, { kind: 'create', path: pathHex('asset.bin'), content: 'retained' });
  const oldHex = s.el('file-hex').value; await choose(s, peer);
  const entered = deferred(), release = deferred();
  peer.hooks.response = async (response, call) => { if (call.kind === 'head') { entered.resolve(); await release.promise; } return response; };
  const pending = s.el('lfs-upload').fire(); await reaches(s, pending, entered);
  if (change === 'file') { s.el('lfs-file').files = [upload('different.bin', 'different')]; await s.el('lfs-file').fire('change'); }
  if (change === 'mode') { s.el('lfs-resumable').checked = false; await s.el('lfs-resumable').fire('change'); }
  if (change === 'metadata') { s.el('message').value = 'changed'; await s.el('message').fire('input'); }
  if (change === 'path') { s.el('path').value = pathHex('other.bin'); await s.el('path').fire('input'); }
  if (change === 'disconnect') await s.el('disconnect').fire();
  if (change === 'pagehide') s.events.callbacks.get('pagehide')();
  release.resolve(); await pending;
  assert.deepEqual(kinds(peer), ['batch', 'head']); assert.equal(s.app.queued.length, 0);
  assert(!s.el('file-text').value.includes('git-lfs.github.com'));
  if (['file', 'mode', 'metadata'].includes(change)) assert.equal(s.el('file-hex').value, oldHex);
  if (['disconnect', 'pagehide'].includes(change)) {
    assert(!s.client.connected); assert.equal(s.el('lfs-token').value, ''); assert(s.el('lfs-progress').hidden);
  }
});

test('cancelling a local payload read drains it without restoring bytes or starting a request', async () => {
  const peer = tusPeer(), s = await prepare(peer); await current(s, { kind: 'create', path: pathHex('asset.bin'), content: 'before' });
  const entered = deferred(), release = deferred();
  await choose(s, peer, { size: peer.size, arrayBuffer() { entered.resolve(); return release.promise; } });
  const pending = s.el('lfs-upload').fire(); await reaches(s, pending, entered); await s.el('lfs-cancel').fire();
  assert(s.el('lfs-upload').disabled); release.resolve(Uint8Array.from(peer.payload).buffer); await pending;
  assert.equal(peer.calls.length, 0); assert.equal(s.el('file-hex').value.replace(/\s/g, ''), Buffer.from('before').toString('hex'));
  assert(!s.el('lfs-upload').disabled); assert(s.el('lfs-cancel').disabled);
});

test('recovery-only connections cannot use any LFS upload control or synthetic upload event', async () => {
  const peer = tusPeer(), s = await prepare(peer); await s.el('disconnect').fire();
  s.el('recovery-only').checked = true; await s.el('recovery-only').fire('change');
  s.el('original-principal').value = actor; s.el('token').value = 'd'.repeat(64); await s.el('connect').fire();
  assert(s.client.recoveryOnly, s.el('status').textContent);
  for (const id of ['lfs-file', 'lfs-token', 'lfs-resumable', 'lfs-upload', 'lfs-cancel']) assert(s.el(id).disabled, id);
  s.el('lfs-file').files = [new Blob([peer.payload])]; s.el('lfs-token').value = token; s.el('lfs-resumable').checked = true;
  await s.el('lfs-upload').fire('click', true); assert.equal(peer.calls.length, 0);
  assert.match(s.el('status').textContent, /Recovery-only connection/);
});
