import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { SourceEditClient } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit.mjs';
import { mountSourceEditor, editorBytes, chosenBytes } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-view.mjs';
import { FILE_LIMIT } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-patch.mjs';
import { fixture, href, token, crypto, metadata } from './source-edit-fixtures.mjs';
import { utf8 } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-core.mjs';
const html = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/source-edit.html', import.meta.url), 'utf8');
class Element {
  children = []; listeners = new Map(); value = ''; disabled = false; checked = false; files = []; ownText = '';
  constructor(tag) { this.tagName = tag.toUpperCase(); }
  set textContent(value) { this.ownText = String(value); this.children = []; }
  get textContent() { return this.ownText + this.children.map(child => child.textContent ?? String(child)).join(''); }
  addEventListener(kind, fn) { this.listeners.set(kind, [...(this.listeners.get(kind) ?? []), fn]); }
  replaceChildren(...children) { this.children = children; this.ownText = ''; }
  append(...children) { this.children.push(...children); }
  async fire(kind = 'click') {
    if (kind === 'click' && this.disabled) return;
    for (const fn of this.listeners.get(kind) ?? []) await fn({ preventDefault() {}, target: this });
  }
}
function documentFixture() {
  const nodes = new Map([...html.matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>/g)].map(match => [match[2], new Element(match[1])]));
  Object.assign(nodes.get('branch'), { value: 'refs/heads/main' }); nodes.get('format').value = 'sha1';
  for (const [id, value] of Object.entries({ 'path-kind': 'utf8', 'change-kind': 'modify', 'file-mode': '100644', 'line-endings': 'lf' })) nodes.get(id).value = value;
  return { nodes, getElementById: id => nodes.get(id), createElement: tag => new Element(tag) };
}
async function setup({ source, lfsFetch } = {}) {
  const f = source ?? await fixture(), doc = documentFixture(), client = new SourceEditClient({ href, fetchImpl: f.fetchImpl, cryptoImpl: crypto });
  doc.getElementById('format').value = f.algorithm;
  const events = { callbacks: new Map(), addEventListener(kind, fn) { this.callbacks.set(kind, fn); } };
  let saved;
  const app = mountSourceEditor(doc, { client, events, href, fetchImpl: lfsFetch, cryptoImpl: crypto, saveReceipt: value => { saved = value; } });
  const el = id => doc.getElementById(id);
  el('token').value = token; await el('connect').fire(); await el('select-base').fire();
  for (const [id, value] of Object.entries(metadata)) el(id).value = String(value);
  return { f, doc, app, el, client, events, saved: () => saved };
}
async function queueAndInspect(state) {
  const { el } = state; el('path').value = 'file.txt'; await el('path').fire('input'); await el('load-file').fire();
  el('file-text').value = 'after'; await el('file-text').fire('input'); el('file-mode').value = '100755';
  await el('queue-file').fire(); await el('prepare-edits').fire();
}
test('source UI completes native authoring but never publishes without a separate confirmation', async () => {
  const s = await setup(); assert.equal(s.el('token').value, ''); await queueAndInspect(s);
  assert.equal(s.app.queued.length, 1); assert.equal(s.client.candidate.fields.candidate_commit, s.f.candidate);
  assert(s.el('candidate').textContent.includes(s.f.candidate)); await s.el('stage').fire();
  assert(s.client.pending); assert(!s.f.calls.some(call => call.endpoint === 'source/apply'));
  await s.el('send').fire(); assert(!s.f.calls.some(call => call.endpoint === 'source/apply'));
  s.el('confirm-send').checked = true; await s.el('send').fire();
  assert.equal(s.f.calls.at(-1).endpoint, 'source/apply'); assert.equal(s.client.pending, null);
  assert(s.el('status').textContent.includes('Canonical committed')); assert.equal(s.app.queued.length, 0);
});
test('changing branch selection preserves draft files until replacement is explicitly confirmed', async () => {
  const s = await setup(); await queueAndInspect(s); s.el('branch').value = 'refs/heads/other'; await s.el('branch').fire('input');
  const calls = s.f.calls.length;
  assert.equal(s.client.selection.fields.ref, 'refs/heads/main'); assert.equal(s.client.candidate, null); assert.equal(s.app.queued.length, 1);
  assert.equal(s.el('file-text').value, 'after'); assert(s.el('prepare-edits').disabled); assert(!s.el('save-draft').disabled);
  await s.el('select-base').fire(); assert.equal(s.f.calls.length, calls); assert.equal(s.app.queued.length, 1);
  assert.match(s.el('status').textContent, /Current draft kept/);
  s.el('branch').value = 'refs/heads/main'; await s.el('branch').fire('input'); assert(!s.el('prepare-edits').disabled);
});
test('commit metadata edits invalidate the inspected candidate', async () => {
  const s = await setup(); await queueAndInspect(s); s.el('message').value = 'another meaning'; await s.el('message').fire('input');
  assert.equal(s.client.candidate, null); assert(s.el('stage').disabled); assert.equal(s.el('candidate').textContent, '');
});
test('pending source writes disable editor replacement and retain original-key recovery after disconnect', async () => {
  const s = await setup(); await queueAndInspect(s); await s.el('stage').fire(); const key = s.client.pending.key;
  assert(s.el('branch').disabled); assert(s.el('prepare-edits').disabled); assert(s.el('file-text').disabled);
  await s.el('save-receipt').fire(); assert(s.saved()); assert(!s.saved().includes(token));
  await s.el('disconnect').fire(); assert.equal(s.client.pending.key, key); assert.equal(s.client.candidate, null);
  assert.equal(s.el('file-text').value, ''); assert.equal(s.el('candidate').textContent, ''); assert.equal(s.el('token').value, '');
});
test('oversized file uploads are refused before reading their bytes', async () => {
  const s = await setup(); let reads = 0;
  s.el('replacement').files = [{ size: FILE_LIMIT + 1, async arrayBuffer() { reads += 1; throw new Error('must not read'); } }];
  await s.el('replacement').fire('change'); assert.equal(reads, 0); assert(s.el('status').textContent.includes('byte limit'));
});
test('late file reads cannot restore bytes after disconnect', async () => {
  const s = await setup(); let release;
  s.el('replacement').files = [{ size: 3, arrayBuffer() { return new Promise(resolve => { release = resolve; }); } }];
  const loading = s.el('replacement').fire('change'); while (!release) await new Promise(resolve => setImmediate(resolve));
  await s.el('disconnect').fire(); release(utf8.encode('new').buffer); await loading;
  assert.equal(s.client.connected, false); assert.equal(s.el('file-text').value, ''); assert.equal(s.app.queued.length, 0);
});
test('source text and path labels are rendered as text, not markup', async () => {
  const s = await setup(); await queueAndInspect(s);
  assert(!html.includes('<script>')); assert(!html.includes('onclick='));
  const script = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/source-edit-view.mjs', import.meta.url), 'utf8');
  for (const forbidden of ['innerHTML', 'localStorage', 'sessionStorage', 'document.write']) assert(!script.includes(forbidden));
});
test('page exit clears credentials and source bytes while warning about unresolved responsibility', async () => {
  const s = await setup(); await queueAndInspect(s); await s.el('stage').fire();
  const event = { prevented: false, preventDefault() { this.prevented = true; }, returnValue: null };
  s.events.callbacks.get('beforeunload')(event); assert(event.prevented);
  s.events.callbacks.get('pagehide')(); assert.equal(s.client.connected, false); assert(s.client.pending); assert.equal(s.app.queued.length, 0);
});
test('text editor preserves unedited bytes but applies explicit edited newline policy', () => {
  const original = utf8.encode('\ufeffbefore\r\n');
  assert.deepEqual(editorBytes('browser normalized display\n', original, false, 'lf'), original);
  assert.deepEqual(editorBytes('a\nb', null, true, 'crlf'), utf8.encode('a\r\nb'));
  assert.deepEqual(editorBytes('a\r\nb\r', null, true, 'lf'), utf8.encode('a\nb\n'));
  assert.throws(() => editorBytes('x\ud800', null, true, 'lf'));
  assert.throws(() => editorBytes('x\0y', null, true, 'lf'));
  assert.throws(() => editorBytes('text', null, true, 'guess'));
});
test('file reader binds declared size and cancellation on both sides of an asynchronous read', async () => {
  let reads = 0;
  const file = { size: 3, async arrayBuffer() { reads += 1; return utf8.encode('ab').buffer; } };
  await assert.rejects(chosenBytes(file, FILE_LIMIT)); assert.equal(reads, 1);
  await assert.rejects(chosenBytes(file, FILE_LIMIT, () => false)); assert.equal(reads, 1);
});

const lfsMedia = 'application/vnd.git-lfs+json';
function lfsReply(content) {
  return new Response(content, { headers: { 'Content-Type': lfsMedia, 'Content-Length': String(content?.length ?? 0), 'Cache-Control': 'no-store' } });
}
for (const format of ['sha1', 'sha256']) test(format + ': an LFS upload supplies only the verified pointer to normal candidate publication', async () => {
  const payload = new Uint8Array(FILE_LIMIT + 9).fill(0xff), oid = createHash('sha256').update(payload).digest('hex');
  const pointer = `version https://git-lfs.github.com/spec/v1\noid sha256:${oid}\nsize ${payload.length}\n`;
  const edit = { path_hex: '6d6f64656c2e62696e', before: null, after: { mode: 0o100644, bytes: utf8.encode(pointer) } };
  const source = await fixture(format, [edit]), calls = [], credential = 'b'.repeat(64);
  const s = await setup({ source, lfsFetch: async (url, init) => {
    calls.push(init.method);
    assert.equal(init.headers.Authorization, 'Bearer ' + credential);
    assert.equal(init.redirect, 'error'); assert.equal(init.credentials, 'omit');
    const endpoint = `http://127.0.0.1:9418/repo.git/info/lfs/objects/${oid}/${payload.length}`;
    if (init.method === 'PUT') {
      assert.equal(url, endpoint); assert.deepEqual(new Uint8Array(init.body), payload);
      return lfsReply(null);
    }
    assert.equal(url, endpoint + '/verify'); assert.deepEqual(JSON.parse(init.body), { oid, size: payload.length });
    return lfsReply('{}');
  } });
  s.el('change-kind').value = 'create'; s.el('path').value = 'model.bin'; await s.el('path').fire('input');
  s.el('lfs-file').files = [new Blob([payload])]; s.el('lfs-token').value = credential; await s.el('lfs-upload').fire();
  assert.deepEqual(calls, ['PUT','POST']); assert.equal(s.el('lfs-token').value, '');
  assert.equal(s.el('file-text').value, pointer); assert.equal(s.app.queued.length, 0);
  await s.el('queue-file').fire(); assert.deepEqual(s.app.queued[0].after.bytes, utf8.encode(pointer));
  await s.el('prepare-edits').fire(); assert.equal(s.client.candidate.fields.candidate_commit, source.candidate);
  await s.el('stage').fire(); assert(!source.calls.some(c => c.endpoint === 'source/apply'));
  s.el('confirm-send').checked = true; await s.el('send').fire(); assert.equal(source.calls.at(-1).endpoint, 'source/apply');
  assert(source.calls.every(c => c.headers.authorization === 'Bearer ' + token)); assert.equal(s.client.pending, null);
});
test('LFS verification failure preserves the prior draft and never queues a pointer', async () => {
  let calls = 0;
  const s = await setup({ lfsFetch: async () => ++calls === 1 ? lfsReply('') : new Response('', { status: 403 }) });
  s.el('path').value = 'file.txt'; await s.el('path').fire('input'); await s.el('load-file').fire();
  s.el('file-text').value = 'prior draft'; await s.el('file-text').fire('input');
  s.el('lfs-file').files = [new Blob(['payload'])]; s.el('lfs-token').value = 'b'.repeat(64); await s.el('lfs-upload').fire();
  assert.equal(calls, 2); assert.equal(s.el('lfs-token').value, ''); assert.equal(s.el('file-text').value, 'prior draft');
  assert.equal(s.app.queued.length, 0); assert.match(s.el('status').textContent, /requires an lfs-write credential/);
});
