// Production source controller and DOM handlers against explicit HTTP/DOM/File
// doubles. Native Git identities use real hashes; no Rust node or browser runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SourceEditClient, DRAFT_LIMIT } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit.mjs';
import { mountSourceEditor } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-view.mjs';
import { fixture, entry, upload, bytes, hex, pathHex, crypto, token, href } from './source-import-fixtures.mjs';
import { fixture as publicationFixture, metadata, actor } from './source-edit-fixtures.mjs';

const html = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/source-edit.html', import.meta.url), 'utf8');
class Element {
  children = []; listeners = new Map(); disabled = false; checked = false; files = []; ownText = ''; current = '';
  constructor(tag, file = false) { this.tagName = tag.toUpperCase(); this.file = file; }
  set value(value) { this.current = String(value); if (this.file && value === '') this.files = []; }
  get value() { return this.current; }
  set textContent(value) { this.ownText = String(value); this.children = []; }
  get textContent() { return this.ownText + this.children.map(child => child.textContent ?? String(child)).join(''); }
  addEventListener(kind, fn) { this.listeners.set(kind, [...(this.listeners.get(kind) ?? []), fn]); }
  replaceChildren(...children) { this.children = children; this.ownText = ''; }
  append(...children) { this.children.push(...children); }
  click() { this.clicked = true; }
  async fire(kind = 'click', synthetic = false) {
    if (kind === 'click' && this.disabled && !synthetic) return;
    for (const fn of this.listeners.get(kind) ?? []) await fn({ preventDefault() {}, target: this });
  }
}
function documentFixture(algorithm) {
  const nodes = new Map([...html.matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>/g)]
    .map(m => [m[2], new Element(m[1], m[0].includes('type="file"'))]));
  for (const [id, value] of Object.entries({ branch: 'refs/heads/main', format: algorithm,
    'path-kind': 'hex', 'change-kind': 'modify', 'file-mode': '100644', 'line-endings': 'lf', 'rename-path-kind': 'hex' })) nodes.get(id).value = value;
  return { getElementById: id => nodes.get(id), createElement: tag => new Element(tag) };
}
async function setup({ algorithm = 'sha1', entries = [entry()], source, select = true, options = {} } = {}) {
  const f = source ?? fixture(entries, algorithm), client = new SourceEditClient({ href, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
  const doc = documentFixture(algorithm), saved = [], confirmation = { allow: false, messages: [] };
  const events = { callbacks: new Map(), addEventListener(name, fn) { this.callbacks.set(name, fn); } };
  const app = mountSourceEditor(doc, { client, events, saveDraft: value => saved.push(value),
    confirmDiscard: message => { confirmation.messages.push(message); return confirmation.allow; }, ...options });
  const el = id => doc.getElementById(id);
  el('token').value = token; await el('connect').fire(); if (select) await el('select-base').fire();
  f.calls.length = 0;
  return { f, client, doc, app, el, events, saved, confirmation };
}
async function current(s, { path = pathHex('file.txt'), kind = 'modify', content, mode, destination, load = kind !== 'create' } = {}) {
  s.el('change-kind').value = kind; await s.el('change-kind').fire('input');
  s.el('path-kind').value = 'hex'; s.el('path').value = path; await s.el('path').fire('input');
  if (destination) s.el('rename-path').value = destination;
  if (load) await s.el('load-file').fire();
  if (content !== undefined) {
    s.el('content-mode').value = 'hex'; await s.el('content-mode').fire('change');
    s.el('file-hex').value = hex(typeof content === 'string' ? bytes(content) : content); await s.el('file-hex').fire('input');
  }
  if (mode !== undefined) { s.el('file-mode').value = mode.toString(8); await s.el('file-mode').fire('input'); }
}
async function queued(s, intent) { await current(s, intent); await s.el('queue-file').fire(); assert(s.app.queued.length, s.el('status').textContent); }
function chooseDraft(s, value) {
  const file = typeof value === 'string' ? upload('draft.json', value) : value;
  s.el('draft-file').files = [file]; return file;
}
const writes = s => s.f.calls.filter(c => !['source/tree', 'source/blob'].includes(c.endpoint));

for (const algorithm of ['sha1', 'sha256']) test(`${algorithm}: editable draft round trip preserves binary renames, deletions, creation modes and unfinished metadata`, async () => {
  const raw = { path_hex: '6f6c642fff', bytes: Uint8Array.of(0, 255, 13, 10, 1), mode: 0o100755 };
  const entries = [raw, entry('remove', 'gone\r\n')], s = await setup({ algorithm, entries });
  await queued(s, { path: raw.path_hex, kind: 'rename', destination: '6e65772ffe', content: Uint8Array.of(0, 254, 10), mode: 0o100644 });
  await queued(s, { path: pathHex('remove'), kind: 'delete' });
  await queued(s, { path: pathHex('empty'), kind: 'create', content: '', mode: 0o100755 });
  const unfinished = { author: '', committer: 'Still writing <', timestamp: 'later', message: '<img src=x>\n\nunfinished' };
  for (const [id, value] of Object.entries(unfinished)) s.el(id).value = value;
  const queue = s.app.queued, before = s.f.calls.length; await s.el('save-draft').fire();
  assert.equal(s.saved.length, 1, s.el('status').textContent); assert.equal(s.f.calls.length, before);
  assert(!s.saved[0].includes(token)); assert.match(s.saved[0], /frankengit-source-draft-v1/);
  const restored = await setup({ algorithm, entries, select: false }); chooseDraft(restored, s.saved[0]); await restored.el('restore-draft').fire();
  assert.deepEqual(restored.app.queued, [...queue].sort((a, b) => a.path_hex.localeCompare(b.path_hex)), restored.el('status').textContent);
  for (const [id, value] of Object.entries(unfinished)) assert.equal(restored.el(id).value, value);
  assert.equal(restored.client.selection.fields.expected_commit, s.client.selection.fields.expected_commit);
  assert.equal(restored.client.candidate, null); assert.equal(restored.client.pending, null); assert.equal(writes(restored).length, 0);
  assert.equal(restored.el('confirm-send').checked, false); assert.equal(restored.el('file-text').value, '');
  assert.match(restored.el('edits').textContent, /Rename .*bytes:/); assert.equal(restored.el('edits').children.length, 3);
  const renameRow = restored.el('edits').children.find(row => row.textContent.startsWith('Rename'));
  await renameRow.children.at(-1).fire(); assert.equal(restored.app.queued.length, 2, 'linked move removes both endpoints');
});

test('unchanged loaded source and view switches allow an empty checkpoint without inventing an edit', async () => {
  const s = await setup(); await current(s); s.el('content-mode').value = 'hex'; await s.el('content-mode').fire('change');
  await s.el('save-draft').fire(); assert.equal(s.saved.length, 1, s.el('status').textContent);
  assert.deepEqual(JSON.parse(s.saved[0]).edits, []); assert.equal(s.app.queued.length, 0);
});

for (const [name, intent] of [
  ['new empty file', { path: pathHex('new'), kind: 'create', content: '' }],
  ['modified bytes', { content: 'changed' }],
  ['mode-only edit', { mode: 0o100755 }],
  ['deletion', { kind: 'delete' }],
  ['rename', { kind: 'rename', destination: pathHex('moved') }],
]) test(`checkpoint refuses an unqueued ${name}, then includes it after queueing`, async () => {
  const s = await setup(); await current(s, intent); const calls = s.f.calls.length;
  await s.el('save-draft').fire(); assert.equal(s.saved.length, 0); assert.match(s.el('status').textContent, /Queue this file first/);
  assert.equal(s.f.calls.length, calls); await s.el('queue-file').fire(); await s.el('save-draft').fire();
  assert.equal(s.saved.length, 1, s.el('status').textContent); assert.equal(JSON.parse(s.saved[0]).edits.length, name === 'rename' ? 2 : 1);
});

test('invalid hex and validated replacement bytes cannot be silently omitted from an existing queue', async () => {
  const s = await setup(); await queued(s, { content: 'queued' });
  s.el('file-hex').value = 'abc'; await s.el('file-hex').fire('input'); await s.el('save-draft').fire();
  assert.equal(s.saved.length, 0); assert.match(s.el('status').textContent, /Queue this file first/);
  const replacement = Uint8Array.of(0, 255, 1); s.el('replacement').files = [upload('binary', replacement)]; await s.el('replacement').fire('change');
  await s.el('save-draft').fire(); assert.equal(s.saved.length, 0); assert.match(s.el('status').textContent, /Queue this file first/);
  await s.el('queue-file').fire(); await s.el('save-draft').fire();
  assert.equal(s.saved.length, 1); assert.equal(JSON.parse(s.saved[0]).edits[0].after.hex, hex(replacement));
});

for (const id of ['patch', 'batch-files', 'directory-files', 'lfs-file']) test(`selected ${id} work must be applied or cleared before checkpointing`, async () => {
  const s = await setup(); await queued(s, { content: 'queued' }); s.el(id).files = [upload('selected', 'retain me')];
  await s.el('save-draft').fire(); assert.equal(s.saved.length, 0); assert.match(s.el('status').textContent, /Import or clear selected files/);
  s.el(id).value = ''; await s.el('save-draft').fire(); assert.equal(s.saved.length, 1);
});

test('typing another branch retains the original draft for saving and requires consent before replacement', async () => {
  const s = await setup(); await queued(s, { content: 'keep me' }); const queue = s.app.queued, base = s.client.selection;
  s.el('branch').value = 'refs/heads/next'; await s.el('branch').fire('input');
  assert.deepEqual(s.app.queued, queue); assert.deepEqual(s.client.selection, base); assert(s.el('queue-file').disabled); assert(s.el('prepare-edits').disabled);
  await s.el('save-draft').fire(); assert.equal(JSON.parse(s.saved[0]).base.fields.ref, 'refs/heads/main');
  const calls = s.f.calls.length; await s.el('select-base').fire(); assert.equal(s.f.calls.length, calls); assert.deepEqual(s.app.queued, queue);
  assert.equal(s.confirmation.messages.length, 1); assert.match(s.confirmation.messages[0], /discard the current draft/);
  s.el('branch').value = 'refs/heads/main'; await s.el('branch').fire('input'); s.confirmation.allow = true;
  await s.el('select-base').fire(); assert.equal(s.app.queued.length, 0); assert.equal(s.el('file-hex').value, ''); assert(s.f.calls.length > calls);
});

test('cancelled or failed draft restore preserves existing queue, editor and unfinished metadata', async () => {
  const s = await setup(); await queued(s, { content: 'queued' }); await current(s, { content: 'still typing' });
  s.el('message').value = 'keep metadata'; const queue = s.app.queued, base = s.client.selection;
  const file = chooseDraft(s, '{"type":"invalid"}'); await s.el('restore-draft').fire();
  assert.equal(file.reads, 0, 'cancelled replacement reads no file'); assert.deepEqual(s.app.queued, queue);
  s.confirmation.allow = true; await s.el('restore-draft').fire();
  assert.equal(file.reads, 1); assert.deepEqual(s.app.queued, queue); assert.deepEqual(s.client.selection, base);
  assert.equal(s.el('file-hex').value, hex(bytes('still typing'))); assert.equal(s.el('message').value, 'keep metadata');
});

test('checkpoint files are byte-bounded before reading and invalid UTF-8 cannot replace work', async () => {
  const s = await setup(); let reads = 0;
  chooseDraft(s, { size: DRAFT_LIMIT + 1, async arrayBuffer() { reads++; throw new Error('must not read'); } });
  await s.el('restore-draft').fire(); assert.equal(reads, 0); assert.match(s.el('status').textContent, /byte limit/);
  chooseDraft(s, upload('invalid.json', Uint8Array.of(255))); await s.el('restore-draft').fire(); assert(s.client.selection); assert.equal(s.app.queued.length, 0);
});

test('disconnect during checkpoint file reading never restores late bytes or a selection', async () => {
  const s = await setup(); await queued(s, { content: 'saved' }); await s.el('save-draft').fire(); const encoded = bytes(s.saved[0]);
  const restored = await setup({ select: false }); let release;
  chooseDraft(restored, { size: encoded.length, arrayBuffer: () => new Promise(resolve => { release = resolve; }) });
  const work = restored.el('restore-draft').fire(); while (!release) await new Promise(resolve => setImmediate(resolve));
  await restored.el('disconnect').fire(); release(encoded.buffer); await work;
  assert.equal(restored.client.connected, false); assert.equal(restored.client.selection, null); assert.equal(restored.app.queued.length, 0); assert.equal(restored.el('file-text').value, '');
});

test('disconnect during native checkpoint validation cancels adoption and preserves no late source data', async () => {
  const s = await setup(); await queued(s, { content: 'saved' }); await s.el('save-draft').fire();
  const restored = await setup({ select: false }); chooseDraft(restored, s.saved[0]); let release, enter;
  const entered = new Promise(resolve => { enter = resolve; });
  restored.f.config.wait = () => new Promise(resolve => { release = resolve; enter(); });
  const work = restored.el('restore-draft').fire(); await entered; await restored.el('disconnect').fire(); release(); await work;
  assert.equal(restored.client.selection, null); assert.equal(restored.app.queued.length, 0); assert.equal(restored.client.pending, null);
});

test('pending and rotated-credential recovery paths refuse checkpoint export and restore even on synthetic clicks', async () => {
  const source = await publicationFixture(), s = await setup({ source }); await queued(s, { content: 'after', mode: 0o100755 });
  for (const [id, value] of Object.entries(metadata)) s.el(id).value = String(value);
  await s.el('prepare-edits').fire(); await s.el('stage').fire(); assert(s.client.pending, s.el('status').textContent);
  const key = s.client.pending.key; let reads = 0;
  chooseDraft(s, { size: 2, async arrayBuffer() { reads++; return bytes('{}').buffer; } });
  for (const id of ['save-draft','restore-draft']) { assert(s.el(id).disabled); await s.el(id).fire('click', true); }
  assert.equal(reads, 0); assert.equal(s.saved.length, 0); assert.equal(s.client.pending.key, key);
  await s.el('disconnect').fire(); s.el('recovery-only').checked = true;
  s.el('original-principal').value = actor; s.el('token').value = '8'.repeat(64); await s.el('connect').fire();
  assert(s.client.recoveryOnly, s.el('status').textContent);
  for (const id of ['save-draft','restore-draft']) { assert(s.el(id).disabled); await s.el(id).fire('click', true); }
  assert.equal(reads, 0); assert.equal(s.client.pending.key, key); assert.equal(s.saved.length, 0);
});

test('explicit draft download creates exact JSON bytes and clears its object URL on disconnect', async () => {
  const downloads = [], revoked = [], timers = new Map(); let timerId = 0;
  const s = await setup({ options: { saveDraft: undefined,
    urls: { createObjectURL(blob) { downloads.push(blob); return 'blob:draft'; }, revokeObjectURL(url) { revoked.push(url); } },
    timers: { setTimeout(fn) { timers.set(++timerId, fn); return timerId; }, clearTimeout(id) { timers.delete(id); } } } });
  await queued(s, { content: 'exact\r\n' }); await s.el('save-draft').fire(); assert.equal(downloads.length, 1);
  const saved = JSON.parse(await downloads[0].text()); assert.equal(saved.edits[0].after.hex, hex(bytes('exact\r\n')));
  assert.equal(downloads[0].type, 'application/json'); await s.el('disconnect').fire(); assert.deepEqual(revoked, ['blob:draft']); assert.equal(timers.size, 0);
});
