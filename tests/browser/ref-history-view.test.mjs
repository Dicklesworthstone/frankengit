import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mountBranches } from '../../crates/fgit-node/src/smart_http/server/browser/branches-view.mjs';
import { token, ref, refHex, oid, scope, change, changes, page, json, rig } from './ref-history-fixtures.mjs';

const html = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/branches.html', import.meta.url), 'utf8');
class Element {
  children = []; listeners = new Map(); value = ''; checked = false; files = []; disabled = false; ownText = '';
  constructor(tag) { this.tagName = tag.toUpperCase(); }
  set textContent(value) { this.ownText = String(value); this.children = []; }
  get textContent() { return this.ownText + this.children.map(child => child.textContent ?? String(child)).join(''); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this.ownText = ''; }
  addEventListener(kind, fn) { this.listeners.set(kind, [...(this.listeners.get(kind) ?? []), fn]); }
  async fire(kind = 'click') {
    if (kind === 'click' && this.disabled) return;
    for (const fn of this.listeners.get(kind) ?? []) await fn({ preventDefault() {}, target: this });
  }
}
function fixture(algorithm = 'sha1') {
  const r = rig(algorithm);
  const nodes = new Map([...html.matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>/g)].map(match => [match[2], new Element(match[1])]));
  for (const [id, value] of Object.entries({ format: algorithm, namespace: 'branches', 'page-size': '50', operation: 'create',
    'history-encoding': 'text', 'history-limit': '50', 'history-format': '' })) nodes.get(id).value = value;
  const doc = { getElementById: id => nodes.get(id), createElement: tag => new Element(tag) };
  const events = { callbacks: new Map(), addEventListener(name, fn) { this.callbacks.set(name, fn); } };
  const app = mountBranches(doc, { client: r.client, events });
  return { ...r, app, doc, events, el: id => nodes.get(id) };
}
async function connected(algorithm = 'sha1') {
  const s = fixture(algorithm); s.el('token').value = token; await s.el('connect').fire(); return s;
}
function refsPage(algorithm, rows) {
  return { ...scope(algorithm), type: 'source_refs', namespace: 'branches', cursor_encoding: 'hex', source_head: page(algorithm).source_head,
    snapshot_token: page(algorithm).snapshot_token, after: null, limit: 50, next_after: null, read_only: true,
    transaction_created: false, published: false, direct_refs_only: true, refs: rows };
}
const row = (name, algorithm = 'sha1', digit = 'a') => ({ ref: name, ref_hex: refHex(name), object_id: oid(algorithm, digit) });

for (const algorithm of ['sha1', 'sha256']) test(`${algorithm}: shipped branches page queries a deleted name and renders exact source coordinates`, async () => {
  const s = await connected(algorithm);
  assert.equal(s.calls.length, 0); assert.equal(s.el('token').value, '');
  s.el('history-ref').value = ref; await s.el('history-load').fire();
  assert.equal(s.calls.length, 1); assert.match(s.calls[0].url, /\/api\/v1\/source\/ref-history$/);
  assert.equal(new URLSearchParams(s.calls[0].body).has('object_format'), false);
  assert.equal(s.el('history-entries').children.length, 3);
  assert.match(s.el('history-entries').textContent, /Deleted.*decision 12/); assert.match(s.el('history-entries').textContent, /Created.*decision 3/);
  assert.ok(s.el('history-entries').textContent.includes(oid(algorithm, 'b')));
  for (const text of [ref, refHex(ref), page(algorithm).snapshot_token, 'Source generation 12', scope(algorithm).repository_incarnation, algorithm]) assert.ok(s.el('history-snapshot').textContent.includes(text));
  assert.match(s.el('history-state').textContent, /End of visible native history/);
  assert.equal(s.el('history-more').disabled, true); assert.equal(s.client.pending, null); assert.equal(s.client.page, null);
  assert.equal(s.el('send').disabled, true);
});

test('a listed reference opens history with its exact bytes without preparing a branch mutation', async () => {
  const s = await connected('sha256'), selected = row('refs/heads/main', 'sha256');
  s.responses.push(json(refsPage('sha256', [selected]))); await s.el('load').fire();
  s.responses.push(json(page('sha256', { reference_hex: selected.ref_hex })));
  await s.el('refs').children[0].children.find(child => child.tagName === 'BUTTON').fire();
  assert.equal(s.el('history-ref').value, selected.ref); assert.equal(s.el('history-format').value, 'sha256');
  assert.equal(new URLSearchParams(s.calls[1].body).get('ref'), selected.ref);
  assert.equal(s.client.knownRefs.length, 1); assert.equal(s.client.page.type, 'source_refs'); assert.equal(s.client.pending, null);
  assert.equal(s.el('confirm-send').checked, false);
});

test('a listed byte-only name opens exact hex history and never becomes replacement Unicode', async () => {
  const s = await connected(), raw = refHex('refs/heads/byte-') + 'ff';
  s.responses.push(json(refsPage('sha1', [{ ref: null, ref_hex: raw, object_id: oid('sha1', 'a') }]))); await s.el('load').fire();
  s.responses.push(json(page('sha1', { reference_hex: raw })));
  await s.el('refs').children[0].children.find(child => child.tagName === 'BUTTON').fire();
  assert.equal(s.el('history-encoding').value, 'hex'); assert.equal(s.el('history-ref').value, raw);
  assert.equal(s.el('history-ref').maxLength, 2048);
  assert.equal(new URLSearchParams(s.calls[1].body).get('ref_hex'), raw); assert.equal(new URLSearchParams(s.calls[1].body).has('ref'), false);
  assert.match(s.el('history-snapshot').textContent, /Byte-only reference/); assert.ok(s.el('history-snapshot').textContent.includes(raw));
  assert.ok(!s.el('history-snapshot').textContent.includes('\ufffd'));
});

test('next page uses the original query even after reference, encoding, format and limit controls change', async () => {
  const s = await connected(); s.el('history-ref').value = ref; s.el('history-limit').value = '2';
  s.responses.push(json(page('sha1', { entries: changes().slice(0, 2), next_before_decision: '9', history_complete: false })));
  await s.el('history-load').fire(); assert.equal(s.el('history-more').disabled, false);
  s.el('history-ref').value = refHex('refs/heads/other'); s.el('history-encoding').value = 'hex';
  s.el('history-limit').value = '100'; s.el('history-format').value = 'sha256';
  s.responses.push(json(page('sha1', { entries: changes().slice(2) }))); await s.el('history-more').fire();
  const body = new URLSearchParams(s.calls[1].body);
  assert.equal(body.get('ref'), ref); assert.equal(body.get('limit'), '2'); assert.equal(body.get('object_format'), 'sha1');
  assert.equal(body.get('expected_head'), page().snapshot_token); assert.equal(body.get('before_decision'), '9');
  assert.equal(s.el('history-more').disabled, true); assert.match(s.el('history-entries').textContent, /Created/);
  assert.ok(s.el('history-snapshot').textContent.includes(ref));
});

test('snapshot conflicts visibly retire paging and do not silently reopen at a new head', async () => {
  const s = await connected(); s.el('history-ref').value = ref; s.el('history-limit').value = '2';
  s.responses.push(json(page('sha1', { entries: changes().slice(0, 2), next_before_decision: '9', history_complete: false })));
  await s.el('history-load').fire(); const observed = s.el('history-entries').textContent;
  s.responses.push(json({ error: 'source_snapshot_moved' }, 409)); await s.el('history-more').fire();
  assert.equal(s.calls.length, 2); assert.equal(s.el('history-more').disabled, true);
  assert.equal(s.el('history-entries').textContent, observed); assert.match(s.el('history-state').textContent, /older observation/);
  assert.match(s.el('status').textContent, /Load a fresh/);
});

test('empty, hidden and absent history use the same non-oracular message', async () => {
  const s = await connected(); s.el('history-ref').value = 'refs/heads/unknown';
  s.responses.push(json(page('sha1', { reference_hex: refHex('refs/heads/unknown'), entries: [] }))); await s.el('history-load').fire();
  assert.equal(s.el('history-entries').children.length, 0); assert.equal(s.el('history-more').disabled, true);
  assert.match(s.el('history-state').textContent, /No visible changes/); assert.match(s.el('history-state').textContent, /not distinguished/);
  assert.ok(!s.el('history-state').textContent.includes('does not exist'));
});

test('hostile and directional reference labels remain inert, escaped and exact-byte identified', async () => {
  for (const reference of ['refs/heads/<script>alert(1)</script>', 'refs/heads/a\u202eb', 'refs/heads/e\u0301']) {
    const s = await connected(); s.el('history-ref').value = reference;
    s.responses.push(json(page('sha1', { reference_hex: refHex(reference) }))); await s.el('history-load').fire();
    assert.ok(s.el('history-snapshot').textContent.includes(refHex(reference)));
    assert.ok(!s.el('history-snapshot').textContent.includes('\u202e'));
    if (reference.includes('\u202e')) assert.ok(s.el('history-snapshot').textContent.includes('\\u202e'));
    const walk = node => [node, ...node.children.flatMap(walk)];
    assert.ok(walk(s.el('history-entries')).every(node => !['A', 'SCRIPT'].includes(node.tagName)));
  }
});

test('u64 values are displayed verbatim, without unsafe numeric conversions', async () => {
  const s = await connected(); s.el('history-ref').value = ref;
  const exact = '18446744073709551615';
  s.responses.push(json(page('sha1', { source_generation: exact, entries: [change(exact, exact, null, oid('sha1', 'a'))] })));
  await s.el('history-load').fire(); assert.ok(s.el('history-snapshot').textContent.includes(exact));
  assert.ok(s.el('history-entries').textContent.includes(`decision ${exact}; repository sequence ${exact}`));
});

test('invalid manual input and scoped-read refusals leave no misleading history', async () => {
  const s = await connected(); s.el('history-ref').value = 'HEAD'; await s.el('history-load').fire();
  assert.equal(s.calls.length, 0); assert.equal(s.el('history-entries').children.length, 0);
  s.el('history-ref').value = ref; s.responses.push(json({ error: 'forbidden' }, 403)); await s.el('history-load').fire();
  assert.equal(s.calls.length, 1); assert.match(s.el('status').textContent, /requires repository Read/);
  assert.equal(s.el('history-entries').children.length, 0); assert.equal(s.el('history-more').disabled, true);
});

for (const action of ['disconnect', 'cancel']) test(`${action} clears exact names and history and fences late reads`, async () => {
  const s = await connected(); s.el('history-ref').value = ref; let release;
  s.responses.push(() => new Promise(resolve => { release = resolve; }));
  const reading = s.el('history-load').fire(); await Promise.resolve(); await s.el(action).fire();
  release(json(page())); await reading;
  assert.equal(s.client.historyPage, null); assert.equal(s.el('history-ref').value, '');
  assert.equal(s.el('history-entries').textContent, ''); assert.match(s.el('history-snapshot').textContent, /No selected/);
  assert.equal(s.el('history-more').disabled, true);
  assert.match(s.el('status').textContent, action === 'disconnect' ? /Disconnected/ : /cleared/);
});

test('page exit clears history while preserving an outstanding mutation responsibility', async () => {
  const s = await connected(); s.responses.push(json(refsPage('sha1', [row('refs/heads/main'), row('refs/heads/topic', 'sha1', 'b')])));
  await s.el('load').fire(); s.el('history-ref').value = ref; await s.el('history-load').fire();
  s.el('selected').value = 'refs/heads/topic'; s.el('operation').value = 'delete'; s.app.render(); await s.el('prepare').fire();
  const pending = s.client.pending; assert.ok(pending); assert.equal(s.el('history-load').disabled, true);
  await assert.rejects(s.client.readHistory({ ref }), /original saved request/); assert.equal(s.calls.length, 2);
  s.events.callbacks.get('pagehide')(); assert.equal(s.client.pending.key, pending.key);
  assert.equal(s.client.connected, false); assert.equal(s.client.historyPage, null); assert.equal(s.el('history-ref').value, '');
});

test('shipped UI states disclosure and retention limits without presenting a restore action', () => {
  assert.match(html, /Narrow source-history-read and sponsored credentials do not grant access/);
  assert.match(html, /Old object IDs do not grant object access or permission to restore/);
  assert.match(html, /do not guarantee that an old object is retained/);
  assert.match(html, /id="history-ref"/); assert.match(html, /id="history-encoding"/);
  const script = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/ref-history-view.mjs', import.meta.url), 'utf8');
  for (const forbidden of ['innerHTML', 'localStorage', 'sessionStorage', 'document.write']) assert.ok(!script.includes(forbidden));
  assert.ok(!script.includes("node('a'"));
});
