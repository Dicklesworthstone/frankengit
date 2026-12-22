// Actual queue controller/client with DOM and fetch doubles. Native queue
// admission and real-browser behavior require their separate live suites.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mountQueues } from '../../crates/fgit-node/src/smart_http/server/browser/queues-view.mjs';
import { token, actor, ids, head, hex, json, webcrypto, deferred, row, data, show as prShow } from './pulls-fixtures.mjs';
import { queueFixture, queueRebaseFixture, candidatePublication } from './queues-candidate-fixtures.mjs';

const html = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/queues.html', import.meta.url), 'utf8');
const source = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/queues-view.mjs', import.meta.url), 'utf8');
const refs = (name, value) => ({ [name]: value, [`${name}_hex`]: hex(value) });
function queue(number = 7, extra = {}) {
  return { number, ...refs('target_ref', 'refs/heads/main'), version: 3, entries: [
    { pull_request: 1, ...refs('source_ref', 'refs/heads/topic'), head_tip: 'a'.repeat(40), enqueued_by: actor, priority: 10, enqueued_version: 1 },
    { pull_request: 2, ...refs('source_ref', 'refs/heads/next'), head_tip: 'c'.repeat(40), enqueued_by: actor, priority: 0, enqueued_version: 2 },
  ], order: [1, 2], active_batch: null, ...extra };
}
const page = (extra = {}) => ({ ...ids, type: 'merge_queue_page', source_head: 'head-id', snapshot_token: head,
  after: 0, limit: 20, next_after: null, queues: [queue()], complete: true, ...extra });
const show = (extra = {}) => ({ ...ids, type: 'merge_queue', source_head: 'head-id', snapshot_token: head,
  number: 7, found: true, version: 3, queue: queue(), complete: true, ...extra });
function publication(pending, extra = {}) {
  const f = pending.fields, ref = (name, value) => {
    let text = null;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(value, 'hex')); } catch { /* Native byte refs have no text alias. */ }
    return { [name]: text, [`${name}_hex`]: value };
  };
  let action = { name: pending.action };
  if (['enqueue', 'land', 'land-candidate', 'land-squash'].includes(pending.action)) action = { ...action, pull_request: f.pull_request,
    expected_pull_request_version: f.expected_pull_request_version, ...ref('source_ref', f.source_ref_hex),
    expected_source_tip: f.expected_source_tip, expected_target_tip: f.expected_target_tip,
    ...(pending.action === 'enqueue' ? { priority: f.priority } : { method: pending.action === 'land-squash' ? 'squash' : pending.action === 'land-candidate' ? 'merge-commit' : 'fast-forward-only', expected_policy_epoch: f.expected_policy_epoch }),
    ...(['land-candidate', 'land-squash'].includes(pending.action) ? { merge_base: f.merge_base, expected_commit: f.expected_commit } : {}) };
  else if (pending.action === 'dequeue') Object.assign(action, { pull_request: f.pull_request, reason: f.reason });
  else action.order = f.entry;
  return { ...ids, object_format: pending.scope.format, type: 'merge_queue_publication', principal_id: actor,
    number: pending.number, ...ref('target_ref', f.target_ref_hex), expected_version: f.expected_version,
    proposed_action: action, tx_id: 'queue-transaction', decision_sequence: 5, outcome: 'committed', committed: true,
    repository_commit_id: 'queue-rcr', refusal_record_id: null, refusal_code: null,
    refs_changed: ['land', 'land-candidate', 'land-squash'].includes(pending.action), delivery_acknowledged: null, historical_outcome: true, complete: true, ...extra };
}
const outcome = (extra = {}) => ({ ...ids, type: 'transaction_outcome', principal_id: actor,
  selector: 'transaction', command_index: null, state: 'undecided', terminal: false,
  transaction: { tx_id: 'queue-transaction', seal_id: 'seal', request_schema: 'native-command-v1', canonical_request_digest: { algorithm: 1, hex: 'a'.repeat(64) } },
  decision: null, read_only: true, request_reexecuted: false, absence_proves_non_commit: false, session_completeness_established: false, ...extra });

class Element {
  constructor(tag = 'div') { this.tagName = tag; this.children = []; this.listeners = new Map(); this.value = ''; this.text = ''; this.files = []; this.checked = false; this.disabled = false; }
  set textContent(value) { this.text = String(value); this.children = []; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
  set innerHTML(_) { assert.fail('Queue view must not use an executable HTML sink'); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.text = ''; this.children = children; }
  addEventListener(name, callback) { const handlers = this.listeners.get(name) ?? []; handlers.push(callback); this.listeners.set(name, handlers); }
  fire(name, extra = {}) {
    const event = { defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...extra };
    for (const handler of this.listeners.get(name) ?? []) handler(event);
    return event;
  }
}
const digests = new Set();
const cryptoImpl = { getRandomValues: value => webcrypto.getRandomValues(value), subtle: { digest(...args) {
  const promise = webcrypto.subtle.digest(...args); digests.add(promise);
  promise.then(() => digests.delete(promise), () => digests.delete(promise)); return promise;
} } };
async function settled() { for (let i = 0; i < 20; i += 1) { await Promise.all([...digests]); await new Promise(setImmediate); } }
function buttons(root) { return root.children.flatMap(child => [...(child.tagName === 'button' ? [child] : []), ...buttons(child)]); }
function click(root, prefix) { const found = buttons(root).find(button => button.textContent.startsWith(prefix)); assert.ok(found, `button ${prefix}`); found.fire('click'); }
function file(input, serialized) { const bytes = new TextEncoder().encode(serialized); input.files = [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }]; }
function harness(respond = () => null) {
  const nodes = Object.fromEntries([...html.matchAll(/<([a-z]+)\b[^>]*\bid="([^"]+)"[^>]*>/g)].map(match => {
    const node = new Element(match[1]); node.value = /\bvalue="([^"]*)"/.exec(match[0])?.[1] ?? ''; return [match[2], node];
  }));
  const lifecycle = new Element(), document = { getElementById: id => nodes[id], createElement: tag => new Element(tag), defaultView: lifecycle };
  const calls = [], downloads = [];
  let app;
  const fetchImpl = async (url, options) => {
    const call = { url: String(url), ...options }; calls.push(call);
    const response = await respond(call, app); if (response !== null && response !== undefined) return response;
    const parsed = new URL(url), path = parsed.pathname;
    if (path.endsWith('/queues')) return json(page({ after: Number(parsed.searchParams.get('after')), limit: Number(parsed.searchParams.get('limit')) }));
    if (path.endsWith('/queues/7')) return json(show());
    if (/\/pulls\/[0-9]+$/.test(path)) {
      const number = Number(path.split('/').at(-1));
      return json(prShow({ number, pull_request: row(number, { version: 4 }) }));
    }
    if (path.endsWith('/outcomes')) return json(outcome());
    if (options.method === 'POST' && app.client.pending) return json(publication(app.client.pending));
    throw new Error(`Unexpected queue test request ${path}`);
  };
  app = mountQueues(document, { href: 'https://forge.example/team/repo.git/ui/queues/', fetchImpl, cryptoImpl,
    downloadImpl: (name, contents) => downloads.push({ name, contents }) });
  const connect = async (secret = token) => { nodes.token.value = secret; nodes.connection.fire('submit'); await settled(); };
  const open = async () => { click(nodes['queue-list'], 'Queue #7'); await settled(); };
  const action = async value => { nodes['queue-action'].value = value; nodes['queue-action'].fire('change'); await settled(); };
  const enqueue = async () => {
    await action('enqueue');
    nodes['pull-number'].value = '3'; nodes['pull-version'].value = '4'; nodes['source-ref'].value = 'refs/heads/other';
    nodes['source-tip'].value = 'd'.repeat(40); nodes['target-tip'].value = 'b'.repeat(40); nodes.priority.value = '8';
    nodes['queue-change'].fire('submit'); await settled();
  };
  const send = async () => { nodes.confirm.checked = true; nodes.confirm.fire('change'); nodes.send.fire('click'); await settled(); };
  return { nodes, app, calls, downloads, lifecycle, connect, open, action, enqueue, send };
}

test('shipped page mounts all controls with scoped static paths and an inert snapshot-bound queue', async () => {
  const h = harness(); await h.connect();
  assert.equal(h.nodes.token.value, ''); assert.equal(h.app.client.connected, true);
  assert.match(h.nodes['queue-list'].textContent, /Queue #7.*refs\/heads\/main/);
  assert.match(h.nodes['queue-list'].textContent, /head PR #1/);
  assert.equal(h.calls.length, 1); assert.equal(h.calls[0].method, 'GET');
  assert.equal(h.calls[0].headers['Idempotency-Key'], undefined);
  assert.equal(h.calls[0].credentials, 'omit'); assert.equal(h.calls[0].redirect, 'error');
  assert.ok(html.includes('href="./browser.css"')); assert.ok(html.includes('src="./queues-view.mjs"'));
  assert.equal(html.includes('value="pause"'), false); assert.equal(source.includes('innerHTML'), false);
  await h.open();
  assert.equal(new URL(h.calls[1].url).searchParams.get('expected_head'), head);
  assert.match(h.nodes.selected.textContent, /1\. PR #1 · queue head/);
  assert.match(h.nodes.selected.textContent, /2\. PR #2/);
  assert.match(h.nodes.selected.textContent, new RegExp('a'.repeat(40)));
  assert.equal(h.nodes['queue-version'].value, '3'); assert.equal(h.nodes['queue-order'].value, '1\n2');
});

test('queue paging retains its exact head and cursor instead of refreshing implicitly', async () => {
  let lists = 0;
  const h = harness(call => new URL(call.url).pathname.endsWith('/queues') ? json(++lists === 1
    ? page({ limit: 5, queues: [1, 4, 7, 11, 20].map(number => queue(number)), next_after: 20 })
    : page({ limit: 5, after: 20, queues: [], next_after: null })) : null);
  h.nodes['page-limit'].value = '5'; await h.connect(); click(h.nodes.paging, 'Next queue page'); await settled();
  const query = new URL(h.calls.at(-1).url).searchParams;
  assert.equal(query.get('after'), '20'); assert.equal(query.get('expected_head'), head); assert.equal(query.get('limit'), '5');
  assert.match(h.nodes['queue-list'].textContent, /No queues/); assert.equal(h.app.page.head, head);
});

test('stale and hidden queue responses never remain selected or provide a landing head', async () => {
  for (const response of [() => json(show({ snapshot_token: `alg:1:${'e'.repeat(64)}` })),
    () => json(show({ found: false, queue: null, version: 0 }), 404), () => json({}, 403)]) {
    const h = harness(call => new URL(call.url).pathname.endsWith('/queues/7') ? response() : null);
    await h.connect(); await h.open();
    assert.equal(h.app.selected?.row ?? null, null); assert.doesNotMatch(h.nodes.selected.textContent, /queue head/);
    await h.action('land'); h.nodes['queue-change'].fire('submit'); await settled();
    assert.equal(h.app.client.pending, null); assert.equal(h.calls.length, 2);
  }
});

test('read-only PR loading pins the queue snapshot and renders hostile titles as inert text', async () => {
  const h = harness(call => /\/pulls\/3\?/.test(call.url) ? json(prShow({ number: 3, pull_request: row(3, {
    version: 4, data: data({ title: '<img onerror=alert(1)>\u202e' }),
  }) })) : null);
  await h.connect(); await h.open(); h.nodes['pull-number'].value = '3'; h.nodes['load-pull'].fire('click'); await settled();
  assert.equal(new URL(h.calls.at(-1).url).searchParams.get('expected_head'), head);
  assert.equal(h.calls.at(-1).headers['Idempotency-Key'], undefined); assert.equal(h.app.client.pending, null);
  assert.equal(h.nodes['pull-version'].value, '4'); assert.equal(h.nodes['source-ref'].value, 'refs/heads/topic');
  assert.match(h.nodes['pull-observation'].textContent, /<img onerror=alert\(1\)>\\u\{202e\}/);
  assert.doesNotMatch(h.nodes['pull-observation'].textContent, /\u202e/);
});

test('manual exact enqueue remains usable without a PR-read grant and never auto-sends', async () => {
  const h = harness(call => new URL(call.url).pathname.includes('/pulls/') ? json({}, 403) : null);
  await h.connect(); await h.open(); h.nodes['pull-number'].value = '3'; h.nodes['load-pull'].fire('click'); await settled();
  assert.equal(h.app.client.connected, true); const before = h.calls.length;
  await h.enqueue(); assert.equal(h.calls.length, before); assert.equal(h.app.client.pending.action, 'enqueue');
  assert.equal(h.app.client.pending.fields.expected_version, 3); assert.equal(h.app.client.pending.fields.expected_pull_request_version, 4);
  assert.equal(h.app.client.pending.fields.priority, 8); assert.equal(h.nodes.send.disabled, true);
  h.nodes.send.fire('click'); await settled(); assert.equal(h.calls.length, before); assert.match(h.nodes.status.textContent, /confirm/);
  h.nodes['source-tip'].value = 'e'.repeat(40); await h.send();
  const form = new URLSearchParams(await h.calls.at(-1).body.text());
  assert.equal(form.get('expected_source_tip'), 'd'.repeat(40)); assert.equal(form.get('expected_incarnation'), ids.repository_incarnation);
  assert.equal(form.get('principal'), null); assert.match(h.nodes.status.textContent, /Canonical committed · enqueue/);
  assert.match(h.nodes.status.textContent, /does not land a PR/); assert.equal(h.app.client.pending, null);
});

test('creating an absent queue requires an explicit target and version zero', async () => {
  const h = harness(call => new URL(call.url).pathname.endsWith('/queues/99')
    ? json(show({ number: 99, found: false, version: 0, queue: null }), 404) : null);
  await h.connect(); h.nodes['show-number'].value = '99'; h.nodes['show-form'].fire('submit'); await settled();
  assert.equal(h.nodes['queue-number'].value, '99'); assert.equal(h.nodes['queue-version'].value, '0');
  assert.equal(h.nodes['target-ref'].value, '');
  await h.enqueue(); assert.equal(h.app.client.pending, null);
  h.nodes['target-ref'].value = 'refs/heads/main'; await h.enqueue();
  assert.equal(h.app.client.pending.number, 99); assert.equal(h.app.client.pending.fields.expected_version, 0);
  assert.equal(h.calls.length, 2);
});

test('dequeue requires an explicit reason and reordering requires the entire selected membership', async () => {
  const h = harness(); await h.connect(); await h.open();
  h.nodes['queue-number'].value = '99'; h.nodes['queue-version'].value = '1'; h.nodes['target-ref'].value = 'refs/heads/manual';
  click(h.nodes.selected, 'Prepare removal of PR #2');
  assert.equal(h.nodes['queue-number'].value, '7'); assert.equal(h.nodes['queue-version'].value, '3');
  assert.equal(h.nodes['target-ref'].value, 'refs/heads/main');
  assert.equal(h.nodes['dequeue-number'].value, '2'); assert.equal(h.nodes['dequeue-reason'].value, '');
  h.nodes['queue-change'].fire('submit'); await settled(); assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /reason/);
  h.nodes['dequeue-reason'].value = 'withdrawn'; h.nodes['queue-change'].fire('submit'); await settled();
  assert.equal(h.app.client.pending.fields.reason, 'withdrawn'); assert.equal(h.app.client.pending.fields.pull_request, 2);
  h.nodes.discard.fire('click'); await settled(); await h.action('reorder');
  for (const order of ['1', '1\n1', '2\n3']) {
    h.nodes['queue-order'].value = order; h.nodes['queue-change'].fire('submit'); await settled();
    assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /every selected queue member/);
  }
  h.nodes['queue-order'].value = '2\n1'; h.nodes['queue-change'].fire('submit'); await settled();
  assert.deepEqual(h.app.client.pending.fields.entry, [2, 1]); assert.equal(h.calls.length, 2);
  await h.send(); assert.deepEqual(new URLSearchParams(await h.calls.at(-1).body.text()).getAll('entry'), ['2', '1']);
  assert.match(h.nodes.status.textContent, /Canonical committed · reorder/);
});

test('fast-forward landing fixes the observed head and requires exact PR and policy inputs', async () => {
  const h = harness(); await h.connect(); await h.open(); h.nodes['queue-number'].value = '99';
  click(h.nodes.selected, 'Prepare fast-forward landing');
  assert.equal(h.nodes['queue-number'].value, '7');
  assert.equal(h.nodes['queue-action'].value, 'land'); assert.equal(h.nodes['pull-number'].value, '1');
  assert.equal(h.nodes['pull-version'].value, ''); assert.equal(h.nodes['target-tip'].value, '');
  assert.equal(h.nodes['policy-epoch'].value, ''); assert.equal(h.nodes.priority.disabled, true);
  h.nodes['load-pull'].fire('click'); await settled(); assert.equal(h.nodes['pull-version'].value, '4');
  h.nodes['queue-change'].fire('submit'); await settled(); assert.equal(h.app.client.pending, null);
  h.nodes['policy-epoch'].value = '9'; h.nodes['pull-number'].value = '2';
  h.nodes['queue-change'].fire('submit'); await settled(); assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /queue head/);
  h.nodes['pull-number'].value = '1'; h.nodes['queue-change'].fire('submit'); await settled();
  assert.equal(h.app.client.pending.action, 'land'); assert.equal(h.app.client.pending.fields.expected_policy_epoch, 9);
  assert.equal(h.calls.length, 3); assert.match(h.nodes.status.textContent, /No branch has moved/);
  await h.send(); const form = new URLSearchParams(await h.calls.at(-1).body.text());
  assert.ok(h.calls.at(-1).url.endsWith('/queues/7/land')); assert.equal(form.get('priority'), null);
  assert.equal(form.get('expected_policy_epoch'), '9'); assert.equal(form.get('expected_source_tip'), 'a'.repeat(40));
  assert.match(h.nodes.status.textContent, /Canonical committed · land/);
  assert.match(h.nodes.status.textContent, /target update and PR merge together/);
});

test('native byte references remain exact through queue display, manual enqueue and publication', async () => {
  const target = hex('refs/heads/') + 'ff', native = queue(7, { target_ref: null, target_ref_hex: target });
  const h = harness(call => {
    const path = new URL(call.url).pathname;
    if (path.endsWith('/queues')) return json(page({ queues: [native] }));
    if (path.endsWith('/queues/7')) return json(show({ queue: native }));
    return null;
  });
  await h.connect(); await h.open();
  assert.equal(h.nodes['target-kind'].value, 'hex'); assert.equal(h.nodes['target-ref'].value, target);
  assert.match(h.nodes.selected.textContent, /Native reference bytes/);
  await h.enqueue(); assert.equal(h.app.client.pending.fields.target_ref_hex, target); await h.send();
  assert.equal(new URLSearchParams(await h.calls.at(-1).body.text()).get('target_ref_hex'), target);
  assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /Canonical committed/);
});

test('a changed target, moved queued PR, or busy queue cannot become a prepared landing', async () => {
  for (const mode of ['target', 'source', 'batch']) {
    const h = harness(call => {
      if (mode === 'batch' && new URL(call.url).pathname.endsWith('/queues/7')) return json(show({ queue: queue(7, { active_batch: 'f'.repeat(64) }) }));
      if (mode === 'source' && new URL(call.url).pathname.endsWith('/pulls/1')) return json(prShow({ pull_request: row(1, { data: data({ source_tip: 'e'.repeat(40) }) }) }));
      return null;
    });
    await h.connect(); await h.open(); await h.action('land');
    if (mode === 'target') h.nodes['target-ref'].value = 'refs/heads/other';
    h.nodes['load-pull'].fire('click'); await settled(); h.nodes['policy-epoch'].value = '9';
    h.nodes['queue-change'].fire('submit'); await settled(); assert.equal(h.app.client.pending, null);
    assert.equal(h.calls.some(call => call.method === 'POST'), false);
  }
});

test('a native terminal refusal settles visibly while malformed successes retain original custody', async () => {
  for (const mode of ['refusal', 'malformed']) {
    const h = harness((call, app) => call.method === 'POST' ? mode === 'refusal'
      ? json(publication(app.client.pending, { outcome: 'refused', committed: false, repository_commit_id: null,
        refusal_record_id: 'refusal', refusal_code: 'Conflict', refs_changed: false }), 409)
      : json(publication(app.client.pending, { expected_version: 55 })) : null);
    await h.connect(); await h.open(); await h.enqueue(); const key = h.app.client.pending.key; await h.send();
    if (mode === 'refusal') { assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /Canonical refused/); }
    else { assert.equal(h.app.client.pending.key, key); assert.match(h.nodes.status.textContent, /Outcome remains unknown/); }
  }
});

test('response loss keeps body and key across edits, private receipt export, reload and explicit retry', async () => {
  const h = harness(call => call.method === 'POST' ? Promise.reject(new TypeError('response lost')) : null);
  await h.connect(); await h.open(); await h.enqueue(); await h.send();
  const pending = h.app.client.pending, first = h.calls.at(-1);
  assert.equal(pending.state, 'unknown'); assert.equal(h.nodes.discard.disabled, true);
  assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
  h.nodes['receipt-download'].fire('click'); await settled(); const receipt = h.downloads[0].contents;
  assert.equal(receipt.includes(token), false); assert.equal(h.nodes.prepare.disabled, true);
  const restored = harness(); await restored.connect(); const before = restored.calls.length;
  file(restored.nodes['receipt-import-file'], receipt); restored.nodes['receipt-import'].fire('submit'); await settled();
  assert.equal(restored.calls.length, before); assert.equal(restored.app.client.pending.key, pending.key);
  assert.equal(restored.nodes.confirm.checked, false); assert.equal(restored.nodes.send.disabled, true);
  restored.nodes['source-tip'].value = 'e'.repeat(40); await restored.send();
  const retry = restored.calls.at(-1);
  assert.equal(retry.url, first.url); assert.equal(retry.headers['Idempotency-Key'], first.headers['Idempotency-Key']);
  assert.equal(await retry.body.text(), await first.body.text()); assert.equal(restored.app.client.pending, null);
});

test('recovery-only connection imports under a rotated credential and never reads or sends', async () => {
  const original = harness(); await original.connect(); await original.open(); await original.enqueue();
  original.nodes['receipt-download'].fire('click'); await settled(); const receipt = original.downloads[0].contents;
  const next = harness(); next.nodes['recovery-only'].checked = true; next.nodes['original-principal'].value = actor;
  await next.connect('d'.repeat(64)); assert.equal(next.calls.length, 0); assert.equal(next.app.client.recoveryOnly, true);
  file(next.nodes['receipt-import-file'], receipt); next.nodes['receipt-import'].fire('submit'); await settled();
  assert.equal(next.calls.length, 0); assert.equal(next.nodes.send.disabled, true); assert.equal(next.nodes.prepare.disabled, true);
  assert.equal(next.nodes.refresh.disabled, true); assert.equal(next.nodes.discard.disabled, true);
  next.nodes.confirm.checked = true; next.nodes.send.fire('click'); await settled(); assert.equal(next.calls.length, 0);
  next.nodes.recover.fire('click'); await settled();
  assert.equal(next.calls.length, 1); assert.ok(next.calls[0].url.endsWith('/outcomes')); assert.equal(next.calls[0].body, undefined);
  assert.equal(next.calls[0].headers.Authorization, `Bearer ${'d'.repeat(64)}`);
  assert.equal(next.calls[0].headers['Idempotency-Key'], original.app.client.pending.key);
  assert.equal(next.app.client.pending.state, 'undecided'); assert.match(next.nodes.status.textContent, /Outcome remains unknown/);
});

test('known recovery outcome clears custody without ever resending queue metadata', async () => {
  const h = harness(call => new URL(call.url).pathname.endsWith('/outcomes') ? json(outcome({ state: 'committed', terminal: true,
    decision: { kind: 'committed', decision_sequence: 5, repository_commit_id: 'queue-rcr' } })) : null);
  await h.connect(); await h.open(); await h.enqueue(); h.nodes.recover.fire('click'); await settled();
  assert.equal(h.app.client.pending, null); assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
  assert.ok(h.calls.at(-1).url.endsWith('/outcomes')); assert.equal(h.calls.at(-1).body, undefined);
  assert.match(h.nodes.status.textContent, /Canonical committed · enqueue/);
});

test('disconnect erases private displays and late reads while keeping unresolved request custody', async () => {
  const late = deferred(); let delay = false;
  const h = harness(call => delay && new URL(call.url).pathname.endsWith('/queues') ? late.promise : null);
  await h.connect(); await h.open(); await h.enqueue(); const key = h.app.client.pending.key;
  delay = true; h.nodes['list-form'].fire('submit'); await settled(); h.lifecycle.fire('pagehide');
  late.resolve(json(page())); await settled();
  assert.equal(h.app.client.connected, false); assert.equal(h.app.client.pending.key, key);
  assert.equal(h.nodes.selected.textContent, ''); assert.equal(h.nodes['queue-list'].textContent, '');
  for (const field of ['token', 'source-tip', 'target-tip', 'source-ref', 'queue-order']) assert.equal(h.nodes[field].value, '');
  assert.match(h.nodes.pending.textContent, /Reconnect/); assert.doesNotMatch(h.nodes.pending.textContent, /refs\/heads\/other/);
  assert.equal(h.lifecycle.fire('beforeunload').defaultPrevented, true);
});

test('a cancelled PR read cannot overwrite manually changed queue selection', async () => {
  const late = deferred();
  const h = harness(call => new URL(call.url).pathname.endsWith('/pulls/3') ? late.promise : null);
  await h.connect(); await h.open(); h.nodes['pull-number'].value = '3'; h.nodes['load-pull'].fire('click'); await settled();
  h.nodes['target-ref'].value = 'refs/heads/manual';
  late.resolve(json(prShow({ number: 3, pull_request: row(3) }))); await settled();
  assert.equal(h.nodes['target-ref'].value, 'refs/heads/manual'); assert.equal(h.nodes['pull-version'].value, '');
  assert.match(h.nodes.status.textContent, /selection changed/);
});

test('receipt restoration refuses oversize and malformed UTF-8 files before client interpretation', async () => {
  const h = harness(); await h.connect();
  h.nodes['receipt-import-file'].files = [{ size: 24 * 1024 * 1024 + 1, arrayBuffer() { assert.fail('oversize receipt read'); } }];
  h.nodes['receipt-import'].fire('submit'); await settled(); assert.equal(h.app.client.pending, null);
  h.nodes['receipt-import-file'].files = [{ size: 1, arrayBuffer: async () => Uint8Array.of(255).buffer }];
  h.nodes['receipt-import'].fire('submit'); await settled(); assert.equal(h.app.client.pending, null); assert.equal(h.calls.length, 1);
});

async function candidateDraft(h, action = 'land-candidate') {
  await h.connect(); await h.open(); await h.action(action);
  h.nodes['load-pull'].fire('click'); await settled();
  h.nodes['policy-epoch'].value = '1'; h.nodes['candidate-author'].value = 'Test <test@example.invalid>';
  h.nodes['candidate-committer'].value = 'Test <test@example.invalid>'; h.nodes['candidate-timestamp'].value = '1';
  h.nodes['candidate-message'].value = 'Exact candidate\n';
}
function candidateHarness(f = queueFixture(), extra = () => null) {
  return harness(async (call, app) => {
    const result = await extra(call, app); if (result !== null && result !== undefined) return result;
    if (new URL(call.url).pathname.endsWith('/prepare')) return f.prepared();
    if (new URL(call.url).pathname.endsWith('/inspect')) return json(f.inspection);
    return null;
  });
}
test('queue page executes candidate preparation, displays every native hunk as inert text and stages before explicit send', async () => {
  const f = queueFixture(), before = 'before\n', after = '<script>inert</script>\n';
  f.inspection.comparison.entries = [
    { path_hex: hex('a<script>.txt'), kind: 'modified', before: { mode: 33188, oid: 'c'.repeat(40) }, after: { mode: 33188, oid: 'd'.repeat(40) },
      content: { type: 'text', algorithm: 'myers', additions: 1, deletions: 1, before_bytes: before.length, after_bytes: after.length,
        hunks: [{ old: { byte_start: 0, byte_end: before.length, line_start: 1, line_count: 1 }, new: { byte_start: 0, byte_end: after.length, line_start: 1, line_count: 1 },
          before_hex: hex(before), after_hex: hex(after) }] } },
    { path_hex: hex('binary'), kind: 'modified', before: { mode: 33188, oid: 'c'.repeat(40) }, after: { mode: 33188, oid: 'd'.repeat(40) },
      content: { type: 'binary', before_bytes: 2, after_bytes: 3, body_included: false } },
  ];
  f.inspection.comparison.entry_count = 2;
  const h = candidateHarness(f); await candidateDraft(h);
  assert.equal(h.nodes.prepare.disabled, true); assert.equal(h.nodes['candidate-fields'].hidden, false);
  h.nodes['candidate-prepare'].fire('click'); await settled();
  assert.equal(h.app.client.candidateReady, true); assert.equal(h.app.client.pending, null); assert.equal(h.nodes.prepare.disabled, false);
  assert.match(h.nodes['candidate-report'].textContent, /a<script>\.txt/); assert.ok(h.nodes['candidate-report'].textContent.includes(after));
  assert.match(h.nodes['candidate-report'].textContent, /Hunk 1/); assert.match(h.nodes['candidate-report'].textContent, /Binary content: 2 → 3/);
  assert.equal(h.calls.filter(call => call.headers['Idempotency-Key']).length, 0);
  h.nodes['candidate-bundle-download'].fire('click'); await settled();
  h.nodes['candidate-inspection-download'].fire('click'); await settled();
  h.nodes['candidate-review-download'].fire('click'); await settled();
  assert.deepEqual(h.downloads[0].contents, f.bundle);
  assert.equal(JSON.parse(h.downloads[1].contents).preparation.landing.command_form, f.commandForm);
  assert.equal(JSON.parse(h.downloads[2].contents).schema, 'frankengit-browser-candidate-v1');
  h.nodes['queue-change'].fire('submit'); await settled();
  assert.equal(h.app.client.pending.action, 'land-candidate'); assert.equal(h.calls.filter(call => call.headers['Idempotency-Key']).length, 0);
  h.nodes['receipt-download'].fire('click'); await settled(); assert.equal(JSON.parse(h.downloads.at(-1).contents).request.command_form, f.commandForm);
  await h.send(); assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /atomic|target update and PR merge together/);
});

test('editing candidate metadata clears inspected authority while retained landing bytes and key survive', async () => {
  const h = candidateHarness(); await candidateDraft(h); h.nodes['candidate-prepare'].fire('click'); await settled();
  h.nodes['queue-change'].fire('submit'); await settled(); const pending = h.app.client.pending;
  h.nodes['candidate-message'].value = 'Different'; h.nodes['candidate-message'].fire('input'); await settled();
  assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes['candidate-section'].hidden, true); assert.equal(h.nodes.prepare.disabled, true);
  assert.equal(h.app.client.pending.key, pending.key); assert.equal(h.app.client.pending.body, pending.body);
  h.app.disconnect(); assert.equal(h.app.client.pending.key, pending.key); assert.equal(h.nodes['candidate-message'].value, '');
});

test('queue reconnect clears draft choices while preserving the original staged bytes', async () => {
  const h = harness();
  await h.connect(); await h.open(); await h.enqueue();
  const { key, body } = h.app.client.pending;
  await h.action('land-rebase');
  for (const id of ['source-kind', 'target-kind', 'candidate-message-kind']) h.nodes[id].value = 'hex';
  h.nodes['candidate-profile'].value = 'recursive-path-merge-v1';
  h.nodes['candidate-rebase-profile'].value = 'path-merge-v1';
  h.nodes['candidate-empty'].value = 'drop';
  await h.connect();
  assert.equal(h.app.client.connected, true);
  assert.equal(h.nodes['queue-action'].value, 'enqueue');
  assert.equal(h.nodes.priority.value, '0');
  for (const id of ['source-kind', 'target-kind', 'candidate-message-kind']) assert.equal(h.nodes[id].value, 'text');
  assert.equal(h.nodes['candidate-profile'].value, 'builtin-attributes-v1');
  assert.equal(h.nodes['candidate-rebase-profile'].value, 'builtin-attributes-v1');
  assert.equal(h.nodes['candidate-empty'].value, 'stop');
  assert.equal(h.app.client.pending.key, key); assert.equal(h.app.client.pending.body, body);
  assert.equal(h.app.client.pending.fields.priority, 8);
  assert.equal(h.calls.some(call => call.method === 'POST'), false);
});

test('a rejected queue credential resets the replay draft while a missing grant preserves it', async () => {
  for (const code of [401, 403]) {
    const h = harness(call => new URL(call.url).pathname.includes('/pulls/') ? json({}, code) : null);
    await h.connect(); await h.open(); await h.action('land-rebase');
    h.nodes['candidate-empty'].value = 'drop'; h.nodes['candidate-upstream'].value = 'e'.repeat(40);
    h.nodes['load-pull'].fire('click'); await settled();
    assert.equal(new URL(h.calls.at(-1).url).pathname.endsWith('/pulls/1'), true);
    assert.equal(h.app.client.connected, code === 403);
    assert.equal(h.nodes['candidate-empty'].value, code === 401 ? 'stop' : 'drop');
    assert.equal(h.nodes['candidate-upstream'].value, code === 401 ? '' : 'e'.repeat(40));
    assert.equal(h.calls.some(call => call.method === 'POST'), false);
  }
});

test('queue recursive profile displays and exports real best bases while candidate staging remains explicit', async () => {
  const f = queueFixture(); f.metadata.profile = 'recursive-path-merge-v1';
  f.metadata.recursive_base = { bases: [f.landingFields.merge_base, 'f'.repeat(40)], tree: 'c'.repeat(40) };
  const h = candidateHarness(f); await candidateDraft(h);
  h.nodes['candidate-profile'].value = f.metadata.profile; h.nodes['candidate-profile'].fire('change');
  h.nodes['candidate-prepare'].fire('click'); await settled();
  assert.equal(h.app.client.candidateReady, true); assert.equal(h.app.client.pending, null);
  const prepare = h.calls.find(call => call.url.endsWith('/prepare'));
  assert.equal(new URLSearchParams(prepare.body).get('profile'), 'recursive-path-merge-v1');
  assert.match(h.nodes['candidate-report'].textContent, /Recursive merge preparation/);
  assert.match(h.nodes['candidate-report'].textContent, /Merge profile: recursive-path-merge-v1/);
  assert.match(h.nodes['candidate-report'].textContent, /Real best bases \(2\)/);
  assert.ok(h.nodes['candidate-report'].textContent.includes(f.metadata.recursive_base.tree));
  h.nodes['candidate-inspection-download'].fire('click'); await settled();
  assert.deepEqual(JSON.parse(h.downloads[0].contents).preparation.recursive_base, f.metadata.recursive_base);
  assert.equal(h.calls.some(call => call.url.endsWith('/land-candidate')), false);
  h.nodes['candidate-profile'].value = 'path-merge-v1'; h.nodes['candidate-profile'].fire('change'); await settled();
  assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes.prepare.disabled, true);
});

test('conflicts remain a read-only stop and a failed full inspection never exposes candidate staging', async () => {
  for (const kind of ['conflict', 'incomplete']) {
    const f = queueFixture(), h = candidateHarness(f, call => {
      const path = new URL(call.url).pathname;
      if (kind === 'conflict' && path.endsWith('/prepare')) return json({ ...f.metadata, state: 'conflicted', merge_base: f.landingFields.merge_base,
        candidate: null, bundle: null, landing: null, conflicts: [{ path_hex: '61ff', kind: 'binary', base: null, ours: null, theirs: null }] }, 409);
      if (kind === 'incomplete' && path.endsWith('/inspect')) return json({ ...f.inspection, all_changed_paths: false });
      return null;
    });
    await candidateDraft(h); h.nodes['candidate-prepare'].fire('click'); await settled();
    assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes.prepare.disabled, true); assert.equal(h.app.client.pending, null);
    if (kind === 'conflict') { assert.match(h.nodes['candidate-report'].textContent, /Path bytes: 61ff/); assert.equal(h.calls.some(call => call.url.endsWith('/inspect')), false); }
    else assert.match(h.nodes.status.textContent, /incomplete/);
  }
});

test('cancelling candidate preparation and editing during native inspection reject late view installation', async () => {
  for (const cancel of ['button', 'edit']) {
    const f = queueFixture(), late = deferred(), h = candidateHarness(f, call => call.url.endsWith('/inspect') ? late.promise : null);
    await candidateDraft(h); h.nodes['candidate-prepare'].fire('click'); await settled();
    const call = h.calls.at(-1); assert.ok(call.url.endsWith('/inspect'));
    if (cancel === 'button') h.nodes['cancel-read'].fire('click');
    else { h.nodes['candidate-message'].value = 'Edited during read'; h.nodes['candidate-message'].fire('input'); }
    assert.equal(call.signal.aborted, true); late.resolve(json(f.inspection)); await settled();
    assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes['candidate-section'].hidden, true); assert.equal(h.app.client.pending, null);
    assert.equal(h.nodes.refresh.disabled, false); assert.equal(h.nodes['candidate-prepare'].disabled, false);
    if (cancel === 'button') assert.match(h.nodes.status.textContent, /Read cancelled/);
  }
});

test('obsolete candidate completion refreshes controls without clearing a newer read or disconnected state', async () => {
  for (const next of ['read', 'disconnect']) {
    const f = queueFixture(), inspection = deferred(), queued = deferred(); let blockQueue = false;
    const h = candidateHarness(f, call => {
      if (call.url.endsWith('/inspect')) return inspection.promise;
      if (blockQueue && new URL(call.url).pathname.endsWith('/queues/7')) return queued.promise;
      return null;
    });
    await candidateDraft(h); h.nodes['candidate-prepare'].fire('click'); await settled();
    h.nodes['cancel-read'].fire('click');
    if (next === 'disconnect') h.app.disconnect();
    else { blockQueue = true; h.nodes['show-number'].value = '7'; h.nodes['show-form'].fire('submit'); await settled(); }
    const status = h.nodes.status.textContent;
    inspection.resolve(json(f.inspection)); await settled();
    assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes.status.textContent, status);
    assert.equal(h.nodes.refresh.disabled, true);
    if (next === 'read') {
      assert.equal(h.nodes['cancel-read'].disabled, false);
      queued.resolve(json(show())); await settled();
      assert.equal(h.nodes.refresh.disabled, false); assert.equal(h.nodes['cancel-read'].disabled, true);
    } else {
      assert.equal(h.app.client.connected, false); assert.equal(h.nodes['candidate-prepare'].disabled, true);
      assert.equal(h.nodes['cancel-read'].disabled, true);
    }
  }
});


test('queue page explicitly prepares, inspects and lands a squash with the original method retained', async () => {
  const f = queueFixture('sha1', false, 'squash'), h = candidateHarness(f);
  assert.ok(html.includes('value="land-squash"'));
  await candidateDraft(h, 'land-squash');
  assert.equal(h.nodes['candidate-fields'].hidden, false);
  assert.equal(h.nodes['candidate-prepare'].disabled, false);
  assert.equal(h.nodes.prepare.disabled, true);
  h.nodes['candidate-prepare'].fire('click'); await settled();
  assert.equal(h.app.client.candidateReady, true);
  assert.equal(h.app.client.candidate.method, 'squash');
  assert.match(h.nodes['candidate-report'].textContent, /inspected squash commit/);
  assert.equal(new URLSearchParams(h.calls.find(call => call.url.endsWith('/prepare')).body).get('method'), 'squash');
  assert.deepEqual(h.app.client.candidate.inspection.parents, [f.fields.expected_target_tip]);
  h.nodes['queue-change'].fire('submit'); await settled();
  const pending = h.app.client.pending;
  assert.equal(pending.action, 'land-squash');
  assert.equal(h.calls.some(call => call.headers['Idempotency-Key']), false);
  h.nodes['receipt-download'].fire('click'); await settled();
  assert.equal(JSON.parse(h.downloads.at(-1).contents).request.action, 'land-squash');
  await h.action('land-candidate');
  assert.equal(h.app.client.candidateReady, false);
  assert.equal(h.app.client.pending.key, pending.key);
  await h.send();
  assert.ok(h.calls.at(-1).url.endsWith('/queues/7/land-squash'));
  assert.match(h.nodes.status.textContent, /Canonical committed · land-squash/);
  assert.equal(h.app.client.pending, null);
});

test('switching a queue candidate method invalidates inspection before any landing can be staged', async () => {
  const h = candidateHarness(); await candidateDraft(h);
  h.nodes['candidate-prepare'].fire('click'); await settled();
  assert.equal(h.app.client.candidateReady, true);
  await h.action('land-squash');
  assert.equal(h.app.client.candidateReady, false);
  assert.equal(h.nodes.prepare.disabled, true);
  h.nodes['queue-change'].fire('submit'); await settled();
  assert.equal(h.app.client.pending, null);
  assert.equal(h.calls.some(call => call.headers['Idempotency-Key']), false);
});

function rebaseHarness(f = queueRebaseFixture(), extra = () => null) {
  const h = harness(async (call, app) => {
    const changed = await extra(call, app); if (changed != null) return changed;
    const path = new URL(call.url).pathname;
    if (path.endsWith('/queues')) return json(f.page);
    if (path.endsWith('/queues/7')) return json(f.show);
    if (path.endsWith('/pulls/1')) return json(prShow({ object_format: f.scope.format,
      pull_request: row(1, { version: 4, data: data({ ...f.refs, object_format: f.scope.format,
        source_tip: f.fields.expected_source_tip, target_tip: f.fields.expected_target_tip }) }) }));
    if (path.endsWith('/prepare-rebase')) return f.prepared();
    if (path.endsWith('/inspect-rebase')) return json(f.inspection);
    if (path.endsWith('/land-rebase')) return json(candidatePublication(app.client.pending));
    return null;
  });
  const select = async () => {
    await h.connect(); await h.open(); click(h.nodes.selected, 'Prepare rebase series'); await settled();
    h.nodes['load-pull'].fire('click'); await settled(); h.nodes['policy-epoch'].value = '1';
  };
  const prepare = async () => {
    await select(); h.nodes['candidate-upstream'].value = f.commitMetadata.upstream;
    h.nodes['candidate-committer'].value = f.commitMetadata.committer; h.nodes['candidate-timestamp'].value = String(f.commitMetadata.timestamp);
    h.nodes['candidate-prepare'].fire('click'); await settled();
  };
  return { ...h, f, select, prepareRebase: prepare };
}

test('queue page prepares and displays actual authors, messages, ordered parents and temporary changes for a complete rebase', async () => {
  for (const algorithm of ['sha1', 'sha256']) for (const raw of [false, true]) {
    const h = rebaseHarness(queueRebaseFixture(algorithm, raw)); await h.prepareRebase();
    assert.equal(h.nodes['queue-action'].value, 'land-rebase'); assert.equal(h.nodes['candidate-rebase-fields'].hidden, false);
    assert.equal(h.nodes['candidate-merge-fields'].disabled, true); assert.equal(h.nodes['candidate-import-fields'].disabled, false);
    assert.equal(h.app.client.candidateReady, true); assert.equal(h.nodes.prepare.disabled, false); assert.equal(h.app.client.pending, null);
    const shown = h.nodes['candidate-report'].textContent;
    assert.match(shown, /inspected rebase series \(2 commits\)/);
    assert.ok(shown.includes('Merge profile: ' + h.f.metadata.merge_profile));
    assert.match(shown, /author Author <author@example.invalid> 1 \+0000/);
    assert.match(shown, /committer Maintainer <maintainer@example.invalid> 7 \+0000/);
    assert.match(shown, /Add protected configuration/); assert.match(shown, /Remove temporary configuration/);
    for (const step of h.f.inspection.commits) { assert.ok(shown.includes(step.commit)); assert.ok(shown.includes(`Parent: ${step.parent}`)); }
    assert.match(shown, /added: protected\/settings/); assert.match(shown, /deleted: protected\/settings/);
    assert.match(shown, /Original source compared with the final rebased candidate/); assert.match(shown, /No changed paths in this comparison/);
    assert.ok(shown.includes(h.f.refs.source_ref_hex)); assert.ok(shown.includes(h.f.refs.target_ref_hex));
    const preparation = h.calls.find(c => c.url.endsWith('/prepare-rebase')), command = new URLSearchParams(preparation.body);
    assert.equal(command.has('author'), false); assert.equal(command.has('message'), false);
    assert.equal(h.calls.some(c => c.headers['Idempotency-Key']), false);
    h.nodes['candidate-inspection-download'].fire('click'); await settled();
    const report = JSON.parse(h.downloads.at(-1).contents);
    assert.equal(report.method, 'rebase'); assert.equal(report.queue_snapshot, h.f.page.snapshot_token);
    assert.deepEqual(report.landing_guards, h.f.landingFields); assert.deepEqual(report.inspection.commits, h.f.inspection.commits);
    h.nodes['queue-change'].fire('submit'); await settled(); assert.equal(h.app.client.pending.action, 'land-rebase');
    assert.equal(h.calls.some(c => c.headers['Idempotency-Key']), false);
    await h.send(); assert.equal(h.app.client.pending, null); assert.match(h.nodes.status.textContent, /Canonical committed · land-rebase/);
  }
});

test('queue rebase conflict and empty stops disclose provisional work and never expose a staged candidate', async () => {
  for (const state of ['conflicted', 'became_empty']) {
    const f = queueRebaseFixture(), stopped = { ...f.metadata, state, candidate_commit: null, root_tree: null, bundle: null,
      series_complete: false, provisional_steps: true, steps: f.metadata.steps.slice(0, 1), step_count: 1,
      stopped_commit: f.metadata.steps[1].original, conflicts: state === 'conflicted'
        ? [{ path_hex: hex('<script>conflict</script>'), kind: 'content', base: null, ours: null, theirs: null }] : [] };
    const h = rebaseHarness(f, c => c.url.endsWith('/prepare-rebase') ? json(stopped, 409) : null); await h.prepareRebase();
    assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes.prepare.disabled, true);
    assert.match(h.nodes['candidate-report'].textContent, /1 provisional steps completed/);
    assert.ok(h.nodes['candidate-report'].textContent.includes(stopped.stopped_commit));
    assert.equal(h.calls.some(c => c.url.endsWith('/inspect-rebase') || c.headers['Idempotency-Key']), false);
    if (state === 'became_empty') assert.match(h.nodes.status.textContent, /explicit empty-commit policy/);
    else assert.match(h.nodes['candidate-report'].textContent, /<script>conflict<\/script>/);
  }
  const h = rebaseHarness(queueRebaseFixture(), c => c.url.endsWith('/inspect-rebase') ? json(queueFixture().inspection) : null);
  await h.prepareRebase(); assert.equal(h.app.client.candidateReady, false); assert.equal(h.nodes.prepare.disabled, true);
  assert.match(h.nodes.status.textContent, /complete series/); assert.equal(h.app.client.pending, null);
});

test('queue page imports a completed rebase for its original subject without requiring new commit metadata', async () => {
  const prepared = rebaseHarness(); await prepared.prepareRebase();
  prepared.nodes['candidate-review-download'].fire('click'); await settled(); const serialized = prepared.downloads.at(-1).contents;
  const h = rebaseHarness(); await h.select(); file(h.nodes['candidate-import-file'], serialized);
  h.nodes['candidate-import'].fire('submit'); await settled();
  assert.equal(h.nodes['candidate-import-file'].value, ''); assert.equal(h.app.client.candidateReady, true);
  assert.match(h.nodes['candidate-report'].textContent, /Imported artifact; no preparation receipt was supplied/);
  assert.doesNotMatch(h.nodes['candidate-report'].textContent, /Merge profile:/);
  assert.equal(h.calls.filter(c => c.url.endsWith('/prepare-rebase')).length, 0);
  assert.equal(h.calls.filter(c => c.url.endsWith('/inspect-rebase')).length, 1);
  for (const name of ['candidate-author', 'candidate-message', 'candidate-committer', 'candidate-timestamp', 'candidate-upstream']) {
    assert.equal(h.nodes[name].value, '');
    // A browser must not block the staging form on unused preparation inputs.
    const tag = new RegExp(`<(?:input|textarea)\\b[^>]*id="${name}"[^>]*>`).exec(html)?.[0];
    assert.ok(tag); assert.doesNotMatch(tag, /\brequired\b/);
  }
  h.nodes['candidate-inspection-download'].fire('click'); await settled();
  assert.equal(JSON.parse(h.downloads.at(-1).contents).preparation, null);
  h.nodes['queue-change'].fire('submit'); await settled(); assert.equal(h.app.client.pending.action, 'land-rebase');
  await h.send(); assert.equal(h.app.client.pending, null);
});

test('candidate file limits, wrong methods and edits during import cannot replace the selected queue subject', async () => {
  const prepared = rebaseHarness(); await prepared.prepareRebase(); const receipt = JSON.parse(prepared.app.client.exportReviewCandidate());
  const h = rebaseHarness(); await h.select(); const count = h.calls.length;
  h.nodes['candidate-import-file'].files = [{ size: 24 * 1024 * 1024 + 1, arrayBuffer() { assert.fail('oversize candidate file read'); } }];
  h.nodes['candidate-import'].fire('submit'); await settled(); assert.match(h.nodes.status.textContent, /24 MiB/);
  h.nodes['candidate-import-file'].files = [{ size: 1, arrayBuffer: async () => Uint8Array.of(255).buffer }];
  h.nodes['candidate-import'].fire('submit'); await settled(); assert.equal(h.app.client.candidateReady, false);
  file(h.nodes['candidate-import-file'], JSON.stringify({ ...receipt, method: 'squash' }));
  h.nodes['candidate-import'].fire('submit'); await settled(); assert.match(h.nodes.status.textContent, /method/);
  const waiting = deferred(), bytes = new TextEncoder().encode(JSON.stringify(receipt));
  h.nodes['candidate-import-file'].files = [{ size: bytes.length, arrayBuffer: () => waiting.promise }];
  h.nodes['candidate-import'].fire('submit'); await settled();
  h.nodes['source-tip'].value = 'e'.repeat(40); h.nodes['source-tip'].fire('input'); waiting.resolve(bytes.buffer); await settled();
  assert.match(h.nodes.status.textContent, /selection changed/); assert.equal(h.app.client.candidateReady, false);
  assert.equal(h.app.client.pending, null); assert.equal(h.calls.length, count);
});

test('queue rebase response loss survives method edits and page reload with the original route, bytes and key', async () => {
  const h = rebaseHarness(queueRebaseFixture(), c => c.url.endsWith('/land-rebase') ? Promise.reject(new Error('rebase response lost')) : null);
  await h.prepareRebase(); h.nodes['queue-change'].fire('submit'); await settled(); const original = h.app.client.pending;
  await h.send(); assert.equal(h.app.client.pending.key, original.key);
  const bytes = new Uint8Array(await h.calls.at(-1).body.arrayBuffer());
  h.nodes['candidate-upstream'].value = 'e'.repeat(40); h.nodes['candidate-upstream'].fire('input'); await h.action('land-squash');
  assert.equal(h.app.client.pending.action, 'land-rebase'); assert.equal(h.app.client.candidateReady, false);
  h.nodes['receipt-download'].fire('click'); await settled(); const receipt = h.downloads.at(-1).contents;
  assert.equal(JSON.parse(receipt).request.action, 'land-rebase'); assert.equal(receipt.includes(token), false);
  h.lifecycle.fire('pagehide'); const next = rebaseHarness(); await next.connect();
  file(next.nodes['receipt-import-file'], receipt); next.nodes['receipt-import'].fire('submit'); await settled();
  assert.equal(next.app.client.pending.key, original.key); assert.equal(next.calls.some(c => c.url.endsWith('/inspect-rebase')), false);
  await next.send(); assert.equal(next.app.client.pending, null); assert.match(next.calls.at(-1).url, /land-rebase$/);
  assert.equal(next.calls.at(-1).headers['Idempotency-Key'], original.key);
  assert.deepEqual(new Uint8Array(await next.calls.at(-1).body.arrayBuffer()), bytes);
});

function prefixHarness(algorithm, adjust = () => {}) {
  const f = queueFixture(algorithm, true), width = f.fields.expected_source_tip.length;
  f.queue.entries.push({ ...f.queue.entries[0], pull_request: 2, source_ref_hex: hex('refs/heads/next'), head_tip: 'c'.repeat(width) });
  f.queue.order.push(2);
  const { subject, landing, conflicts, candidate, ...common } = f.metadata;
  const subjects = f.queue.entries.map((entry, index) => ({ ...subject, index, pull_request: entry.pull_request,
    source_ref: entry.source_ref, source_ref_hex: entry.source_ref_hex, source_tip: entry.head_tip, pull_request_version: index + 4 }));
  const steps = subjects.map((item, index) => ({ index, source_tip: item.source_tip, projected_target_tip: index ? candidate.commit : subject.target_tip,
    commit: index ? '2'.repeat(width) : candidate.commit, tree: candidate.tree, merge_base: candidate.merge_base }));
  const report = { ...common, type: 'queue_prefix_preparation', publication_supported: false, entry_count: 2,
    initial_target: subject.target_tip, original_subjects: subjects, projected_steps: steps,
    preparation_id: '1'.repeat(64), candidate: { commit: steps[1].commit, tree: steps[1].tree, new_object_count: 2 }, stop: null };
  const h = harness(call => {
    const url = new URL(call.url);
    if (url.pathname.endsWith('/queues')) return json(f.page);
    if (url.pathname.endsWith('/queues/7')) return json(f.show);
    if (url.pathname.includes('/pulls/')) {
      assert.equal(url.searchParams.get('expected_head'), head);
      const number = Number(url.pathname.split('/').at(-1)), item = subjects[number - 1];
      return json(prShow({ number, object_format: algorithm, pull_request: row(number, {
        version: item.pull_request_version, data: data({ ...f.refs, object_format: algorithm, source_ref: item.source_ref,
          source_ref_hex: item.source_ref_hex, source_tip: item.source_tip, target_tip: subject.target_tip }) }) }));
    }
    assert.ok(url.pathname.endsWith('/queues/7/prepare-prefix'));
    const fields = new URLSearchParams(call.body);
    assert.equal(fields.get('entry_count'), '2'); assert.equal(fields.get('expected_version'), '3');
    assert.equal(fields.get('expected_target_tip'), subject.target_tip); assert.equal(fields.get('expected_policy_epoch'), '1');
    for (const item of subjects) {
      assert.equal(fields.get(`pull_request_${item.index}`), String(item.pull_request));
      assert.equal(fields.get(`expected_pull_request_version_${item.index}`), String(item.pull_request_version));
      assert.equal(fields.get(`source_ref_hex_${item.index}`), item.source_ref_hex);
      assert.equal(fields.get(`expected_source_tip_${item.index}`), item.source_tip);
    }
    assert.equal(call.headers['Idempotency-Key'], undefined);
    const result = structuredClone(report); adjust(result);
    return result.state === 'stopped' ? json(result, 409) : f.prepared(result);
  });
  const prepare = async () => {
    await h.connect(); await h.open(); await h.action('prepare-prefix');
    h.nodes['prefix-count'].value = '2'; h.nodes['policy-epoch'].value = '1';
    for (const name of ['author', 'committer', 'timestamp', 'message']) h.nodes[`candidate-${name}`].value = String(f.commitMetadata[name]);
    h.nodes['candidate-prepare'].fire('click'); await settled();
  };
  return { h, prepare, f, report };
}

test('ordered prefix reads exact subjects and exports a complete read-only preview in both hash domains', async () => {
  for (const algorithm of ['sha1', 'sha256']) {
    const { h, prepare, f, report } = prefixHarness(algorithm);
    await prepare();
    assert.equal(h.nodes['prefix-section'].hidden, false, h.nodes.status.textContent);
    assert.ok(h.nodes['prefix-report'].textContent.includes('Merge profile: ' + report.profile));
    assert.match(h.nodes['prefix-report'].textContent, /PR #1.*PR #2/s);
    assert.equal(h.nodes.prepare.disabled, true);
    assert.equal(h.app.client.pending, null); assert.equal(h.app.client.candidateReady, false);
    h.nodes['prefix-download'].fire('click'); await settled();
    h.nodes['prefix-report-download'].fire('click'); await settled();
    assert.deepEqual(h.downloads[0].contents, f.bundle);
    assert.deepEqual(JSON.parse(h.downloads[1].contents), report);
    assert.equal(h.calls.filter(call => call.method === 'POST').length, 1);
    h.nodes['prefix-count'].fire('input');
    assert.equal(h.nodes['prefix-section'].hidden, true);
    assert.equal(h.nodes['prefix-download'].disabled, true);
  }
});

test('stopped prefix identifies the conflicting PR and retains only its diagnostic report', async () => {
  const { h, prepare, report } = prefixHarness('sha1', result => {
    const step = result.projected_steps.pop();
    result.state = 'stopped'; result.preparation_id = null; result.candidate = null; result.bundle = null;
    result.stop = { index: 1, pull_request: 2, source_tip: step.source_tip, projected_target_tip: step.projected_target_tip,
      reason: 'conflicted', merge_base: step.merge_base, conflicts: [{ path_hex: hex('src/main.rs'), kind: 'content', base: null, ours: null, theirs: null }] };
  });
  await prepare();
  assert.equal(h.nodes['prefix-download'].disabled, true); assert.equal(h.nodes['prefix-report-download'].disabled, false, h.nodes.status.textContent);
  assert.ok(h.nodes['prefix-report'].textContent.includes('Merge profile: ' + report.profile));
  assert.match(h.nodes['prefix-report'].textContent, /Stopped at PR #2: conflicted.*src\/main.rs/s);
  assert.equal(h.app.client.pending, null);
});

test('prefix preview rejects changed subjects, broken projected ancestry and corrupt bundle checksums', async () => {
  for (const adjust of [
    report => { report.original_subjects.reverse(); },
    report => { report.original_subjects[1].pull_request_version++; },
    report => { report.projected_steps[1].projected_target_tip = report.initial_target; },
    report => { report.bundle.sha256 = '0'.repeat(64); },
  ]) {
    const { h, prepare } = prefixHarness('sha1', adjust);
    await prepare();
    assert.equal(h.nodes['prefix-section'].hidden, true);
    assert.equal(h.nodes['prefix-download'].disabled, true); assert.equal(h.app.client.pending, null);
    assert.match(h.nodes.status.textContent, /changed|Broken|mismatched/);
  }
});

function refreshHarness(algorithm, { body = 'Original\r\nbody + % & \u0001', changeTree = () => {}, changePr = () => {}, publish = null } = {}) {
  const f = queueFixture(algorithm, true);
  const recording = f.fields.expected_target_tip, live = 'c'.repeat(recording.length);
  const title = 'PR refresh & retain ☃';
  const subject = { ...f.refs, object_format: algorithm, source_tip: f.fields.expected_source_tip, target_tip: recording };
  const h = harness((call, app) => {
    const url = new URL(call.url);
    if (url.pathname.endsWith('/queues')) return json(f.page);
    if (url.pathname.endsWith('/queues/7')) return json(f.show);
    if (url.pathname.endsWith('/pulls/1')) {
      assert.equal(url.searchParams.get('expected_head'), head);
      const reply = prShow({ object_format: algorithm, pull_request: row(1, { version: 4, data: data({ ...subject, title, body }) }) });
      changePr(reply);
      return json(reply);
    }
    if (url.pathname.endsWith('/source/tree')) {
      const fields = Object.fromEntries(new URLSearchParams(call.body));
      assert.deepEqual(fields, { object_format: algorithm, ref_hex: subject.target_ref_hex, expected_head: head, limit: '1' });
      assert.equal(call.headers['Idempotency-Key'], undefined);
      const tree = { ...ids, object_format: algorithm, type: 'source_tree', snapshot_token: head, source_head: 'head-id', source_rcr: 'rcr',
        ref: subject.target_ref, ref_hex: subject.target_ref_hex, source_commit: algorithm + ':' + live, root_tree: algorithm + ':' + recording,
        object_id: algorithm + ':' + recording, path_hex: null, after_hex: null, limit: 1, entries: [], read_only: true, transaction_created: false, published: false };
      changeTree(tree);
      return json(tree);
    }
    if (url.pathname.endsWith('/refresh')) {
      const pending = app.client.pending;
      const reply = publication(pending, { proposed_action: { name: 'refresh', pull_request: 1, expected_pull_request_version: 4,
        expected_policy_epoch: 1, source_ref: subject.source_ref, source_ref_hex: subject.source_ref_hex,
        expected_source_tip: subject.source_tip, expected_recorded_target_tip: recording, expected_target_tip: live },
        refs_changed: false, queue_changed: false, pull_request_changed: true });
      return publish ? publish(reply, call) : json(reply);
    }
    throw new Error('Unexpected route ' + url.pathname);
  });
  const stage = async () => {
    await h.connect(); await h.open(); await h.action('refresh');
    h.nodes['policy-epoch'].value = '1'; h.nodes['queue-change'].fire('submit'); await settled();
  };
  return { ...h, stage, f, title, body, live, recording };
}

test('refresh stages the exact queue-head metadata and new target before explicit send, in both hash formats', async () => {
  for (const algorithm of ['sha1', 'sha256']) {
    const h = refreshHarness(algorithm);
    await h.stage();
    const staged = h.app.client.pending;
    assert.ok(staged, h.nodes.status.textContent);
    assert.equal(staged.action, 'refresh');
    assert.equal(staged.fields.title, h.title); assert.equal(staged.fields.body, h.body);
    assert.equal(staged.fields.expected_recorded_target_tip, h.recording);
    assert.equal(staged.fields.expected_target_tip, h.live);
    assert.equal(h.calls.some(c => c.headers['Idempotency-Key']), false);
    await h.send(); assert.equal(h.app.client.pending, null, h.nodes.status.textContent);
    const call = h.calls.at(-1), fields = Object.fromEntries(new URLSearchParams(await call.body.text()));
    assert.ok(call.url.endsWith('/queues/7/refresh'));
    assert.equal(call.headers['Idempotency-Key'], staged.key);
    assert.deepEqual(fields, Object.fromEntries(Object.entries({ expected_incarnation: h.f.scope.incarnation, object_format: algorithm,
      ...staged.fields }).map(([key, value]) => [key, String(value)])));
    assert.match(h.nodes.status.textContent, /committed/);
  }
});

test('interrupted refresh of a full control-byte PR body restores its original form without rereading either branch', async () => {
  const h = refreshHarness('sha256', { body: '\u0001'.repeat(65536), publish: () => { throw new TypeError('lost reply'); } });
  await h.stage();
  const staged = h.app.client.pending;
  assert.ok(staged, h.nodes.status.textContent);
  const receipt = h.app.client.exportReceipt();
  assert.ok(Buffer.byteLength(receipt) > 256 * 1024);
  await h.send();
  assert.equal(h.app.client.pending.state, 'unknown');
  const fresh = refreshHarness('sha256');
  await fresh.app.client.connect(token);
  await fresh.app.client.restoreReceipt(receipt);
  const terminal = await fresh.app.client.send();
  assert.equal(terminal.outcome, 'committed');
  assert.equal(terminal.refsChanged, false);
  assert.deepEqual(fresh.calls.map(call => new URL(call.url).pathname.split('/').at(-1)), ['refresh']);
  assert.equal(fresh.calls[0].headers['Idempotency-Key'], staged.key);
  assert.equal(await fresh.calls[0].body.text(), staged.body);
});

test('refresh refuses an unchanged target, a moved snapshot, substituted branch and changed PR source before issuing a key', async () => {
  for (const options of [
    { changeTree: t => { t.source_commit = 'b'.repeat(40); } },
    { changeTree: t => { t.snapshot_token = 'alg:1:' + 'd'.repeat(64); } },
    { changeTree: t => { t.ref_hex = hex('refs/heads/other'); } },
    { changePr: r => { r.pull_request.data.source_tip = 'e'.repeat(40); } },
  ]) {
    const h = refreshHarness('sha1', options); await h.stage();
    assert.equal(h.app.client.pending, null);
    assert.equal(h.calls.some(c => c.headers['Idempotency-Key']), false);
    assert.match(h.nodes.status.textContent, /already records|snapshot|Snapshot|no longer matches/);
  }
});

test('refresh accepts a canonical refusal and retains its key when a terminal reply claims extra effects', async () => {
  const refused = refreshHarness('sha1', { publish(reply) {
    return json({ ...reply, committed: false, outcome: 'refused', repository_commit_id: null, refusal_code: 'EvidenceStale',
      refusal_record_id: 'refusal-record', pull_request_changed: false }, 409);
  } });
  await refused.stage(); await refused.send();
  assert.equal(refused.app.client.pending, null);
  assert.match(refused.nodes.status.textContent, /refused.*EvidenceStale/);
  const mismatch = refreshHarness('sha256', { publish: reply => json({ ...reply, queue_changed: true }) });
  await mismatch.stage();
  const key = mismatch.app.client.pending.key;
  await mismatch.send();
  assert.equal(mismatch.app.client.pending.state, 'unknown');
  assert.equal(mismatch.app.client.pending.key, key);
  assert.match(mismatch.nodes.status.textContent, /Invalid queue refresh effects/);
});
