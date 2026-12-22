import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { Transport, form } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-core.mjs';
import { refHistoryQuery, refHistoryPage, historyPosition, REF_HISTORY_REPLY_LIMIT } from '../../crates/fgit-node/src/smart_http/server/browser/ref-history.mjs';
import { token, href, head, ref, refHex, oid, nativeId, scope, change, changes, page, json, rig } from './ref-history-fixtures.mjs';

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm}: exact deleted-reference history needs no current ref listing and publishes nothing`, async () => {
    const r = rig(algorithm); await r.client.connect(token);
    const result = await r.client.readHistory({ ref, object_format: algorithm });
    assert.equal(r.calls.length, 1); assert.equal(r.calls[0].url, 'https://example.invalid/repo.git/api/v1/source/ref-history');
    assert.equal(r.calls[0].method, 'POST'); assert.equal(r.calls[0].body, form({ ref, object_format: algorithm, limit: 50 }));
    assert.equal(r.calls[0].headers['Idempotency-Key'], undefined);
    for (const [name, expected] of Object.entries({ credentials: 'omit', redirect: 'error', mode: 'same-origin', cache: 'no-store', referrerPolicy: 'no-referrer' })) assert.equal(r.calls[0][name], expected);
    assert.equal(result.entries[0].new, null); assert.equal(result.entries.at(-1).old, null);
    assert.equal(r.client.page, null); assert.equal(r.client.pending, null); assert.deepEqual(r.client.knownRefs, []);
    result.entries[0].old = oid(algorithm, 'e'); assert.equal(r.client.historyPage.entries[0].old, oid(algorithm, 'b'));
  });
  test(`${algorithm}: continuations retain exact bytes, format, head, limits and transition chain`, async () => {
    const r = rig(algorithm); await r.client.connect(token);
    r.responses.push(json(page(algorithm, { entries: changes(algorithm).slice(0, 2), next_before_decision: '9', history_complete: false })));
    await r.client.readHistory({ ref_hex: refHex(ref), limit: 2, max_history_edges: 100, max_decisions: 1000, max_ref_state_bytes: 400000 });
    r.responses.push(json(page(algorithm, { entries: changes(algorithm).slice(2) })));
    await r.client.readHistory({ next: true, ref: 'refs/heads/changed-control', object_format: algorithm === 'sha1' ? 'sha256' : 'sha1', limit: 100 });
    const query = new URLSearchParams(r.calls[1].body);
    assert.equal(query.get('ref_hex'), refHex(ref)); assert.equal(query.has('ref'), false);
    assert.equal(query.get('object_format'), algorithm); assert.equal(query.get('expected_head'), head); assert.equal(query.get('before_decision'), '9');
    assert.equal(query.get('limit'), '2'); assert.equal(query.get('max_history_edges'), '100');
    assert.equal(query.get('max_decisions'), '1000'); assert.equal(query.get('max_ref_state_bytes'), '400000');
    assert.equal(r.client.historyPage.history_complete, true);
    await assert.rejects(r.client.readHistory({ next: true }), /no usable continuation/); assert.equal(r.calls.length, 2);
  });
  test(`${algorithm}: exact u64 positions above Number precision survive transport and paging`, async () => {
    const r = rig(algorithm); await r.client.connect(token);
    const high = '18446744073709551615', lower = '18446744073709551614';
    r.responses.push(json(page(algorithm, { source_generation: high, entries: [change(high, high, oid(algorithm, 'a'), null)],
      next_before_decision: high, history_complete: false })));
    await r.client.readHistory({ ref, limit: 1 });
    r.responses.push(json(page(algorithm, { source_generation: high, entries: [change(lower, lower, null, oid(algorithm, 'a'))] })));
    await r.client.readHistory({ next: true });
    assert.equal(new URLSearchParams(r.calls[1].body).get('before_decision'), high);
    assert.equal(r.client.historyPage.entries[0].decision_sequence, lower);
    assert.equal(r.client.historyPage.source_generation, high);
  });
}

test('valid raw names and Unicode retain exact bytes without normalization or replacement', async () => {
  for (const name of ['refs/heads/é', 'refs/heads/e\u0301', 'refs/heads/\ufefftopic', 'refs/heads/😀']) {
    assert.equal(refHistoryQuery({ ref: name }).ref, name);
    assert.doesNotThrow(() => refHistoryPage(page('sha1', { reference_hex: refHex(name) }), { ref: name }));
  }
  const raw = refHex('refs/heads/byte-') + 'ff';
  const r = rig(); await r.client.connect(token); r.responses.push(json(page('sha1', { reference_hex: raw })));
  await r.client.readHistory({ ref_hex: raw }); assert.equal(new URLSearchParams(r.calls[0].body).get('ref_hex'), raw);
  assert.equal(r.client.historyPage.reference_hex, raw);
  assert.throws(() => refHistoryPage(page('sha1', { reference_hex: refHex('refs/heads/e\u0301') }), { ref: 'refs/heads/é' }));
});

test('query errors are refused before network and cannot become an arbitrary old-object selector', async () => {
  const r = rig(); await r.client.connect(token);
  for (const input of [{}, { ref, ref_hex: refHex(ref) }, { ref: 'HEAD' }, { ref: 'refs/heads/topic@{1}' }, { ref: 'hex:' + refHex(ref) },
    { ref: 'refs/heads/../other' }, { ref: 'refs/heads/branch\ud800' }, { ref: 'refs/heads/' + 'x'.repeat(1024) },
    { ref_hex: refHex(ref).toUpperCase() }, { ref_hex: refHex(ref) + '0' }, { ref_hex: refHex(ref) + '00' },
    { ref, expected_commit: oid('sha1', 'a') }, { ref, before_decision: '2' }, { ref, expected_head: 'moved' },
    { ref, limit: 0 }, { ref, limit: 101 }, { ref, limit: '2' }, { ref, object_format: 'sha512' },
    { ref, max_history_edges: 4097 }, { ref, max_decisions: 65537 }, { ref, max_ref_state_bytes: 67108865 },
    { ref, max_history_edges: 0 }, { ref, next: 'true' }]) await assert.rejects(r.client.readHistory(input));
  assert.equal(r.calls.length, 0);
  for (const value of [0, 1, 9007199254740992, '', '0', '01', '-1', '1.0', '1e3', '18446744073709551616']) {
    assert.throws(() => historyPosition(value, 'cursor'));
  }
  assert.equal(historyPosition('0', 'generation', true), '0');
});

for (const [label, mutate] of [
  ['schema', value => { value.schema_version = 2; }], ['type', value => { value.type = 'source_log'; }],
  ['read-only claim', value => { value.read_only = false; }], ['publication claim', value => { value.published = true; }],
  ['reference', value => { value.reference_hex = refHex('refs/heads/other'); }], ['format', value => { value.object_format = 'sha256'; }],
  ['tenant identity', value => { value.tenant_id = 'private <script>'; }], ['head/token mismatch', value => { value.snapshot_token = `alg:1:${'e'.repeat(64)}`; }],
  ['head domain', value => { value.source_head = nativeId('rcr/v1', 'd'.repeat(64)); }],
  ['numeric generation', value => { value.source_generation = 12; }], ['missing generation', value => { delete value.source_generation; }],
  ['numeric sequence', value => { value.entries[0].decision_sequence = 12; }], ['overflow sequence', value => { value.entries[0].decision_sequence = '18446744073709551616'; }],
  ['repository sequence', value => { value.entries[0].repository_sequence = '13'; }],
  ['ordering', value => { value.entries.reverse(); }], ['duplicate', value => { value.entries.splice(1, 0, value.entries[0]); }],
  ['duplicate RCR', value => { value.entries[1].repository_commit_id = value.entries[0].repository_commit_id; }],
  ['wrong RCR domain', value => { value.entries[0].repository_commit_id = value.entries[0].tx_id; }],
  ['wrong transaction domain', value => { value.entries[0].tx_id = value.entries[0].repository_commit_id; }],
  ['unknown row field', value => { value.entries[0].restore_authorized = true; }],
  ['unchanged tip', value => { value.entries[0].new = value.entries[0].old; }], ['both absent', value => { value.entries[0].old = null; }],
  ['discontinuous change', value => { value.entries[1].new = oid('sha1', 'c'); }], ['wrong OID format', value => { value.entries[0].old = oid('sha256', 'b'); }],
  ['zero OID', value => { value.entries[0].old = oid('sha1', '0'); }], ['missing old', value => { delete value.entries[0].old; }],
  ['entries object', value => { value.entries = {}; }], ['ambiguous completeness', value => { value.history_complete = 'true'; }],
  ['complete cursor', value => { value.next_before_decision = '3'; }], ['missing cursor', value => { delete value.next_before_decision; }],
]) test(`forged ${label} cannot install a reference history page`, async () => {
  const r = rig(); await r.client.connect(token); const forged = page(); mutate(forged); r.responses.push(json(forged));
  await assert.rejects(r.client.readHistory({ ref, object_format: 'sha1' })); assert.equal(r.client.historyPage, null);
});

test('cursor must match a full page and an exclusive canonical decision boundary', () => {
  const value = page('sha1', { entries: changes().slice(0, 2), next_before_decision: '9', history_complete: false });
  assert.doesNotThrow(() => refHistoryPage(value, { ref, limit: 2 }));
  for (const cursor of [null, '12', '8', 9, '09', '0']) assert.throws(() => refHistoryPage({ ...value, next_before_decision: cursor }, { ref, limit: 2 }));
  assert.throws(() => refHistoryPage(value, { ref, limit: 3 }));
  assert.throws(() => refHistoryPage(value, { ref, limit: 2, before_decision: '12', expected_head: head }));
  assert.throws(() => refHistoryPage({ ...value, entries: [] }, { ref, limit: 2 }));
});

test('final empty page is valid and never inferred as a missing or forbidden reference', async () => {
  const r = rig(); await r.client.connect(token);
  r.responses.push(json(page('sha1', { next_before_decision: '3', history_complete: false })));
  await r.client.readHistory({ ref, limit: 3 });
  r.responses.push(json(page('sha1', { entries: [] }))); await r.client.readHistory({ next: true });
  assert.equal(r.client.historyPage.history_complete, true); assert.deepEqual(r.client.historyPage.entries, []);
});

for (const [label, mutate] of [
  ['incarnation', p => { p.repository_incarnation = '4'.repeat(32); }], ['repository', p => { p.repository_id = '4'.repeat(32); }],
  ['tenant', p => { p.tenant_id = '4'.repeat(32); }], ['generation', p => { p.source_generation = '13'; }],
  ['snapshot', p => { p.source_head = nativeId('authority-head/v1', 'e'.repeat(64)); p.snapshot_token = `alg:1:${'e'.repeat(64)}`; }],
  ['boundary transition', p => { p.entries[0].new = oid('sha1', 'c'); }],
]) test(`continuation rejects changed ${label} without replacing the previous page`, async () => {
  const r = rig(); await r.client.connect(token);
  r.responses.push(json(page('sha1', { entries: changes().slice(0, 2), next_before_decision: '9', history_complete: false })));
  await r.client.readHistory({ ref, limit: 2 }); const previous = r.client.historyPage;
  const forged = page('sha1', { entries: changes().slice(2) }); mutate(forged); r.responses.push(json(forged));
  await assert.rejects(r.client.readHistory({ next: true })); assert.deepEqual(r.client.historyPage, previous);
});

test('head movement retires the continuation and requires an explicit fresh load', async () => {
  const r = rig(); await r.client.connect(token);
  r.responses.push(json(page('sha1', { entries: changes().slice(0, 2), next_before_decision: '9', history_complete: false })));
  await r.client.readHistory({ ref, limit: 2 });
  r.responses.push(json({ error: 'source_snapshot_moved' }, 409)); await assert.rejects(r.client.readHistory({ next: true }), /Load a fresh/);
  assert.equal(r.client.historyStale, true); await assert.rejects(r.client.readHistory({ next: true })); assert.equal(r.calls.length, 2);
  await r.client.readHistory({ ref }); assert.equal(r.client.historyStale, false); assert.equal(r.calls.length, 3);
});

test('narrow/sponsored and unavailable responses are failures without retries or fabricated pages', async () => {
  const r = rig(); await assert.rejects(r.client.connect('fgagent_' + token)); assert.equal(r.calls.length, 0);
  await r.client.connect(token);
  for (const status of [403, 404, 408, 413, 503]) {
    r.responses.push(json({ error: 'remote prose must not render <script>' }, status));
    await assert.rejects(r.client.readHistory({ ref }), error => error.status === status && !error.message.includes('remote prose'));
    assert.equal(r.client.historyPage, null);
  }
  assert.equal(r.calls.length, 5);
  r.responses.push(json({}, 401)); await assert.rejects(r.client.readHistory({ ref })); assert.equal(r.client.connected, false);
});

test('cancel and disconnect prevent late replies from restoring cleared history', async () => {
  for (const action of ['cancel', 'disconnect']) {
    const r = rig(); await r.client.connect(token); let release;
    r.responses.push(() => new Promise(resolve => { release = resolve; }));
    const reading = r.client.readHistory({ ref }); await Promise.resolve(); r.client[action]();
    assert.equal(r.calls[0].signal.aborted, true); release(json(page())); await assert.rejects(reading);
    assert.equal(r.client.historyPage, null); assert.equal(r.client.historyStale, false);
  }
});

test('reply byte limits, media types, truncation and redirects refuse whole pages', async () => {
  const r = rig(); await r.client.connect(token);
  const redirected = json(page()); Object.defineProperty(redirected, 'redirected', { value: true });
  for (const response of [json(page(), 200, { 'Content-Type': 'text/html' }),
    json(page(), 200, { 'Content-Length': String(REF_HISTORY_REPLY_LIMIT + 1) }),
    json(page(), 200, { 'Content-Length': '1' }), redirected]) {
    r.responses.push(response); await assert.rejects(r.client.readHistory({ ref })); assert.equal(r.client.historyPage, null);
  }
});

test('shared branch transport permits exactly the bounded history read envelope', async () => {
  let calls = 0; const transport = new Transport({ href, pageSuffix: '/ui/branches/', cryptoImpl: webcrypto,
    fetchImpl: async () => { calls += 1; return json(page()); } }); await transport.connect(token);
  const good = { method: 'POST', body: form({ ref, limit: 50 }), maximum: REF_HISTORY_REPLY_LIMIT };
  await transport.request('source/ref-history', good);
  for (const patch of [{ method: 'GET' }, { key: 'mutation-key' }, { read: false }, { binary: true },
    { statuses: [200, 409] }, { contentType: 'application/json' }, { body: undefined }, { body: 'x'.repeat(8193) },
    { maximum: REF_HISTORY_REPLY_LIMIT + 1 }, { headerNames: ['Location'] }]) await assert.rejects(transport.request('source/ref-history', { ...good, ...patch }));
  for (const path of ['source/ref-history?ref=private', 'source/ref-history/restore', 'source/ref-history#private',
    'https://evil.invalid/source/ref-history', 'source/historical-blob']) await assert.rejects(transport.request(path, good));
  assert.equal(calls, 1);
  for (const suffix of ['/ui/pulls/', '/ui/source/', '/ui/search/', '/ui/tags/']) {
    const other = new Transport({ href: href.replace('/ui/branches/', suffix), pageSuffix: suffix, cryptoImpl: webcrypto,
      fetchImpl: async () => { calls += 1; return json(page()); } }); await other.connect(token);
    await assert.rejects(other.request('source/ref-history', good));
  }
  assert.equal(calls, 1);
});
