// Complete production CodeSearch -> Transport -> Initial/context validators ->
// full-blob verification, with real Fetch/WebCrypto/HTTP sockets. Responses are
// explicit native-schema peers from independent operator fixtures, NOT Rust fg.
// No production import is replaced, copied into a harness, or prevalidated.
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { CodeSearch } from '../../crates/fgit-node/src/smart_http/server/browser/search.mjs';
import { contextReport } from '../../crates/fgit-node/src/smart_http/server/browser/search-context.mjs';
import { contextVerificationSummary } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-verify.mjs';
import { input, report, peer, json, TOKEN, hex } from '../operator/source_context_fixtures.mjs';
import { withRevalidatedSources } from '../operator/source_context_revalidated_fixtures.mjs';
import { symbolInput, nativeSymbols, FILES, DECLARATIONS } from '../operator/source_context_symbols_fixtures.mjs';
import { nativeRanked, PROFILE, CORPUS, DECLARATIONS as RANK_DECLARATIONS } from '../operator/source_context_ranking_fixtures.mjs';

const clone = value => structuredClone(value);
const bare = value => value.slice(value.indexOf(':') + 1);
function query(q, ranked = false) {
  const limits = q.limits ?? {}, browser = { mode: 'initial', termsHex: q.terms.map(hex), prefixesHex: q.prefixes_hex ?? [],
    context: { selection: ranked ? PROFILE : 'raw-path-prefix' } };
  for (const [wire, name] of [['max_results_per_channel', 'maxMatches'], ['max_work', 'maxWork'],
    ['max_payload_bytes', 'maxPayloadBytes'], ['max_result_bytes', 'maxResultBytes']]) {
    if (Object.hasOwn(limits, wire)) browser[name] = limits[wire];
  }
  for (const [wire, name] of [['context_max_files', 'maxFiles'], ['context_radius_bytes', 'radiusBytes'],
    ['context_max_source_bytes', 'maxSourceBytes'], ['context_max_excerpt_bytes', 'maxExcerptBytes']]) {
    if (Object.hasOwn(limits, wire)) browser.context[name] = limits[wire];
  }
  if (q.symbols) browser.symbol = { nameHex: hex(q.symbols.name), match: q.symbols.match ?? 'exact',
    kinds: q.symbols.kinds ?? [], policy: q.symbols.policy ?? 'optional' };
  return browser;
}
async function fixture(t, { format = 'sha1', ranked = false, symbols = false, unavailable = null, cryptoImpl = webcrypto,
  files = symbols ? FILES : CORPUS, declarations = DECLARATIONS, limits = {}, override = {} } = {}) {
  const q = symbols ? symbolInput(format, { limits, ...override }) : input(format, { limits, ...override });
  let wire = ranked ? nativeRanked(q, files, declarations, unavailable)
    : symbols ? nativeSymbols(q, files, declarations, unavailable) : report(q, files);
  let intercept = null;
  const { endpoint, calls } = await peer(t, async (request, response, received) => {
    if (intercept && await intercept(request, response, received)) return;
    if (request.url.endsWith('/source/context-initial')) return json(response, wire);
    if (request.url.endsWith('/source/search-initial')) return json(response, wire.retrieval);
    if (request.url.endsWith('/source/blob')) {
      const form = new URLSearchParams(received.body), path = form.get('path_hex'), offset = Number(form.get('offset'));
      const file = files.find(file => hex(file.path) === path);
      assert.ok(file, 'only an explicitly returned fixture file is requested');
      const bytes = Buffer.from(file.bytes), end = Math.min(offset + Number(form.get('limit')), bytes.length);
      const hit = [...wire.retrieval.content.hits, ...wire.retrieval.path.hits,
        ...(wire.retrieval.symbols.result?.matches ?? [])].find(hit => hit.path_hex === path);
      return json(response, { ...wire.retrieval.content, ...wire.retrieval.current_source, type: 'source_blob', path_hex: path, offset,
        symlink_followed: false, kind: 'file', object_id: hit.blob, total_bytes: bytes.length,
        content_hex: hex(bytes.subarray(offset, end)), returned_bytes: end - offset,
        next_offset: end === bytes.length ? null : end });
    }
    response.writeHead(404); response.end();
  });
  const client = new CodeSearch({ href: `${endpoint}/ui/search/`, cryptoImpl });
  t.after(() => client.disconnect()); await client.connect(TOKEN, q.reference, format);
  return { client, calls, q, request: query(q, ranked), files,
    get wire() { return wire; }, set wire(value) { wire = value; }, set intercept(value) { intercept = value; } };
}
function noResultOrCheckpoint(client) {
  assert.equal(client.state.result, null); assert.equal(client.state.pin, null); assert.equal(client.state.scope, null);
  assert.equal(client.state.indexMinimum, null); assert.equal(client.state.symbolMinimum, null);
}
const current = 'current-native-v1';
for (const format of ['sha1', 'sha256']) {
  test(`${format}: a later posting with the same spelling and blob cannot install an Initial pin`, async t => {
    const f = await fixture(t, { format, files: [{ path: 'a', bytes: 'Recover recover' }] });
    const original = clone(f.wire);
    f.wire.retrieval.content.hits[0].spans[0].byte_offset = 8;
    f.wire.files[0].anchors[0].byte_offset = 8;
    await assert.rejects(f.client.search(f.request), /earlier complete word/);
    noResultOrCheckpoint(f.client);
    f.wire = original;
    assert.equal((await f.client.search(f.request)).context.files[0].anchors[0].offset, 0);
    assert.equal(f.calls.length, 2);
  });

  test(`${format}: a declaration can disprove a first content match without hydration`, async t => {
    const path = Buffer.from('src/sample.rs'), bytes = Buffer.from('pub fn Recover() { Recover(); }\n');
    const f = await fixture(t, { format, symbols: true, files: [{ path, bytes }],
      declarations: [{ path, name: 'Recover', at: 7 }] });
    const request = { ...f.request };
    delete request.context;
    const span = f.wire.retrieval.content.hits[0].spans[0];
    span.byte_offset = bytes.lastIndexOf('Recover');
    await assert.rejects(f.client.search(request), /earlier complete word/);
    noResultOrCheckpoint(f.client);
    span.byte_offset = 7;
    assert.equal((await f.client.search(request)).content.hits[0].spans[0].offset, 7);
    assert.equal(f.calls.length, 2);
  });

  test(`${format}: declaration windows use Unicode word folding and original byte positions`, async t => {
    const path = Buffer.from('src/sample.rs'), bytes = Buffer.from('pub fn Recover() { K(); k(); }\n');
    const f = await fixture(t, { format, symbols: true, files: [{ path, bytes }],
      declarations: [{ path, name: 'Recover', at: 7 }], override: { terms: ['k'] } });
    const profile = 'unicode-word-postings-v1', r = f.wire.retrieval;
    Object.assign(r, { schema_version: 2, token_profile: profile });
    for (const channel of [r.content, r.path]) Object.assign(channel, { schema_version: 3, profile, token_profile: profile });
    const request = { ...f.request, tokenProfile: profile };
    delete request.context;
    const span = r.content.hits[0].spans[0];
    assert.equal(span.byte_offset, bytes.indexOf('k'));
    await assert.rejects(f.client.search(request), /earlier complete word/);
    noResultOrCheckpoint(f.client);
    Object.assign(span, { byte_offset: bytes.indexOf('K'), byte_length: 3 });
    const [first] = (await f.client.search(request)).content.hits[0].spans;
    assert.deepEqual(first, { queryIndex: 0, offset: bytes.indexOf('K'), length: 3 });
  });

  test(`${format}: declaration and context bytes must agree beyond the highlighted name`, async t => {
    const f = await fixture(t, { format, symbols: true });
    const original = clone(f.wire);
    const row = f.wire.retrieval.symbols.result.matches[0];
    row.excerpt_hex = hex('xyz') + row.excerpt_hex.slice(6);
    await assert.rejects(f.client.search(f.request), /declaration excerpt/i);
    noResultOrCheckpoint(f.client);
    f.wire = original;
    const result = await f.client.search(f.request);
    assert.ok(result.context.files.length);
    assert.equal(f.calls.length, 2);
  });

  test(`revalidated Initial keeps three positions and navigates only at the current pin (${format})`, async t => {
    const f = await fixture(t, { format, symbols: true });
    f.wire = withRevalidatedSources(f.wire, { lexicalDigit: '4' });
    const { current_source: selected, index_sources: original } = f.wire.retrieval;
    const query = { ...f.request, indexSource: current };
    const result = await f.client.search(query);
    assert.equal(new URLSearchParams(f.calls[0].body).get('index_source'), current);
    assert.equal(result.pin.head, selected.snapshot_token);
    assert.equal(result.content.pin.head, original.lexical.snapshot_token);
    assert.equal(result.symbols.result.pin.head, original.symbols.snapshot_token);
    assert.deepEqual(result.initialSources, { current: selected, ...original });
    const exported = JSON.parse(contextReport(result));
    assert.equal(exported.query.indexSource, current);
    assert.deepEqual(exported.initialSources, result.initialSources);
    for (const channel of ['content', 'path', 'symbols']) {
      const file = await f.client.openInitial(channel, 0);
      assert.ok(file.blobVerified); assert.deepEqual(file.pin, result.pin);
    }
    const verified = await f.client.verifyContext();
    assert.deepEqual(verified.pin, result.pin);
    assert.deepEqual(verified.initialSources, result.initialSources);
    assert.deepEqual(contextVerificationSummary(result, verified).initialSources, result.initialSources);
    verified.initialSources.lexical.snapshot_token = selected.snapshot_token;
    assert.throws(() => contextVerificationSummary(result, verified), /does not belong/);
    const { context, ...indexOnly } = query;
    assert.deepEqual((await f.client.search(indexOnly)).initialSources, result.initialSources);
    for (const call of f.calls.slice(1)) {
      const p = new URLSearchParams(call.body);
      assert.equal(p.get('expected_head'), selected.snapshot_token); assert.equal(p.get('expected_commit'), result.pin.commit);
    }
    assert.equal(new URLSearchParams(f.calls.at(-1).body).get('minimum_symbol_number'), '4');
    f.wire = withRevalidatedSources(f.wire, { currentDigit: 'd' });
    await assert.rejects(f.client.search(query), /snapshot changed/);
    assert.deepEqual(f.client.state.pin, result.pin);
  });
  test(`current Initial handles an absent declaration index without inventing provenance (${format})`, async t => {
    const f = await fixture(t, { format, symbols: true, unavailable: 'uninitialized',
      override: { symbols: { name: 'Recover', match: 'prefix', policy: 'optional' } } });
    f.wire = withRevalidatedSources(f.wire);
    const result = await f.client.search({ ...f.request, indexSource: current });
    assert.equal(result.symbols.state, 'unavailable'); assert.equal(result.initialSources.symbols, null);
    assert.equal(result.complete, false); assert.equal(f.client.state.symbolMinimum, null);
  });
}
test('combined source selection is explicit and never switches profiles or retries', async t => {
  const f = await fixture(t, { symbols: true });
  for (const indexSource of ['current', 'strict', 'revalidated', null, true, undefined]) {
    await assert.rejects(f.client.search({ ...f.request, indexSource }));
  }
  assert.equal(f.calls.length, 0);
  await assert.rejects(f.client.search({ ...f.request, indexSource: current }));
  f.wire = withRevalidatedSources(f.wire);
  await assert.rejects(f.client.search(f.request));
  noResultOrCheckpoint(f.client); assert.equal(f.calls.length, 2);
});
for (const [name, corrupt] of Object.entries({
  'context selector removed': c => delete c.index_source,
  'wrong join profile': c => c.retrieval.profile = 'source-initial-retrieval-v1',
  'unbound current head': c => c.retrieval.current_source.source_head += '0',
  'foreign lexical tree': c => c.retrieval.index_sources.lexical.root_tree = '1'.repeat(40),
  'foreign symbol commit': c => c.retrieval.index_sources.symbols.source_commit = '2'.repeat(40),
  'missing symbol position': c => c.retrieval.index_sources.symbols = null,
  'wrong symbol original': c => c.retrieval.symbols.result.source_head = c.retrieval.content.source_head,
  'path moved independently': c => c.retrieval.path.snapshot_token = c.retrieval.snapshot_token,
  'conflicting forge roots': c => {
    const { current_source: selected, index_sources: sources, content, path } = c.retrieval;
    Object.assign(sources.lexical, selected, { forge_position_root: 'alg:2:' + '1'.repeat(64) });
    for (const channel of [content, path]) Object.assign(channel, sources.lexical);
  },
  'undeclared metadata': c => c.retrieval.current_source.credential = 'not-allowed',
  'missing read labels': c => delete c.retrieval.authorization,
})) test(`combined revalidation rejects ${name} before installing a result`, async t => {
  const f = await fixture(t, { symbols: true });
  f.wire = withRevalidatedSources(f.wire); corrupt(f.wire);
  await assert.rejects(f.client.search({ ...f.request, indexSource: current }));
  assert.equal(f.calls.length, 1); noResultOrCheckpoint(f.client);
});
for (const format of ['sha1', 'sha256']) for (const ranked of [false, true]) {
  test(`complete production graph accepts native qualified IDs (${format}, ranked=${ranked})`, async t => {
    const f = await fixture(t, { format, ranked, symbols: true, files: CORPUS, declarations: RANK_DECLARATIONS,
      limits: { context_max_files: 1 } });
    const original = clone(f.wire), result = await f.client.search(f.request);
    assert.equal(f.calls.length, 1); assert.deepEqual(f.wire, original, 'normalization never mutates wire receipts');
    assert.equal(result.context.files.length, 1); assert.equal(result.context.omittedFiles, 1);
    const expected = ranked ? CORPUS[1] : CORPUS[0];
    assert.equal(result.context.files[0].pathHex, hex(expected.path));
    assert.equal(result.context.files[0].blob, bare(original.files[0].blob));
    assert.equal(result.context.files[0].excerpts[0].bytesHex, hex(expected.bytes));
    assert.equal(result.context.complete, false); assert.equal(result.complete, true);
    assert.deepEqual(f.client.state.result, result);
    const sent = f.calls[0], form = new URLSearchParams(sent.body);
    assert.equal(sent.url, '/team/repo.git/api/v1/source/context-initial'); assert.equal(sent.method, 'POST');
    assert.equal(sent.headers.authorization, `Bearer ${TOKEN}`); assert.equal(sent.headers['idempotency-key'], undefined);
    assert.equal(form.get('object_format'), format); assert.equal(form.get('ref'), 'refs/heads/main');
    assert.deepEqual(form.getAll('term_hex'), [hex('recover')]); assert.equal(form.get('symbol_name_hex'), hex('Recover'));
    assert.equal(form.get('context_max_files'), '1'); assert.equal(form.get('context_selection'), ranked ? PROFILE : null);
    if (ranked) {
      const winner = result.context.ranking.selected[0];
      assert.equal(winner.score_q16, 4279); assert.deepEqual(winner.contributions.map(c => c.score_q16), [1057, 1074, 2148]);
      assert.equal(winner.blob, result.context.files[0].blob);
    }
    const exported = JSON.parse(contextReport(result));
    assert.equal(JSON.stringify(exported).includes(TOKEN), false);
    assert.equal(exported.context.files[0].blob, result.context.files[0].blob);
  });
}
for (const format of ['sha1', 'sha256']) {
  test(`full production pipeline retains legacy bare IDs (${format})`, async t => {
    const f = await fixture(t, { format, ranked: true });
    // Existing accepted wire spelling remains supported alongside native Display.
    for (const c of [f.wire.retrieval.content, f.wire.retrieval.path]) for (const h of c.hits) h.blob = bare(h.blob);
    for (const row of [...f.wire.files, ...f.wire.ranking.selected]) row.blob = bare(row.blob);
    assert.equal((await f.client.search(f.request)).context.files.length, 2);
  });
  test(`full-file navigation verifies native identity and all channels (${format})`, async t => {
    const f = await fixture(t, { format, symbols: true });
    const result = await f.client.search(f.request);
    for (const channel of ['content', 'path', 'symbols']) {
      const file = await f.client.openInitial(channel, 0);
      assert.equal(file.blobVerified, true); assert.equal(file.coverageVerified, false);
      assert.deepEqual(Buffer.from(file.bytes), FILES[0].bytes); assert.equal(file.initialChannel, channel);
      assert.deepEqual(file.pin, result.pin); assert.deepEqual(file.generationVector, result.vector);
      if (channel === 'symbols') assert.equal(file.symbolNameVerified, true);
      else assert.equal(file.wordSpansVerified, true);
    }
    assert.equal(f.calls.length, 4);
    for (const call of f.calls.slice(1)) {
      const body = new URLSearchParams(call.body);
      assert.equal(call.url, '/team/repo.git/api/v1/source/blob');
      assert.equal(body.get('expected_head'), result.pin.head); assert.equal(body.get('expected_commit'), result.pin.commit);
      assert.equal(call.headers['idempotency-key'], undefined);
    }
  });
}

test('path-only, byte-only and empty sources keep native bounds and byte coordinates', async t => {
  const files = [ { path: Buffer.from('ff2f7265636f7665722e7273', 'hex'), bytes: Buffer.from([0, 255, 60, 62]) },
    { path: Buffer.from('empty/recover.rs'), bytes: Buffer.alloc(0) } ];
  const f = await fixture(t, { files, limits: { context_radius_bytes: 0 } });
  const result = await f.client.search(f.request);
  assert.equal(result.content.hits.length, 0); assert.equal(result.path.hits.length, 2);
  assert.equal(result.context.files[0].sourceBytes, 0); assert.equal(result.context.files[0].excerpts[0].bytesHex, '');
  assert.equal(result.context.files[1].pathHex, hex(files[0].path));
  assert.equal(result.context.files[1].excerpts[0].bytesHex, '00ff');
  const file = await f.client.openInitial('path', 1);
  assert.equal(file.blobVerified, true); assert.deepEqual(Buffer.from(file.bytes), files[0].bytes);
});

test('no-match hydration returns an explicit empty result; disabled hydration stays index-only', async t => {
  const f = await fixture(t, { files: [{ path: Buffer.from('note.txt'), bytes: Buffer.from('Nothing to select.\n') }] });
  const result = await f.client.search(f.request);
  assert.equal(result.context.complete, true); assert.deepEqual(result.context.files, []);
  assert.equal(result.context.sourceBlobsRead, 0);
  const { context, ...indexOnly } = f.request;
  const second = await f.client.search(indexOnly);
  assert.equal(second.context, undefined); assert.equal(f.calls.length, 2);
  assert.equal(f.calls[1].url, '/team/repo.git/api/v1/source/search-initial');
  assert.equal([...new URLSearchParams(f.calls[1].body).keys()].some(key => key.startsWith('context_')), false);
});

test('fresh reads carry both validated generations and exact original source', async t => {
  const f = await fixture(t, { symbols: true });
  const original = await f.client.search(f.request);
  const content = f.wire.retrieval.content, path = f.wire.retrieval.path;
  path.selected_index_number = 9; path.selected_index_token = `alg:2:${'f'.repeat(64)}`;
  await f.client.search(f.request);
  const sent = new URLSearchParams(f.calls[1].body);
  assert.equal(sent.get('expected_head'), original.pin.head); assert.equal(sent.get('expected_commit'), original.pin.commit);
  assert.equal(sent.get('minimum_lexical_number'), '7'); assert.equal(sent.get('minimum_symbol_number'), '4');
  assert.equal(f.client.state.indexMinimum.number, 9);
  content.selected_index_number = 9; content.selected_index_token = path.selected_index_token;
  await f.client.search(f.request); // Both child observations satisfy the retained floor.
  assert.equal(new URLSearchParams(f.calls[2].body).get('minimum_lexical_number'), '9');
  assert.equal(content.index_number, 7, 'the queried generation is not rewritten by head observation');
});

for (const reason of ['uninitialized', 'stale']) {
  test(`optional unavailable declarations are explicit, not fabricated (${reason})`, async t => {
    const f = await fixture(t, { ranked: true, symbols: true, unavailable: reason,
      override: { symbols: { name: 'Recover', match: 'prefix', policy: 'optional' } } });
    const result = await f.client.search(f.request);
    assert.equal(result.symbols.state, 'unavailable'); assert.equal(result.complete, false);
    assert.equal(result.context.complete, false); assert.equal(result.vector.symbols, null);
    assert.equal(f.client.state.symbolMinimum, null);
    await assert.rejects(f.client.openInitial('symbols', 0)); assert.equal(f.calls.length, 1);
  });
}

const corruptIds = {
  'wrong hash domain': (value, format) => `${format === 'sha1' ? 'sha256' : 'sha1'}:${bare(value)}`,
  'wrong digest': (_, format) => `${format}:${'8'.repeat(format === 'sha1' ? 40 : 64)}`,
  'all zero': (_, format) => `${format}:${'0'.repeat(format === 'sha1' ? 40 : 64)}`,
  'upper case': value => value.toUpperCase(), 'short digest': value => value.slice(0, -1),
  'double domain': (value, format) => `${format}:${value}`, 'non-string': () => 7,
};
for (const location of ['files', 'ranking']) for (const [name, change] of Object.entries(corruptIds)) {
  test(`${location}: ${name} cannot install any result or checkpoint`, async t => {
    const format = location === 'files' ? 'sha1' : 'sha256';
    const f = await fixture(t, { format, ranked: true });
    const row = location === 'files' ? f.wire.files[0] : f.wire.ranking.selected[0];
    row.blob = change(row.blob, format);
    await assert.rejects(f.client.search(f.request), /Source context/);
    assert.equal(f.calls.length, 1); noResultOrCheckpoint(f.client);
  });
}
for (const [name, corrupt] of Object.entries({
  'inner profile': r => { r.retrieval.profile = 'invented'; },
  'inner hash domain': r => { r.retrieval.content.hits[0].blob = `sha256:${'a'.repeat(64)}`; },
  'inner scope': r => { r.retrieval.path.repository_id = '9'.repeat(32); },
  'inner source pin': r => { r.retrieval.path.source_commit = `sha1:${'1'.repeat(40)}`; },
  'inner vector': r => { r.retrieval.generation_vector.lexical.index_number++; },
  'inner retained accounting': r => { r.retrieval.retained_result_bytes++; },
  'outer byte accounting': r => { r.source_bytes_read++; },
  'outer selection': r => { r.ranking.selected.reverse(); },
  'outer excerpt': r => { r.files[0].excerpts[0].untrusted_bytes_hex = '00'; },
})) {
  test(`${name}: the real validators reject before state installation`, async t => {
    const f = await fixture(t, { ranked: true }); corrupt(f.wire);
    await assert.rejects(f.client.search(f.request)); noResultOrCheckpoint(f.client); assert.equal(f.calls.length, 1);
  });
}

test('failed hydration cannot poison previously validated pins or generation floors', async t => {
  const f = await fixture(t, { symbols: true, ranked: true });
  await f.client.search(f.request); const before = f.client.state;
  for (const child of [f.wire.retrieval.content, f.wire.retrieval.path]) child.selected_index_number = 99;
  f.wire.files[0].blob = `sha1:${'0'.repeat(40)}`;
  await assert.rejects(f.client.search(f.request));
  assert.equal(f.client.state.result, null); assert.deepEqual(f.client.state.pin, before.pin);
  assert.deepEqual(f.client.state.indexMinimum, before.indexMinimum); assert.deepEqual(f.client.state.symbolMinimum, before.symbolMinimum);
  assert.equal(f.calls.length, 2);
});

for (const format of ['sha1', 'sha256']) {
  for (const route of ['openSymbol', 'openInitial', 'verifyContext']) {
    test(`${format} ${route} honors queued line cancellation on declaration-only results`, async t => {
      // Neither lexical channel has a hit. A word scan cannot deliver the
      // queued event on behalf of the line scanner. Each gap between hits is
      // shorter than 64 KiB, and CR and LF land on different source pages.
      const path = Buffer.from('src/lib.rs'), bytes = Buffer.concat([
        Buffer.from('        pub fn RecoverFirst() {}\n'), Buffer.alloc(65502, 32),
        Buffer.from('\r\npub fn r#Recover() {}\n')
      ]);
      assert.equal(bytes[65536], 10);
      const declarations = [{ path, name: 'RecoverFirst', at: 15 },
        { path, name: 'Recover', at: 65546, raw: true }];
      let armed = false;
      const cryptoImpl = { subtle: { digest: async (...args) => {
        const hash = await webcrypto.subtle.digest(...args);
        if (armed) { armed = false; setTimeout(() => f.client.cancel(), 0); }
        return hash;
      } } };
      const f = await fixture(t, { format, cryptoImpl, symbols: true, files: [{ path, bytes }],
        declarations, override: { terms: ['absent'] } });
      if (route === 'openSymbol') f.intercept = (req, res) => {
        if (!req.url.endsWith('/source/search-symbols-index')) return false;
        json(res, f.wire.retrieval.symbols.result);
        return true;
      };
      const result = await f.client.search(route === 'openSymbol'
        ? { mode: 'symbols', nameHex: hex('Recover'), match: 'prefix' } : f.request);
      if (route !== 'openSymbol') assert.equal(result.content.hits.length + result.path.hits.length, 0);
      const before = f.client.state;
      const open = () => route === 'openSymbol' ? f.client.openSymbol(1)
        : route === 'openInitial' ? f.client.openInitial('symbols', 1) : f.client.verifyContext();
      armed = true;
      await assert.rejects(open(), /superseded/);
      assert.deepEqual(f.client.state, before);
      assert.equal(f.calls.length, 3);
      const retry = await open();
      assert.equal(f.calls.length, 5);
      if (route === 'verifyContext') {
        assert.equal(retry.files[0].declarations, 2);
        assert.equal(retry.requests, 2);
      } else {
        assert.equal(retry.symbolNameVerified, true);
        assert.deepEqual([retry.hit.line, retry.hit.column, retry.hit.rawIdentifier], [3, 10, true]);
        assert.ok(bytes.equals(retry.bytes));
      }
      assert.deepEqual(f.client.state, before);
    });
  }
  for (const route of ['openIndexed', 'openInitial', 'verifyContext']) {
    test(`${format} ${route} honors queued cancellation during an ASCII word and retries on the same pin`, async t => {
      // Make the first complete term start on one page and finish on the next.
      const bytes = Buffer.concat([Buffer.alloc(65534, 32), Buffer.from('ReCoVeR recover')]);
      let armed = false;
      const cryptoImpl = { subtle: { digest: async (...args) => {
        const hash = await webcrypto.subtle.digest(...args);
        if (armed) {
          armed = false;
          setTimeout(() => f.client.cancel(), 0);
        }
        return hash;
      } } };
      const f = await fixture(t, { format, cryptoImpl, files: [{ path: Buffer.from('recover.txt'), bytes }] });
      const indexed = route === 'openIndexed';
      if (indexed) f.intercept = (req, res) => {
        if (!req.url.endsWith('/source/search-index')) return false;
        json(res, f.wire.retrieval.content);
        return true;
      };
      const result = await f.client.search(indexed
        ? { mode: 'indexed', channel: 'content', termsHex: f.request.termsHex } : f.request);
      const hit = (indexed ? result : result.content).hits[0];
      assert.deepEqual(hit.spans, [{ queryIndex: 0, offset: 65534, length: 7 }]);
      const before = f.client.state;
      const open = () => indexed ? f.client.openIndexed(0)
        : route === 'openInitial' ? f.client.openInitial('content', 0) : f.client.verifyContext();
      armed = true;
      await assert.rejects(open(), /superseded/);
      assert.deepEqual(f.client.state, before);
      const retry = await open();
      if (route === 'verifyContext') {
        assert.ok(retry.completeSelectedContext);
        assert.equal(retry.requests, 2);
        assert.equal(retry.sourceBytesRead, bytes.length);
      } else {
        assert.ok(retry.wordSpansVerified && retry.blobVerified);
        assert.deepEqual(Buffer.from(retry.bytes), bytes);
      }
      assert.deepEqual(f.calls.slice(1).map(call => {
        const fields = new URLSearchParams(call.body);
        assert.equal(fields.get('expected_head'), before.pin.head);
        assert.equal(fields.get('expected_commit'), before.pin.commit);
        return Number(fields.get('offset'));
      }), [0, 65536, 0, 65536]);
    });
  }
}

for (const format of ['sha1', 'sha256']) test(`${format}: one pinned read locates all terms in query order`, async t => {
  const path = Buffer.from('src/zeta/alpha.txt'), bytes = Buffer.from('zeta\r\n界 alpha\n');
  const f = await fixture(t, { format, files: [{ path, bytes }], limits: { context_radius_bytes: 0 },
    override: { terms: ['ZETA', 'alpha'] } });
  const result = await f.client.search(f.request);
  const receipt = await f.client.verifyContext({ maxRequests: 1, maxSourceBytes: bytes.length });
  const summary = contextVerificationSummary(result, receipt);
  assert.deepEqual(summary.files[0].locations, [
    { channel: 'content', queryIndex: 0, offset: 10, length: 5, line: 2, column: 5 },
    { channel: 'content', queryIndex: 1, offset: 0, length: 4, line: 1, column: 1 },
    { channel: 'path', queryIndex: 0, offset: 9, length: 5 },
    { channel: 'path', queryIndex: 1, offset: 4, length: 4 },
  ]);
  assert.equal(f.calls.length, 2);
  assert.equal(new URLSearchParams(f.calls[1].body).get('expected_commit'), result.pin.commit);
});

test('multi-page full-blob verification preserves exact snapshot and byte identity', async t => {
  const bytes = Buffer.concat([Buffer.from('recover\n'), Buffer.alloc(140000, 32)]);
  const f = await fixture(t, { format: 'sha256', files: [{ path: Buffer.from('recover.txt'), bytes }] });
  const result = await f.client.search(f.request), file = await f.client.openInitial('content', 0);
  assert.equal(file.blobVerified, true); assert.deepEqual(Buffer.from(file.bytes), bytes);
  assert.equal(f.calls.length, 4);
  assert.deepEqual(f.calls.slice(1).map(c => Number(new URLSearchParams(c.body).get('offset'))), [0, 65536, 131072]);
  for (const call of f.calls.slice(1)) assert.equal(new URLSearchParams(call.body).get('expected_head'), result.pin.head);
});
for (const format of ['sha1', 'sha256']) test(`large context charges exact pages before reading (${format})`, async t => {
  const page = 1024 * 1024, bytes = Buffer.alloc(page + 1, 32); bytes.write('recover');
  const f = await fixture(t, { format, files: [{ path: Buffer.from('recover.txt'), bytes }] });
  const result = await f.client.search(f.request);
  for (const limits of [{ maxRequests: 1 }, { maxSourceBytes: page }]) {
    await assert.rejects(f.client.verifyContext(limits), /budget|limit/);
    assert.equal(f.calls.length, 1);
  }
  const verified = await f.client.verifyContext({ maxRequests: 2, maxSourceBytes: bytes.length });
  assert.equal(verified.requests, 2); assert.equal(verified.sourceBytesRead, bytes.length);
  assert.deepEqual(f.calls.slice(1).map(c => {
    const p = new URLSearchParams(c.body);
    assert.equal(p.get('expected_commit'), result.pin.commit); assert.equal(p.get('expected_head'), result.pin.head);
    return [Number(p.get('offset')), Number(p.get('limit'))];
  }), [[0, page], [page, page]]);
});

for (const failure of ['bytes', 'snapshot']) {
  test(`full-file navigation refuses changed ${failure} instead of authenticating an excerpt`, async t => {
    const f = await fixture(t); const result = await f.client.search(f.request);
    f.intercept = (_, response, received) => {
      if (!received.url.endsWith('/source/blob')) return false;
      const hit = result.content.hits[0], data = Buffer.from(f.files[0].bytes);
      if (failure === 'bytes') data[data.length - 1] ^= 1;
      const raw = { ...f.wire.retrieval.content, type: 'source_blob', path_hex: hit.pathHex, offset: 0,
        symlink_followed: false, kind: 'file', object_id: `sha1:${hit.blob}`, total_bytes: data.length,
        content_hex: hex(data), returned_bytes: data.length, next_offset: null };
      if (failure === 'snapshot') raw.snapshot_token = `alg:2:${'e'.repeat(64)}`;
      json(response, raw); return true;
    };
    await assert.rejects(f.client.openInitial('content', 0), failure === 'bytes' ? /blob identity/ : /snapshot changed/);
    assert.equal(f.calls.length, 2); assert.deepEqual(f.client.state.pin, result.pin);
  });
}
