// Runs the production browser client, validators and mounted page against an
// explicit native-shaped transport double. This is not native Rust execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import { CodeSearch } from '../../crates/fgit-node/src/smart_http/server/browser/search.mjs';
import { indexCommand, indexQuery, indexReply, verifyIndexedFile } from '../../crates/fgit-node/src/smart_http/server/browser/search-index.mjs';
import { verifyRankedFileWordSpans } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-verify.mjs';
import { mount, readQuery } from '../../crates/fgit-node/src/smart_http/server/browser/search-view.mjs';
import { crypto, token, href, hex, documents, rankedFixture } from './search-index-ranked-fixtures.mjs';
import { partialReply } from './search-index-omission-fixtures.mjs';
import { dom } from './search-dom-fixture.mjs';

const input = (channel = 'content', maxMatches = 2) => ({
  mode: 'indexed', sourceMode: 'revalidated', ranked: true, channel,
  termsHex: ['beta', 'ABSENT', 'alpha', 'beta'].map(hex), maxMatches,
});
const paths = ['src/a-alpha.txt', 'src/b-alpha.txt', 'src/c-neither.txt', 'src/m-beta.txt', 'src/z-alpha-beta.txt'];
const corpus = channel => documents().map((doc, i) => channel === 'path' ? { ...doc, path: Buffer.from(paths[i]) } : doc);
const names = result => result.hits.map(hit => Buffer.from(hit.pathHex, 'hex').toString());
async function connect(t, f, options = {}) {
  const client = new CodeSearch({ href, fetchImpl: f.fetchImpl, cryptoImpl: crypto, ...options });
  t.after(() => client.disconnect());
  await client.connect(token, f.common.ref, f.algorithm);
  return client;
}
async function nativeReply(f, rawInput) {
  const query = indexQuery(rawInput), selected = { reference: f.common.ref, format: f.algorithm };
  const params = new URLSearchParams(indexCommand(selected, null, query));
  const reply = f.reply(params);
  await f.config.query(reply, { params });
  return { query, selected, reply };
}

for (const algorithm of ['sha1', 'sha256']) for (const channel of ['content', 'path']) {
  test(`${algorithm} ranked ${channel} returns ANY-term top-k, corpus rarity and deterministic raw-path ties`, async t => {
    const f = rankedFixture(algorithm, corpus(channel)), client = await connect(t, f);
    const first = await client.search(input(channel));
    assert.deepEqual(first.query.termsHex, ['absent', 'alpha', 'beta'].map(hex));
    assert.deepEqual(first.ranking, {
      profile: 'source-lexical-coverage-rarity-v1', scopedDocuments: 5,
      matchedDocuments: 4, frequencies: [0, 3, 2],
    });
    assert.deepEqual(names(first), [f.docs[4], f.docs[3]].map(doc => doc.path.toString()));
    assert.deepEqual(first.hits.map(hit => [hit.documentId, hit.matchedTerms, hit.rarityQ16]), [
      ['5', 2, '229376'], ['4', 1, '131072'],
    ]);
    assert.deepEqual(first.hits.map(hit => hit.spans.map(span => span.queryIndex)), [[1, 2], [2]]);
    assert.equal(first.complete, false); assert.equal(first.nextAfter, null);
    assert.equal(first.coverageComplete, true); assert.equal(client.canContinueIndexed, false);
    assert.equal(f.calls[0].params.get('ranked'), 'true');
    assert.equal(f.calls[0].params.get('source_mode'), 'revalidated');
    assert.deepEqual(f.calls[0].params.getAll('term_hex'), ['absent', 'alpha', 'beta'].map(hex));
    assert.equal(f.calls[0].headers.authorization, `Bearer ${token}`);
    assert.equal(f.calls[0].headers['idempotency-key'], undefined);
    assert.equal(f.calls[0].credentials, 'omit'); assert.equal(f.calls[0].redirect, 'error');
    await assert.rejects(client.nextIndexed(), /No indexed continuation/);
    assert.equal(f.calls.length, 1);

    const all = await client.search(input(channel, 100));
    assert.equal(all.complete, true); assert.equal(all.nextAfter, null);
    assert.deepEqual(names(all), [4, 3, 0, 1].map(i => f.docs[i].path.toString()));
    assert.deepEqual(all.hits.map(hit => hit.rarityQ16), ['229376', '131072', '98304', '98304']);
    assert.deepEqual(all.ranking.frequencies, first.ranking.frequencies);
    assert.deepEqual(all.pin, first.pin); assert.deepEqual(all.index, first.index);
    assert.equal(f.calls[1].params.get('expected_head'), first.pin.head);
    assert.equal(f.calls[1].params.get('minimum_index_number'), first.selectedIndex.number);
    const opened = await client.openIndexed(1);
    assert.equal(opened.wordSpansVerified, true); assert.equal(opened.blobVerified, true);
    assert.deepEqual(Buffer.from(opened.bytes), f.docs[3].bytes);
    if (channel === 'content') {
      assert.equal(opened.contentPositions[0], undefined);
      assert.equal(opened.contentPositions[1], undefined);
      assert.deepEqual(opened.contentPositions[2], { line: 1, column: 1 });
    }

    const scoped = await client.search({ ...input(channel), prefixesHex: [hex(f.docs[3].path)] });
    assert.deepEqual(scoped.ranking.frequencies, [0, 0, 1]);
    assert.equal(scoped.ranking.scopedDocuments, 1); assert.equal(scoped.ranking.matchedDocuments, 1);
    assert.equal(scoped.hits[0].rarityQ16, '65536'); assert.equal(scoped.complete, true);

    const ordinary = await client.search({ ...input(channel), ranked: false });
    assert.equal(ordinary.hits.length, 0); assert.equal(ordinary.complete, true);
    assert.equal(ordinary.ranking, undefined); assert.equal(f.calls.at(-1).params.has('ranked'), false);
    const conjunction = await client.search({ ...input(channel), ranked: false, termsHex: ['alpha', 'beta'].map(hex) });
    assert.deepEqual(names(conjunction), [f.docs[4].path.toString()]);
    assert.equal(conjunction.hits[0].matchedTerms, undefined);
    assert.deepEqual(conjunction.hits[0].spans.map(span => span.queryIndex), [0, 1]);
  });
}

test('ranked preflight accepts only an explicit boolean/current-source query and refuses document cursors before I/O', async t => {
  const f = rankedFixture(), client = await connect(t, f);
  for (const [changed, message] of [
    [{ ranked: 'true' }, /boolean selector/], [{ ranked: 1 }, /boolean selector/],
    [{ ranked: null }, /boolean selector/], [{ sourceMode: 'exact' }, /Current Git source/],
    [{ sourceMode: undefined }, /Current Git source/], [{ channel: 'semantic' }, /indexed content or path/],
    [{ maxMatches: 0 }, /limit/], [{ maxMatches: 101 }, /limit/], [{ after: '1' }, /Unknown or inapplicable field/],
  ]) {
    await assert.rejects(client.search({ ...input(), ...changed }), message);
    assert.equal(f.calls.length, 0);
  }
  const query = indexQuery(input());
  assert.throws(() => indexCommand({ reference: f.common.ref, format: f.algorithm }, null, query, {}), /no document-ID continuation/);
  assert.equal(indexQuery({ ...input(), ranked: false, sourceMode: 'exact' }).ranked, undefined);
  assert.equal((await client.search(input())).hits.length, 2);
});

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm} ranked reply rejects forged scores, counts, ordering, identities and provenance with valid twins`, async t => {
    const f = rankedFixture(algorithm), client = await connect(t, f), query = input('content', 100);
    const good = await client.search(query), pin = client.state.pin, minimum = client.state.indexMinimum;
    const changes = [
      ['score', r => { r.hits[0].rarity_q16 = '229377'; }],
      ['score encoding', r => { r.hits[0].rarity_q16 = 229376; }],
      ['term count', r => { r.hits[0].matched_terms = 1; }],
      ['rank order', r => { [r.hits[0], r.hits[1]] = [r.hits[1], r.hits[0]]; }],
      ['tie order', r => { [r.hits[2], r.hits[3]] = [r.hits[3], r.hits[2]]; }],
      ['document identity', r => { r.hits[1].document_id = r.hits[0].document_id; }],
      ['path identity', r => { r.hits[1].path_hex = r.hits[0].path_hex; }],
      ['matched count', r => { r.matched_documents = 5; }],
      ['scoped count', r => { r.scoped_documents = 6; }],
      ['unscoped count', r => { r.scoped_documents = 4; }],
      ['frequency count', r => { r.term_document_frequencies.pop(); }],
      ['negative frequency', r => { r.term_document_frequencies[1] = -1; }],
      ['excess frequency', r => { r.term_document_frequencies[1] = 5; }],
      ['frequency encoding', r => { r.term_document_frequencies[1] = '3'; }],
      ['false completion', r => { r.complete = false; }],
      ['cursor', r => { r.next_after = '5'; }],
      ['query mode', r => { r.query_mode = 'all'; }],
      ['result type', r => { r.type = 'source_search_index_current'; }],
      ['result profile', r => { r.profile = 'source-lexical-revalidated-v1'; }],
      ['scan completion', r => { r.candidate_scan_complete = false; }],
      ['rank labels', r => { r.ranking_order.reverse(); }],
      ['rank label shape', r => { r.ranking_order = null; }],
      ['rarity scale', r => { r.rarity_scale = 65535; }],
      ['query index', r => { r.hits[0].spans[0].query_index = 3; }],
      ['duplicate query index', r => { r.hits[0].spans[1].query_index = 1; }],
      ['indexed commit', r => { r.indexed_source.source_commit = 'c'.repeat(algorithm === 'sha1' ? 40 : 64); }],
      ['current snapshot', r => { r.current_source.snapshot_token = 'alg:2:' + 'e'.repeat(64); }],
      ['provenance label', r => { r.distinct_provenance = true; }],
      ['generation encoding', r => { r.index_number = '07'; }],
      ['returned count', r => { r.returned_hits--; }],
      ['budget', r => { r.work_units = 16777217; }],
    ];
    for (const [name, change] of changes) {
      f.mutate = change;
      await assert.rejects(client.search(query), undefined, name);
      assert.equal(client.state.result, null, name);
      assert.deepEqual(client.state.pin, pin, name);
      assert.deepEqual(client.state.indexMinimum, minimum, name);
      f.mutate = null;
      assert.deepEqual((await client.search(query)).hits, good.hits, `${name} permitted twin`);
    }
  });

  test(`${algorithm} complete ranked frequencies equal all returned witnesses while top-k retains larger corpus frequencies`, async t => {
    const f = rankedFixture(algorithm), client = await connect(t, f);
    const top = await client.search(input('content', 1));
    assert.equal(top.complete, false);
    assert.deepEqual(top.ranking.frequencies, [0, 3, 2]);
    assert.deepEqual(top.hits[0].spans.map(span => span.queryIndex), [1, 2]);
    assert.equal((await client.search(input('content', 100))).complete, true);
    f.mutate = r => { r.term_document_frequencies[0] = 1; };
    await assert.rejects(client.search(input('content', 100)), /completion or continuation/);
    f.mutate = null;
    assert.equal((await client.search(input('content', 100))).hits.length, 4);
  });

  test(`${algorithm} a coherent forged content score cannot hide another matching word in the full blob`, async t => {
    const f = rankedFixture(algorithm, [{ path: Buffer.from('source.txt'), bytes: Buffer.from('alpha beta') }]);
    const client = await connect(t, f);
    f.mutate = r => {
      const hit = r.hits[0];
      hit.spans = hit.spans.filter(span => span.query_index === 1);
      hit.matched_terms = 1; hit.rarity_q16 = '65536';
      r.term_document_frequencies[2] = 0;
    };
    const accepted = await client.search(input());
    assert.deepEqual(accepted.hits[0].spans.map(span => span.queryIndex), [1]);
    await assert.rejects(client.openIndexed(0), /first complete words/);
    assert.deepEqual(client.state.result, accepted);
    f.mutate = null;
    const good = await client.search(input());
    assert.deepEqual(good.hits[0].spans.map(span => span.queryIndex), [1, 2]);
    assert.equal((await client.openIndexed(0)).wordSpansVerified, true);
  });

  test(`${algorithm} ranked truncation, empty matches and omitted source files remain separate facts`, async t => {
    const f = rankedFixture(algorithm), client = await connect(t, f);
    f.mutate = reply => partialReply(reply);
    const top = await client.search(input());
    assert.equal(top.complete, false); assert.equal(top.coverageComplete, false);
    assert.equal(top.nextAfter, null); assert.equal(top.omissions.length, 1);
    const all = await client.search(input('content', 100));
    assert.equal(all.complete, true); assert.equal(all.coverageComplete, false);
    assert.deepEqual(all.omissions, top.omissions);
    const empty = await client.search({ ...input(), termsHex: [hex('absent')] });
    assert.equal(empty.complete, true); assert.equal(empty.ranking.matchedDocuments, 0);
    assert.equal(empty.coverageComplete, false); assert.deepEqual(empty.omissions, top.omissions);
    f.mutate = reply => { partialReply(reply); reply.omissions = []; };
    await assert.rejects(client.search(input()), /coverage inventory/);
  });
}

test('cancellation interrupts the complete missing-term scan after hash verification and preserves the accepted query', async t => {
  const body = Buffer.alloc(256 * 1024, 32); body.write('alpha');
  const f = rankedFixture('sha256', [{ path: Buffer.from('large.txt'), bytes: body }]);
  let armed = false, cancelled = false, client;
  client = await connect(t, f, { cryptoImpl: { subtle: { async digest(...args) {
    const value = await crypto.subtle.digest(...args);
    if (armed) {
      armed = false;
      setTimeout(() => { cancelled = true; client.cancel(); }, 0);
    }
    return value;
  } } } });
  const result = await client.search({ ...input(), termsHex: ['absent', 'alpha'].map(hex) });
  armed = true;
  await assert.rejects(client.openIndexed(0), /superseded/);
  assert.equal(cancelled, true); assert.deepEqual(client.state.result, result);
  const opened = await client.openIndexed(0);
  assert.equal(opened.wordSpansVerified, true); assert.deepEqual(Buffer.from(opened.bytes), body);
  let checks = 0;
  const positions = await verifyRankedFileWordSpans(body, result.query, result.hits[0].spans, () => { checks++; });
  assert(checks > 64, 'an absent term requires checking beyond the early alpha witness');
  assert.equal(positions[0], undefined); assert.deepEqual(positions[1], { line: 1, column: 1 });
});

for (const algorithm of ['sha1', 'sha256']) for (const channel of ['content', 'path']) {
  test(`${algorithm} ranked Unicode ${channel} keeps normalized query indices and original source byte lengths`, async () => {
    const body = Buffer.concat([Buffer.of(255), Buffer.from('İ 東京')]);
    const f = rankedFixture(algorithm, [
      { path: Buffer.from('src/İ-東京.txt'), bytes: body },
      { path: Buffer.from('src/quiet.txt'), bytes: Buffer.from('neither') },
    ]);
    const rawInput = { ...input(channel), tokenProfile: 'unicode-word-postings-v1', termsHex: ['東京', 'İ', 'absent'].map(hex) };
    // Direct production validation avoids claiming this host's full Unicode
    // table passed CodeSearch's separate browser/runtime compatibility guard.
    const { query, selected, reply } = await nativeReply(f, rawInput);
    const value = indexReply(reply, selected, query);
    assert.deepEqual(value.query.termsHex, ['absent', 'i\u0307', '東京'].map(hex));
    assert.deepEqual(value.ranking.frequencies, [0, 1, 1]);
    assert.equal(value.hits[0].rarityQ16, '196608');
    assert.deepEqual(value.hits[0].spans, [
      { queryIndex: 1, offset: channel === 'content' ? 1 : 4, length: 2 },
      { queryIndex: 2, offset: channel === 'content' ? 4 : 7, length: 6 },
    ]);
    assert.equal((await verifyIndexedFile(body, value.hits[0], query, algorithm, crypto, () => {})).wordSpansVerified, true);
    const changed = structuredClone(reply); changed.hits[0].spans[0].byte_length = 3;
    if (channel === 'path') assert.throws(() => indexReply(changed, selected, query), /first complete words/);
    else {
      const forged = indexReply(changed, selected, query);
      await assert.rejects(verifyIndexedFile(body, forged.hits[0], query, algorithm, crypto, () => {}), /first complete words/);
    }
    for (const change of [r => { delete r.token_profile; }, r => { r.schema_version = 1; }]) {
      const bad = structuredClone(reply); change(bad);
      assert.throws(() => indexReply(bad, selected, query));
    }
  });
}

for (const algorithm of ['sha1', 'sha256']) for (const channel of ['content', 'path']) {
  test(`${algorithm} shipped ranked ${channel} controls render scores and open sparse query-index positions`, async t => {
    const f = rankedFixture(algorithm, corpus(channel)), d = dom({ usePageDefaults: true });
    const { document, get, buttons, html, urlApi } = d;
    assert.match(html, /value="ranked-content">Ranked content words \(ANY\)/);
    assert.match(html, /value="ranked-path">Ranked path words \(ANY\)/);
    get('token').value = token; get('reference').value = f.common.ref; get('format').value = algorithm;
    get('mode').value = `ranked-${channel}`; get('query').value = 'BETA\nabsent\nalpha';
    get('max-matches').value = '2'; get('index-source-mode').value = 'exact';
    const ui = mount(document, { href }, { fetchImpl: f.fetchImpl, cryptoImpl: crypto, urlApi });
    t.after(() => ui.disconnect());
    await ui.connect();
    assert.equal(get('index-source-mode').value, 'revalidated');
    assert.equal(get('index-source-mode').disabled, true);
    assert.equal(get('index-work').disabled, false); assert.equal(get('case').disabled, true);
    assert.equal(get('max-matches').max, '100'); assert.match(get('query-help').textContent, /Any word can match/);
    const query = readQuery(document);
    assert.equal(query.ranked, true); assert.equal(query.channel, channel); assert.equal(query.sourceMode, 'revalidated');
    await ui.search();
    assert.equal(f.calls[0].params.get('ranked'), 'true');
    assert.match(get('results').textContent, /Top 2 of 4 matching documents/);
    assert.match(get('results').textContent, /absent OR alpha OR beta/);
    assert.match(get('results').textContent, /2 of 3 query words · word rarity 3\.500/);
    assert.match(get('results').textContent, /1 of 3 query words · word rarity 2\.000/);
    assert.equal(buttons('results').some(button => button.textContent === 'Next indexed page'), false);
    const calls = f.calls.length; await ui.nextIndexed(); assert.equal(f.calls.length, calls);
    await ui.openIndexed(1);
    const headings = get('file').descendants().filter(element => element.tagName === 'H3').map(element => element.textContent);
    assert.deepEqual(headings, [channel === 'content'
      ? 'beta: content bytes [0, 4); line 1, byte column 1'
      : 'beta: path bytes [6, 10)']);
    assert.match(get('file').textContent, /Native blob verified/);
    assert.doesNotMatch(get('file').textContent, /alpha:|absent:/);
    buttons('file').find(button => button.textContent === 'Download verified file bytes').click();
    assert.deepEqual(Buffer.from(await [...d.urls.values()][0].arrayBuffer()), f.docs[3].bytes);

    get('mode').value = `indexed-${channel}`; get('mode').emit('change');
    get('query').value = 'alpha\nbeta'; get('query').emit('input');
    assert.equal(get('index-source-mode').disabled, false);
    assert.equal(readQuery(document).ranked, undefined);
    await ui.search();
    assert.equal(f.calls.at(-1).params.has('ranked'), false);
    assert.match(get('results').textContent, /alpha AND beta/);
    assert.doesNotMatch(get('results').textContent, /word rarity/);
  });
}
