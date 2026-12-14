import test from 'node:test';
import assert from 'node:assert/strict';
import { CodeSearch } from '../../crates/fgit-node/src/smart_http/server/browser/search.mjs';
import { verifyFileWordSpans } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-verify.mjs';
import { indexCommand, indexQuery, initialCommand, initialQuery, initialReply, verifyIndexedFile, verifyWordSpans } from '../../crates/fgit-node/src/smart_http/server/browser/search-index.mjs';
import { crypto, token, href, hex, fixture, json, nativeHash, deferred } from './search-index-fixtures.mjs';
import { partialReply, revalidatedReply } from './search-index-omission-fixtures.mjs';
import { fixture as combinedFixture } from './search-initial-fixtures.mjs';
import { mount, readQuery } from '../../crates/fgit-node/src/smart_http/server/browser/search-view.mjs';
import { contextReport } from '../../crates/fgit-node/src/smart_http/server/browser/search-context.mjs';
import { dom } from './search-dom-fixture.mjs';
import { input as seed, report, withReadLabels } from '../operator/source_context_fixtures.mjs';

const profile = 'unicode-word-postings-v1';
const selected = { reference: 'refs/heads/main', format: 'sha1' };
const input = (...terms) => ({ mode: 'indexed', channel: 'content', tokenProfile: profile, termsHex: terms.map(hex) });
const span = (offset, length) => ({ queryIndex: 0, offset, length });

test('a word at the scan boundary polls before EOF or a crossing scalar’s delimiter', async () => {
  const query = indexQuery(input('𐐀'));
  for (const [offset, suffix, expectedPolls] of [[65532, '', 18], [65535, '\n', 19]]) {
    const body = Buffer.concat([Buffer.alloc(offset, 32), Buffer.from('𐐀' + suffix)]);
    let polls = 0;
    // Sixteen 4 KiB polls precede the boundary. A pending cancellation
    // must win over even an invalid witness when the word is completed.
    await assert.rejects(verifyFileWordSpans(body, query, [span(offset + 1, 4)], () => {
      if (++polls === 17) throw new Error('cancelled at boundary');
    }), /cancelled at boundary/);
    polls = 0;
    const result = await verifyFileWordSpans(body, query, [span(offset, 4)], () => { polls++; });
    assert.deepEqual(result, [{ line: 1, column: offset + 1 }]);
    assert.equal(polls, expectedPolls);
  }
});

test('Unicode query order is canonical but the wire keeps one bounded input spelling per term', () => {
  const expanded = 'İ'.repeat(64);
  const raw = input('東京', '𐐀', expanded, 'K', 'k', 'ΟΣ', 'Ａ', 'é', 'e\u0301');
  const q = indexQuery(raw);
  assert.deepEqual(q.termsHex, ['e\u0301', 'i\u0307'.repeat(64), 'k', 'é', 'οσ', '東京', 'ａ', '𐐨'].map(hex));
  assert.deepEqual(indexQuery({ ...raw, termsHex: [...raw.termsHex].reverse() }), q);
  const { channel, ...combined } = raw;
  const initial = initialQuery({ ...combined, mode: 'initial', symbol: { nameHex: hex('Pick') } });
  for (const body of [indexCommand(selected, null, q), initialCommand(selected, null, initial)]) {
    const form = new URLSearchParams(body);
    assert.deepEqual(form.getAll('token_profile'), [profile]);
    assert.deepEqual(form.getAll('term_hex'), ['e\u0301', expanded, 'k', 'é', 'ΟΣ', '東京', 'Ａ', '𐐀'].map(hex));
  }
  assert.equal(new URLSearchParams(initialCommand(selected, null, initial)).get('symbol_name_hex'), hex('Pick'));
});

test('combined search keeps declaration case and budgets independent on a Unicode index', () => {
  const { input, reply } = combinedFixture();
  const q = initialQuery({ ...input, tokenProfile: profile });
  Object.assign(reply, { schema_version: 2, token_profile: profile });
  for (const channel of [reply.content, reply.path]) Object.assign(channel, { schema_version: 3, profile, token_profile: profile });
  const both = initialReply(reply, selected, q);
  assert.equal(both.symbols.result.hits[0].nameHex, hex('Needle'));
  assert.deepEqual(both.content.query.termsHex, [hex('needle')]);
  assert.deepEqual(both.path.query.prefixesHex, [hex('src')]);
  const over = structuredClone(reply);
  over.content.work_units = Math.ceil(q.maxWork / 3) + 1;
  over.completed_work_units += over.content.work_units - reply.content.work_units;
  assert.throws(() => initialReply(over, selected, q), /index work/);
  reply.symbols.result.token_profile = profile;
  assert.throws(() => initialReply(reply, selected, q), /declaration/);
});

test('unsupported profiles, malformed words and invalid UTF-8 refuse before network I/O', async () => {
  const f = fixture(), c = await connected(f);
  const ascii = { mode: 'indexed', channel: 'content', termsHex: [hex('Pick')] };
  assert.equal(new URLSearchParams(indexCommand(selected, null, indexQuery(ascii))).has('token_profile'), false);
  for (const invalid of [input(''), input('x-y'), input('Ω Ω'), input('İ'.repeat(65)), input(...Array(33).fill('語')),
    { ...input('a'), termsHex: ['ff'] }, { ...ascii, tokenProfile: 'other' }, { ...ascii, tokenProfile: null },
    { ...ascii, termsHex: [hex('東京')] }]) await assert.rejects(c.search(invalid));
  assert.equal(f.calls.length, 0);
});

test('Unicode positions count the original bytes and only the first complete matching word', () => {
  for (const [raw, query] of [['K'.repeat(100), 'k'.repeat(100)], ['東京', '東京'], ['İ', 'i\u0307'],
    ['ΟΣ', 'οσ'], ['e\u0301', 'E\u0301'], ['𐐀', '𐐨']]) {
    const q = indexQuery(input(query)), n = Buffer.byteLength(raw);
    const bytes = Buffer.concat([Buffer.of(0xff), Buffer.from(raw), Buffer.of(0xfe), Buffer.from(raw)]);
    verifyWordSpans(bytes, q, [span(1, n)]);
    assert.throws(() => verifyWordSpans(bytes, q, [span(n + 2, n)]));
    assert.throws(() => verifyWordSpans(bytes, q, [span(1, n + 1)]));
    for (const adjacent of ['𐐀', '乙', '\u0301', '_', 'Ⅷ']) {
      assert.throws(() => verifyWordSpans(Buffer.from(adjacent + raw), q, [span(Buffer.byteLength(adjacent), n)]));
      assert.throws(() => verifyWordSpans(Buffer.from(raw + adjacent), q, [span(0, n)]));
    }
  }
  const large = Buffer.from('語'.repeat(8000) + ' k');
  let calls = 0;
  assert.throws(() => verifyWordSpans(large, indexQuery(input('K')), [span(24001, 1)], () => {
    if (++calls === 3) throw new Error('stop scanning');
  }), /stop scanning/);
});

test('Unicode scalar boundaries preserve the next word after invalid or partial UTF-8', () => {
  const q = indexQuery(input('𐐀語'));
  const word = Buffer.from('𐐀語');
  // Overlong encodings of ASCII letters, surrogate code points, invalid
  // continuation bytes, U+110000, truncated prefixes and valid separators.
  for (const prefix of ['80', 'c181', 'e08181', 'f0808181', 'eda080', 'edbfbf', 'f4908080',
    'f5808080', 'c2', 'e1', 'e180', 'f1', 'f180', 'f18080', 'efbbbf', 'f48fbfbf', 'f09f8c8d']) {
    const left = Buffer.concat([Buffer.from('A'), Buffer.from(prefix, 'hex')]);
    const source = Buffer.concat([left, word, Buffer.from(prefix, 'hex'), Buffer.from('Z')]);
    verifyWordSpans(source, q, [span(left.length, word.length)]);
    assert.throws(() => verifyWordSpans(source, q, [span(left.length + 1, word.length)]));
  }
  for (const adjacent of ['À', 'ߊ', 'ࠀ', '힣', '𐀀', '𠀀']) {
    const left = Buffer.from(adjacent);
    assert.throws(() => verifyWordSpans(Buffer.concat([left, word]), q, [span(left.length, word.length)]));
  }
});

test('a long Unicode word never turns into a suffix hit on a later page', async () => {
  const term = Buffer.from('𐐀Kİ'), q = indexQuery(input('𐐨ki\u0307'));
  const body = Buffer.concat([Buffer.alloc(65536, 97), term, Buffer.of(0xc2), term, Buffer.of(255), term]);
  const offset = 65536 + term.length + 1;
  const verify = at => verifyIndexedFile(body, {
    blob: nativeHash(body, 'sha256'), contentBytes: body.length, spans: [span(at, term.length)],
  }, q, 'sha256', crypto, () => {});
  assert.equal((await verify(offset)).wordSpansVerified, true);
  await assert.rejects(verify(65536), /first complete word/);
  await assert.rejects(verify(offset + term.length + 1), /first complete word/);
});

async function connected(f) {
  const client = new CodeSearch({ href, fetchImpl: f.fetchImpl, cryptoImpl: crypto });
  await client.connect(token, f.common.ref, f.algorithm);
  return client;
}

// Independent first-span coordinates. The existing peer supplies the pinned
// source envelope and native blob hashes, not the expected Unicode matches.
function page(format, channel) {
  const text = 'İ'.repeat(64), normalized = 'i\u0307'.repeat(64);
  const f = fixture(format, ['a', 'b'].map(name => ({
    path: Buffer.concat([Buffer.from(name + '/'), Buffer.of(255), Buffer.from(text + '.txt')]),
    bytes: Buffer.from('!' + text + ' ' + text),
  })));
  const query = { ...input(text), channel, maxMatches: 1 };
  f.config.query = (r, { params }) => {
    const n = Number(params.get('after')), file = f.docs[n];
    assert.equal(params.get('token_profile'), profile);
    assert.deepEqual(params.getAll('term_hex'), [hex(text)]);
    Object.assign(r, { profile, token_profile: profile, schema_version: 3, terms_hex: [hex(normalized)],
      returned_hits: 1, complete: n === 1, next_after: n ? null : 1, hits: [{
        document_id: n + 1, path_hex: hex(file.path), blob: file.blob, content_bytes: file.bytes.length,
        spans: [{ query_index: 0, byte_offset: channel === 'content' ? 1 : 3, byte_length: 128 }],
      }] });
  };
  return { f, query };
}

for (const format of ['sha1', 'sha256']) for (const channel of ['content', 'path']) {
  test(format + ' ' + channel + ' pins original terms, checkpoint, cursor and full blob on both pages', async () => {
    const { f, query } = page(format, channel), c = await connected(f);
    const first = await c.search(query);
    assert.equal(first.complete, false);
    assert.throws(() => indexCommand(selected, first.pin, { ...first.query, tokenProfile: 'ascii-word-postings-v1' }, first), /profile/);
    query.termsHex[0] = hex('unrelated');
    assert.equal((await c.openIndexed(0)).wordSpansVerified, true);
    const next = await c.nextIndexed();
    assert.equal(next.complete, true);
    assert.equal(next.hits[0].documentId, 2);
    const params = f.calls[2].params;
    assert.equal(params.get('index_token'), first.index.token);
    assert.equal(params.get('after'), '1');
    assert.equal(params.get('expected_head'), first.pin.head);
    assert.deepEqual(Buffer.from((await c.openIndexed(0)).bytes), f.docs[1].bytes);
  });
}

for (const format of ['sha1', 'sha256']) for (const sourceMode of ['exact', 'revalidated']) {
  test(`${format} ${sourceMode} Unicode continuation cancellation retains the accepted cursor and witnesses`, async () => {
    const { f, query } = page(format, 'path'), c = await connected(f), good = f.config.query;
    f.config.query = (r, call) => {
      good(r, call);
      partialReply(r);
      Object.assign(r, { schema_version: 4, index_profile: 'unicode-word-postings-omissions-v1' });
      if (sourceMode === 'revalidated') revalidatedReply(r);
    };
    const first = await c.search({ ...query, sourceMode }), stable = f.config.query, hold = deferred();
    const accepted = c.state;
    first.query.termsHex[0] = hex('unrelated'); first.nextAfter = 42;
    f.config.query = (r, call) => { stable(r, call); return hold.promise; };
    const pending = assert.rejects(c.nextIndexed());
    c.cancel(); hold.resolve(); await pending;
    assert.deepEqual(c.state, accepted);
    assert.equal(f.calls.length, 2);
    f.config.query = stable;
    assert.deepEqual(Buffer.from((await c.openIndexed(0)).bytes), f.docs[0].bytes);
    const next = await c.nextIndexed();
    assert.equal(next.seen, 2); assert.deepEqual(next.omissions, accepted.result.omissions);
    assert.equal(f.calls[1].body, f.calls[3].body);
  });
}

test('a profile, checkpoint or path witness change cannot advance the indexed result', async () => {
  for (const change of [r => delete r.token_profile, r => r.schema_version = 1, r => r.terms_hex = [hex('i')],
    r => r.profile = 'ascii-word-postings-v1', r => r.hits[0].spans[0].byte_length = 127, r => r.index_number++]) {
    const { f, query } = page('sha256', 'path'), c = await connected(f);
    const first = await c.search(query), good = f.config.query;
    f.config.query = (...args) => { good(...args); change(args[0]); };
    await assert.rejects(c.nextIndexed());
    assert.equal(c.state.result, null);
    assert.deepEqual(c.state.pin, first.pin);
    assert.deepEqual(c.state.indexMinimum, first.selectedIndex);
  }
});

for (const format of ['sha1', 'sha256']) {
  test(`${format} verified first occurrences carry byte columns in term order through EOF`, async () => {
    const body = Buffer.concat([Buffer.from('東京\r\n'), Buffer.alloc(65526, 32), Buffer.of(255),
      Buffer.from('İ\n東京 Ω\r K')]);
    const query = indexQuery(input('Ω', '東京', 'İ', 'k'));
    const originals = ['İ', 'K', 'Ω', '東京'];
    assert.deepEqual(query.termsHex, ['i\u0307', 'k', 'ω', '東京'].map(hex));
    const spans = originals.map((term, queryIndex) => ({
      queryIndex, offset: body.indexOf(term), length: Buffer.byteLength(term),
    }));
    assert.equal(spans[0].offset, 65535);
    const hit = { blob: nativeHash(body, format), contentBytes: body.length, spans };
    const result = await verifyIndexedFile(body, hit, query, format, crypto, () => {});
    assert.deepEqual(result.contentPositions, [
      { line: 2, column: 65528 }, { line: 3, column: 12 },
      { line: 3, column: 8 }, { line: 1, column: 1 },
    ]);
    assert.equal(Object.hasOwn(hit.spans[0], 'line'), false);
  });
}

test('Unicode table drift or a superseded preflight sends no search request', async () => {
  const { f, query } = page('sha1', 'content');
  const cryptoImpl = { subtle: { digest: (name, bytes) => bytes.length > 64
    ? new Uint8Array(32).buffer : crypto.subtle.digest(name, bytes) } };
  const client = new CodeSearch({ href, fetchImpl: f.fetchImpl, cryptoImpl });
  await client.connect(token, f.common.ref, f.algorithm);
  await assert.rejects(client.search(query), /Unicode 17/);
  const c = await connected(f), pending = c.search(query);
  c.cancel();
  await assert.rejects(pending, /superseded/);
  assert.equal(f.calls.length, 0);
  assert.equal(c.state.result, null);
});

for (const sourceMode of ['exact', 'revalidated']) {
  test(sourceMode + ' Unicode pages preserve omissions and reject ASCII coverage metadata', async () => {
    const { f, query } = page('sha256', 'content'), c = await connected(f);
    const original = f.config.query;
    f.config.query = (r, opts) => {
      original(r, opts);
      partialReply(r);
      Object.assign(r, { schema_version: 4, index_profile: 'unicode-word-postings-omissions-v1' });
      if (sourceMode === 'revalidated') revalidatedReply(r);
    };
    const first = await c.search({ ...query, sourceMode });
    assert.equal(first.coverageComplete, false);
    assert.equal(first.omissions[0].pathHex, hex('vendor/oversized.bin'));
    const next = await c.nextIndexed();
    assert.equal(next.complete, true);
    assert.equal(next.coverageComplete, false);
    assert.deepEqual(next.omissions, first.omissions);
    if (sourceMode === 'revalidated') assert.equal(next.sources.indexed.source_head, 'original-authority-head');
    const good = f.config.query;
    f.config.query = (...args) => { good(...args); args[0].index_profile = 'ascii-word-postings-omissions-v1'; };
    await assert.rejects(c.search({ ...query, sourceMode }), /coverage profile/);
  });
}

test('the mounted selector opts into Unicode, releases old results and leaves scan modes alone', async () => {
  const d = dom({ usePageDefaults: true }), { f } = page('sha1', 'content');
  const ui = mount(d.document, { href }, { cryptoImpl: crypto, urlApi: d.urlApi, fetchImpl: f.fetchImpl });
  const change = (id, value) => { d.get(id).value = value; d.get(id).emit('change'); };
  const selector = d.get('index-token-profile');
  assert.equal(selector.disabled, true);
  d.get('token').value = token;
  await ui.connect();
  change('mode', 'indexed-content');
  change('index-source-mode', 'exact');
  change('max-matches', '1');
  change('query', 'İ'.repeat(64));
  assert.equal(selector.disabled, false);
  assert.equal(readQuery(d.document).tokenProfile, undefined);
  change('index-token-profile', profile);
  await ui.search();
  assert.match(d.get('results').textContent, /Unicode/);
  assert.equal(f.calls.length, 1);
  change('index-token-profile', 'ascii-word-postings-v1');
  assert.equal(d.get('results').textContent, '');
  change('mode', 'initial');
  change('index-token-profile', profile);
  change('encoding', 'hex');
  change('query', hex('東京'));
  assert.equal(readQuery(d.document).tokenProfile, profile);
  assert.deepEqual(readQuery(d.document).termsHex, [hex('東京')]);
  change('mode', 'literal');
  assert.equal(selector.disabled, true);
  assert.equal(readQuery(d.document).tokenProfile, undefined);
  ui.disconnect();
});

function hydrated(format, offset = 1) {
  const text = 'İ'.repeat(64), canonical = 'i\u0307'.repeat(64);
  const path = Buffer.from('src/' + text + '.rs'), body = Buffer.concat([Buffer.alloc(offset, 255), Buffer.from(text), Buffer.of(254)]);
  const blob = format + ':' + nativeHash(body, format);
  // Keep the envelope and byte accounting of an equal-width ASCII source.
  const word = 'a'.repeat(128);
  const wire = withReadLabels(report(seed(format, { terms: [word] }),
    [{ path: 'src/' + word + '.rs', bytes: '!'.repeat(offset) + word + '!' }]));
  for (const part of [wire, wire.retrieval]) Object.assign(part, { schema_version: 2, token_profile: profile });
  for (const channel of [wire.retrieval.content, wire.retrieval.path]) {
    Object.assign(channel, { schema_version: 3, profile, token_profile: profile, terms_hex: [hex(canonical)] });
    Object.assign(channel.hits[0], { blob, path_hex: hex(path) });
  }
  Object.assign(wire.files[0], { blob, path_hex: hex(path) });
  const excerpt = wire.files[0].excerpts[0];
  excerpt.untrusted_bytes_hex = hex(body.subarray(excerpt.byte_offset));
  wire.lineage_metadata_bytes += 2 * (192 - 128);
  const f = fixture(format, [{ path, bytes: body }]), original = f.fetchImpl;
  f.fetchImpl = async (url, options) => {
    if (String(url).endsWith('/source/context-initial')) {
      const params = new URLSearchParams(options.body);
      assert.equal(params.get('token_profile'), profile);
      assert.deepEqual(params.getAll('term_hex'), [hex(text)]);
      return json(wire);
    }
    return original(url, options);
  };
  const { source_head, snapshot_token, source_rcr, source_commit, root_tree } = wire.retrieval.content;
  Object.assign(f.common, { source_head, snapshot_token, source_rcr, source_commit, root_tree });
  return { f, wire, query: { mode: 'initial', tokenProfile: profile, termsHex: [hex(text)], context: {} } };
}

for (const format of ['sha1', 'sha256']) {
  for (const action of ['openInitial', 'verifyContext']) {
    test(format + ' ' + action + ' honors queued cancellation inside a word straddling a page', async () => {
      const { f, query } = hydrated(format, 65535);
      // Queue a real task after hashing. A synchronous loop can call its
      // checkpoint repeatedly without ever letting that task run.
      let armed = false;
      const cryptoImpl = { subtle: { digest: async (...args) => {
        const hash = await crypto.subtle.digest(...args);
        if (armed) { armed = false; setTimeout(() => client.cancel(), 0); }
        return hash;
      } } };
      const client = new CodeSearch({ href, fetchImpl: f.fetchImpl, cryptoImpl });
      await client.connect(token, f.common.ref, format);
      const result = await client.search(query);
      const read = () => action === 'openInitial' ? client.openInitial('content', 0) : client.verifyContext();
      armed = true;
      await assert.rejects(read(), /superseded/);
      assert.deepEqual(client.state.result, result);
      const retry = await read();
      if (action === 'openInitial') {
        assert.equal(retry.wordSpansVerified, true);
        assert.deepEqual(retry.contentPositions, [{ line: 1, column: 65536 }]);
        assert.deepEqual(Buffer.from(retry.bytes), f.docs[0].bytes);
      } else {
        assert.equal(retry.completeSelectedContext, true);
        assert.equal(retry.requests, 2);
        assert.equal(retry.sourceBytesRead, f.docs[0].bytes.length);
        assert.deepEqual(retry.files[0].locations, [
          { channel: 'content', queryIndex: 0, offset: 65535, length: 128, line: 1, column: 65536 },
          { channel: 'path', queryIndex: 0, offset: 4, length: 128 },
        ]);
      }
    });
  }

  test(format + ' indexed witnesses refer to the bytes hashed before yielding', async () => {
    const body = Buffer.from('東京 東京'), q = indexQuery(input('東京'));
    const hit = { blob: nativeHash(body, format), contentBytes: body.length, spans: [span(7, 6)] };
    const pending = verifyIndexedFile(body, hit, q, format, crypto, () => {});
    body.fill(32, 0, 6);
    await assert.rejects(pending, /first complete word/);
  });

  test(format + ' selected bytes, original anchors, lineage and full-blob checks agree', async () => {
    const { f, query, wire } = hydrated(format), c = await connected(f), value = await c.search(query);
    assert.equal(JSON.parse(contextReport(value)).query.tokenProfile, profile);
    assert.deepEqual(value.context.files[0].anchors.map(a => a.length), [128, 128]);
    const receipt = await c.verifyContext();
    assert.equal(receipt.sourceBytesRead, 130);
    assert.equal(receipt.excerptBytesVerified, 130);
    const original = structuredClone(wire);
    for (const edit of [r => { r.lineage_metadata_bytes -= 128; }, r => { delete r.token_profile; },
      r => { r.retrieval.token_profile = 'ascii-word-postings-v1'; },
      r => { r.retrieval.path.schema_version = 1; }, r => { r.files[0].anchors[0].byte_length = 192; },
      r => { r.files[0].excerpts[0].untrusted_bytes_hex = '61' + hex('İ'.repeat(64)) + '20'; }]) {
      Object.assign(wire, structuredClone(original)); edit(wire);
      await assert.rejects(c.search(query));
      assert.equal(c.state.result, null);
      assert.deepEqual(c.state.pin, value.pin);
    }
  });
}
