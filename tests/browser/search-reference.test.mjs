// Production browser clients and real WebCrypto against explicit HTTP fixtures.
// These tests do not claim that a native Rust server executed the requests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { CodeSearch } from '../../crates/fgit-node/src/smart_http/server/browser/search.mjs';
import { selection, fields, coordinates, query } from '../../crates/fgit-node/src/smart_http/server/browser/search-data.mjs';
import { symbolSources } from '../../crates/fgit-node/src/smart_http/server/browser/search-current.mjs';
import { acquireContextPackage, readSourcePackage } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-package.mjs';
import { fixture, literal, batch, regex, TOKEN, HREF } from './search-fixtures.mjs';
import { fixture as indexFixture, hex } from './search-index-fixtures.mjs';
import { fixture as symbolFixture, transport as symbolTransport } from './search-symbol-fixtures.mjs';
import { currentFixture, currentTransport } from './search-symbol-current-fixtures.mjs';
import { fixture as initialFixture, harness } from './search-initial-fixtures.mjs';
import { fixture as progressiveFixture, streamReply, initial, refined } from './search-progressive-fixtures.mjs';
import { repository, definitions, basis, expectedFor } from './search-context-package-fixture.mjs';

const rawHex = hex('refs/heads/') + 'ff';
const references = [
  { name: 'non-UTF-8 bytes', input: 'hex:' + rawHex, hex: rawHex, text: null },
  { name: 'nonbreaking space at end', input: 'refs/heads/release\u00a0', hex: hex('refs/heads/release\u00a0'), text: 'refs/heads/release\u00a0' },
  { name: 'hex-encoded UTF-8', input: 'hex:' + hex('refs/heads/café'), hex: hex('refs/heads/café'), text: 'refs/heads/café' },
];
function bind(value, reference) {
  if (!value || typeof value !== 'object') return;
  if (Object.hasOwn(value, 'ref_hex')) Object.assign(value, { ref: reference.text, ref_hex: reference.hex });
  for (const child of Object.values(value)) bind(child, reference);
}
function wire(form, reference) {
  const key = reference.input.startsWith('hex:') ? 'ref_hex' : 'ref';
  assert.deepEqual(form.getAll(key), [key === 'ref_hex' ? reference.hex : reference.text]);
  assert.equal(form.has(key === 'ref_hex' ? 'ref' : 'ref_hex'), false, 'send exactly one reference spelling');
}
async function connect(t, client, reference, format) {
  t.after(() => client.disconnect());
  await client.connect(TOKEN, reference.input, format);
}

for (const format of ['sha1', 'sha256']) for (const reference of references) {
  test(format + ': ' + reference.name + ' literal, batch and regex navigate exact bytes', async t => {
    for (const input of [literal(), batch(), regex()]) {
      const f = fixture(format); bind(f.identity, reference);
      const client = new CodeSearch(f.options); await connect(t, client, reference, format);
      const found = await client.search(input), opened = await client.openMatch(0, 0);
      assert.ok(found.totalMatches > 0); assert.equal(opened.blobVerified, true);
      assert.deepEqual(Buffer.from(opened.bytes), f.files.find(file => file.pathHex === opened.hit.pathHex).body);
      for (const call of f.calls) wire(new URLSearchParams(call.body), reference);
      const fileRequest = new URLSearchParams(f.calls[1].body);
      assert.equal(fileRequest.get('expected_head'), found.pin.head);
      assert.equal(fileRequest.get('expected_commit'), found.pin.commit);
      client.disconnect();
    }
  });

  test(format + ': ' + reference.name + ' indexed continuation retains exact reference and pins', async t => {
    const f = indexFixture(format); bind(f.common, reference);
    const client = new CodeSearch({ href: HREF, fetchImpl: f.fetchImpl, cryptoImpl: webcrypto });
    await connect(t, client, reference, format);
    const first = await client.search({ mode: 'indexed', channel: 'content', termsHex: [hex('alpha')], maxMatches: 1 });
    const next = await client.nextIndexed(), opened = await client.openIndexed(0);
    assert.deepEqual(next.pin, first.pin); assert.equal(opened.blobVerified, true);
    assert.notEqual(next.hits[0].documentId, first.hits[0].documentId);
    for (const call of f.calls) wire(call.params, reference);
    assert.equal(f.calls[1].params.get('expected_head'), first.pin.head);
    assert.equal(f.calls[1].params.get('expected_commit'), first.pin.commit);
  });

  test(format + ': ' + reference.name + ' strict and revalidated declarations open verified source', async t => {
    for (const revalidated of [false, true]) {
      const f = revalidated ? currentFixture(format) : symbolFixture(format);
      for (const value of [f.source, f.reply, f.current, f.indexed]) bind(value, reference);
      const transport = revalidated ? currentTransport(f) : symbolTransport(f);
      const client = new CodeSearch(transport.options); await connect(t, client, reference, format);
      const found = await client.search(revalidated ? f.currentInput : f.input);
      const opened = await client.openSymbol(0);
      assert.equal(opened.blobVerified, true); assert.equal(opened.symbolNameVerified, true);
      if (revalidated) {
        assert.equal(found.sources.current.ref, reference.text);
        assert.equal(found.sources.indexed.ref_hex, reference.hex);
        assert.equal(transport.calls[1].fields.get('expected_head'), f.current.snapshot_token);
      }
      for (const call of transport.calls) wire(call.fields, reference);
      client.disconnect();
    }
  });

  test(format + ': ' + reference.name + ' combined search retains reference across every channel', async t => {
    const f = initialFixture({ format }); bind(f.source, reference); bind(f.reply, reference);
    const { client, calls } = harness(f); await connect(t, client, reference, format);
    const found = await client.search(f.input);
    for (const channel of ['content', 'path', 'symbols']) {
      assert.equal((await client.openInitial(channel, 0)).blobVerified, true);
    }
    for (const call of calls) wire(call.fields, reference);
    for (const call of calls.slice(1)) assert.equal(call.fields.get('expected_commit'), found.pin.commit);
  });
}

for (const format of ['sha1', 'sha256']) {
  test(format + ': progressive context carries non-UTF-8 reference through Initial and Refined', async t => {
    const reference = references[0], f = progressiveFixture(format), stream = streamReply(), calls = [];
    bind(f.wire, reference);
    const client = new CodeSearch({ href: HREF, cryptoImpl: webcrypto,
      fetchImpl: async (url, options) => {
        calls.push({ url: String(url), form: new URLSearchParams(options.body) });
        stream.attach(options.signal); return stream.response;
      } });
    await connect(t, client, reference, format);
    let initialSeen = false;
    const pending = client.search(f.request, { progressive: true, onInitial: () => { initialSeen = true; } });
    stream.record(initial(f.wire)); stream.record(refined(f.wire)); stream.close();
    const result = await pending;
    assert.equal(initialSeen, true); assert.equal(result.progressive.phase, 'Refined');
    assert.ok(result.context.files.length > 0); assert.equal(calls.length, 1);
    assert.ok(calls[0].url.endsWith('/source/search-progressive')); wire(calls[0].form, reference);
  });

  test(format + ': non-UTF-8 context membership and package verify against independent Git bytes', async () => {
    const reference = references[0], repo = repository(format, definitions), calls = [];
    bind(repo.common, reference);
    const selected = basis(repo), expected = expectedFor(repo);
    const request = async (path, options) => {
      const form = new URLSearchParams(options.body); calls.push({ path, form });
      wire(form, reference);
      assert.equal(form.get('expected_head'), selected.pin.head);
      assert.equal(form.get('expected_commit'), repo.commit);
      return { value: repo.answer(path.slice('source/'.length), form) };
    };
    const captured = await acquireContextPackage(selected, reference.input, repo.commit, request, webcrypto);
    const replay = await readSourcePackage(new TextEncoder().encode(captured.serialized), expected, webcrypto);
    assert.equal(replay.verified.commit, repo.commit);
    assert.equal(replay.verified.authorityVerified, false);
    assert.deepEqual(replay.package, captured.package);
    assert.deepEqual(new Set(calls.map(call => call.path)), new Set(['source/commit', 'source/tree', 'source/blob']));
    await assert.rejects(acquireContextPackage(selected, reference.input, repo.commit, async (path, options) => {
      const reply = repo.answer(path.slice('source/'.length), new URLSearchParams(options.body));
      return { value: { ...reply, ref: 'refs/heads/\ufffd' } };
    }, webcrypto), /source or read scope changed/);
  });
}

test('reference byte limits, Unicode identities and query fields remain exact', () => {
  for (const bytes of [1024, 1025]) {
    const reference = 'refs/heads/' + 'a'.repeat(bytes - 11);
    for (const spelling of [reference, 'hex:' + hex(reference)]) {
      if (bytes === 1024) assert.equal(selection(spelling, 'sha1').reference, spelling);
      else assert.throws(() => selection(spelling, 'sha1'));
    }
  }
  for (const value of ['hex:', 'hex:0', 'hex:FF', 'hex:' + hex('refs/heads/a b'),
    'hex:' + hex('refs/heads/a..b'), 'refs/heads/a\u0000b', 'refs/heads/a\ud800']) {
    assert.throws(() => selection(value, 'sha1'));
  }
  for (const key of ['ref', 'ref_hex', 'unknown']) assert.throws(() => query({ ...literal(), [key]: 'unexpected' }));
  const composed = 'refs/heads/café', decomposed = 'refs/heads/cafe\u0301', f = fixture();
  bind(f.identity, { text: composed, hex: hex(composed) });
  assert.notEqual(hex(composed), hex(decomposed));
  assert.throws(() => coordinates(f.identity, selection(decomposed, 'sha1')), /Wrong source selection/);
  assert.deepEqual(fields(selection('hex:' + hex(composed), 'sha1')), { object_format: 'sha1', ref_hex: hex(composed) });
});

test('nullable reference text is accepted only when the exact bytes cannot decode as UTF-8', () => {
  for (const reference of references) {
    const f = fixture(); bind(f.identity, reference);
    const selected = selection(reference.input, 'sha1');
    coordinates(f.identity, selected);
    for (const ref of [reference.input, reference.text === null ? 'refs/heads/\ufffd' : null, 'refs/heads/other']) {
      if (ref !== reference.text) assert.throws(() => coordinates({ ...f.identity, ref }, selected));
    }
    const symbols = currentFixture();
    for (const value of [symbols.source, symbols.reply, symbols.current, symbols.indexed]) bind(value, reference);
    symbolSources(symbols.wrapper());
    const changed = symbols.wrapper(); changed.current_source.ref = reference.text === null ? 'refs/heads/\ufffd' : null;
    assert.throws(() => symbolSources(changed));
    const extra = symbols.wrapper(); extra.current_source.ref_alias = reference.input;
    assert.throws(() => symbolSources(extra), /Incomplete indexed source provenance/);
  }
});
