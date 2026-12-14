import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { command, query, validate, acquire } from '../../scripts/operator/source_context.mjs';
import { continuationQuery } from '../../scripts/operator/source_context_continue.mjs';
import { input, hex, report, TOKEN } from './source_context_fixtures.mjs';

const profile = 'unicode-word-postings-v1';
const unicode = (terms, format = 'sha1') => input(format, { token_profile: profile, terms });

for (const format of ['sha1', 'sha256']) {
  test(format + ': a clipped scalar does not turn a word fragment into an earlier complete match', () => {
    const limits = { context_radius_bytes: 8 };
    const q = { ...unicode(['k', 'z'], format), limits };
    // The window around z is [4, 21). Both 界 and k are word characters.
    for (const [prefix, reject] of [
      ['aaa界k     z        ', false], // starts inside 界k
      ['            z      k界', false], // ends inside k界
      ['aaaa  K   z        ', true], // a complete Kelvin sign folds to k
      ['aaaa  Kx  z        ', false],
    ]) {
      const bytes = Buffer.from(prefix + ' '.repeat(32) + 'k');
      assert.equal(bytes[12], 122);
      const raw = report(input(format, { terms: ['k', 'z'], limits }), [{ path: 'a', bytes }]);
      for (const x of [raw, raw.retrieval]) Object.assign(x, { schema_version: 2, token_profile: profile });
      for (const c of [raw.retrieval.content, raw.retrieval.path]) Object.assign(c, { profile, schema_version: 3, token_profile: profile });
      const last = bytes.length - 1, file = raw.files[0];
      raw.retrieval.content.hits[0].spans[0].byte_offset = last;
      file.anchors = [12, last].map(byte_offset => ({ channel: 'content', byte_offset, byte_length: 1 }));
      file.excerpts = [{ byte_offset: 4, untrusted_bytes_hex: hex(bytes.subarray(4, 21)) },
        { byte_offset: last - 8, untrusted_bytes_hex: hex(bytes.subarray(last - 8)) }];
      raw.excerpt_bytes = 26;
      if (reject) assert.throws(() => validate(raw, q), { code: 'context_excerpt_anchor_mismatch' });
      else assert.deepEqual(validate(raw, q).full_blob_hash_verified_paths, []);
    }
  });

  test(format + ': a three-byte Kelvin sign precedes the matching ASCII spelling across invalid bytes', () => {
    const q = unicode(['K'], format);
    const bytes = Buffer.from([0xe2, 0x84, 0xaa, 0xff, 0x4b]);
    // The ASCII fixture finds only K. Both original spellings fold to k in the Unicode index.
    const r = report(input(format, { terms: ['k'] }), [{ path: bytes, bytes }]);
    for (const x of [r, r.retrieval]) Object.assign(x, { schema_version: 2, token_profile: profile });
    for (const c of [r.retrieval.content, r.retrieval.path]) Object.assign(c, { profile, schema_version: 3, token_profile: profile });
    function move(channel, byte_offset, byte_length) {
      Object.assign(r.retrieval[channel].hits[0].spans[0], { byte_offset, byte_length });
      Object.assign(r.files[0].anchors.find(a => a.channel === channel), { byte_offset, byte_length });
    }
    move('path', 0, 3); move('content', 0, 3);
    assert.deepEqual(validate(r, q).full_blob_hash_verified_paths, [hex(bytes)]);
    move('path', 4, 1);
    assert.throws(() => validate(r, q), { code: 'context_path_anchor_mismatch' });
    move('path', 0, 3); move('content', 4, 1);
    assert.throws(() => validate(r, q), { code: 'context_excerpt_anchor_mismatch' });
  });
}

test('preserve short input spellings on the wire and sort by normalized UTF-8 bytes', () => {
  const expanded = 'İ'.repeat(64);
  const values = [expanded, 'ΟΣ', '東京', 'K', 'k', 'É', 'e\u0301', '𐐀', 'Ⅷ', 'Ａ'];
  const first = command(unicode(values));
  assert.deepEqual(command(unicode([...values].reverse())), first);
  assert.deepEqual(command(first.query), first);
  const form = new URLSearchParams(first.body);
  assert.equal(form.get('token_profile'), profile);
  assert.deepEqual(form.getAll('term_hex'), ['e\u0301', expanded, 'k', 'É', 'ΟΣ', 'Ⅷ', '東京', 'Ａ', '𐐀'].map(hex));
  assert.equal(Buffer.byteLength(expanded), 128);
  assert.equal(Buffer.byteLength(expanded.toLowerCase()), 192);
  assert.equal(command(input()).body.includes('token_profile'), false);
  const explicit = command(input('sha1', { token_profile: 'ascii-word-postings-v1' }));
  assert.equal(new URLSearchParams(explicit.body).get('token_profile'), 'ascii-word-postings-v1');
  assert.equal(validate(report(), explicit.query).complete, true);
  assert.deepEqual(query(input('sha1', { terms: ['RECOVER', 'recover'] })).terms, ['recover']);
});

test('reject bad profiles and nonwords before transport, including lone surrogates and byte overflow', async () => {
  for (const term of ['', 'a-b', 'A B', 'İ'.repeat(65), '\ud800', 'x\0y', '🐾']) {
    assert.throws(() => command(unicode([term])), /context_requires_whole_unicode_words/);
  }
  assert.throws(() => query(unicode(Array(33).fill('Ω'))), /context_requires_whole_unicode_words/);
  assert.throws(() => query(unicode(Array(1))), /context_requires_whole_unicode_words/);
  assert.throws(() => query(input('sha1', { terms: ['東京'] })), /whole_ascii_words/);
  assert.throws(() => continuationQuery(validate(report(), input()), { terms: ['東京'] }), /whole_ascii_words/);
  for (const token_profile of ['other', '', null, 1]) {
    assert.throws(() => command({ ...unicode(['K']), token_profile }), /unsupported_context_token_profile/);
  }
  const abort = new AbortController(); abort.abort();
  await assert.rejects(acquire('http://127.0.0.1:1/repo', TOKEN, unicode(['語']), { signal: abort.signal }), { name: 'AbortError' });
});

// The response peer supplies offsets from a single equal-width placeholder.
// Original bytes, expected normalization and the full Git blob ID are independent.
function example(format, text, canonical, radius = 128) {
  const n = Buffer.byteLength(text), term = 'a'.repeat(n);
  const path = Buffer.concat([Buffer.from([255, 47]), Buffer.from(text + '.rs')]);
  const body = Buffer.concat([Buffer.from([255]), Buffer.from(text), Buffer.from([254])]);
  const seed = input(format, { terms: [term], limits: { context_radius_bytes: radius } });
  const r = report(seed, [{ path: Buffer.concat([Buffer.from([255, 47]), Buffer.from(term + '.rs')]),
    bytes: Buffer.concat([Buffer.from([255]), Buffer.from(term), Buffer.from([254])]) }]);
  const blob = format + ':' + createHash(format).update('blob ' + body.length + '\0').update(body).digest('hex');
  for (const x of [r, r.retrieval]) Object.assign(x, { schema_version: 2, token_profile: profile });
  for (const c of [r.retrieval.content, r.retrieval.path]) {
    Object.assign(c, { profile, schema_version: 3, token_profile: profile, terms_hex: [hex(canonical)] });
    Object.assign(c.hits[0], { blob, path_hex: hex(path) });
  }
  Object.assign(r.files[0], { path_hex: hex(path), blob });
  r.files[0].excerpts[0].untrusted_bytes_hex = hex(radius ? body : text);
  return r;
}
test('a lexical witness cannot cut through adjacent alphabetic scalars, marks or raw path words', () => {
  const q = unicode(['K']);
  for (const before of [true, false]) for (const adjacent of ['\u0301', '乙', '𐐀']) {
    const r = example('sha1', 'K', 'k');
    const bytes = Buffer.from(before ? adjacent + 'K ' : ' K' + adjacent);
    const offset = before ? Buffer.byteLength(adjacent) : 1;
    const file = r.files[0];
    file.excerpts[0].untrusted_bytes_hex = hex(bytes);
    file.source_bytes = r.source_bytes_read = r.excerpt_bytes = bytes.length;
    for (const c of [r.retrieval.content, r.retrieval.path]) c.hits[0].content_bytes = c.indexed_source_bytes = bytes.length;
    r.retrieval.content.hits[0].spans[0].byte_offset = file.anchors[0].byte_offset = offset;
    assert.throws(() => validate(r, q), /context_excerpt_word_boundary_mismatch/);
  }
  const r = example('sha1', 'K', 'k');
  r.retrieval.path.hits[0].path_hex = hex('éK.rs');
  assert.throws(() => validate(r, q), /context_path_anchor_mismatch/);
});
for (const format of ['sha1', 'sha256']) {
  test(format + ' original spans survive scalar expansion, shrinking, marks and invalid-byte delimiters', () => {
    for (const [text, canonical, term] of [['İSTANBUL', 'i\u0307stanbul', 'i\u0307stanbul'], ['ΟΣ', 'οσ', 'ΟΣ'],
      ['K'.repeat(60), 'k'.repeat(60), 'k'.repeat(60)], ['A\u0301', 'a\u0301', 'a\u0301'], ['東京', '東京', '東京']]) {
      for (const radius of [0, 128]) {
        const r = example(format, text, canonical, radius);
        const q = { ...unicode([term], format), limits: { context_radius_bytes: radius } };
        const summary = validate(r, q);
        assert.equal(summary.complete, true);
        assert.deepEqual(summary.full_blob_hash_verified_paths, radius ? [r.files[0].path_hex] : []);
        assert.equal(summary.excerpt_bytes, Buffer.byteLength(text) + (radius ? 2 : 0));
        assert.equal(continuationQuery(summary, { terms: ['É'] }).token_profile, profile);
        assert.throws(() => continuationQuery(summary, { terms: ['É'], token_profile: 'ascii-word-postings-v1' }));
      }
    }
  });
  test(format + ' changed token, anchor, profile or word boundaries cannot verify', () => {
    const q = unicode(['K'], format), r = example(format, 'K', 'k');
    assert.equal(validate(r, q).complete, true);
    for (const edit of [
      x => { x.retrieval.content.terms_hex[0] = hex('K'); },
      x => { x.retrieval.path.hits[0].spans[0].byte_length = 1; },
      x => { x.retrieval.path.token_profile = 'ascii-word-postings-v1'; },
      x => { delete x.token_profile; },
      x => { x.files[0].anchors[0].byte_length = 1; },
      x => { x.files[0].excerpts[0].untrusted_bytes_hex = hex(' Ka'); },
    ]) {
      const bad = structuredClone(r); edit(bad); assert.throws(() => validate(bad, q));
    }
    assert.throws(() => validate(r, input(format, { terms: ['k'] })), /profile/);
    assert.throws(() => validate(report(input(format)), unicode(['recover'], format)), /profile/);
  });
}
