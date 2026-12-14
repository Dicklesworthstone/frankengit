// Full verification module, WebCrypto and real byte payloads. The read callback
// is an explicit host adapter, not the production Transport or a Rust server.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { contextVerificationSummary, verifyContextFiles, CONTEXT_VERIFY_PROFILE } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-verify.mjs';
import { fixture, check as context, copy, hex, limitsFor, oid } from './search-context-fixtures.mjs';
function sample(format = 'sha1') {
  const f = fixture(format);
  Object.assign(f.retrieval.query, { maxFileBytes: 8 * 1024 * 1024 });
  Object.assign(f.retrieval.symbols.result.hits[0], { line: 1, column: 12, excerptOffset: 0, excerptHex: hex(f.bytes.subarray(0, -1)) });
  const result = { ...f.retrieval, context: context(f) };
  const calls = [];
  const read = async (file, charge) => {
    calls.push(file.pathHex);
    for (let i = 0; i < Math.max(1, Math.ceil(f.bytes.length / 65536)); i++) charge();
    return { bytes: new Uint8Array(f.bytes), kind: 'file' };
  };
  return { f, result, calls, read };
}
const run = (s, options = {}, check = () => {}, crypto = webcrypto, read = s.read) => verifyContextFiles(s.result, read, crypto, check, options);

// Four disjoint radius-4095 windows, with a single space between windows.
// The same blob at 32 paths fills both the 128-window and 1 MiB ceilings.
function fullSelection(format) {
  const s = sample(format), { f, result } = s, terms = ['a0', 'a1', 'a2', 'a3'];
  f.bytes = Buffer.alloc(32773, 32); // two trailing spaces leave room for invalid excess windows
  const spans = terms.map((term, queryIndex) => {
    const offset = 8193 * queryIndex + 4095;
    f.bytes.write(term, offset);
    return { queryIndex, offset, length: term.length };
  });
  const blob = oid(f.bytes, format), termsHex = terms.map(hex);
  const hits = Array.from({ length: 32 }, (_, i) => ({
    pathHex: hex('src/' + String(i).padStart(2, '0') + '.txt'), blob, contentBytes: f.bytes.length, spans
  }));
  Object.assign(f.retrieval, { content: { query: { termsHex, channel: 'content' }, hits },
    path: { query: { termsHex, channel: 'path' }, hits: [] }, symbols: { state: 'not_requested' } });
  const files = hits.map(hit => ({ path_hex: hit.pathHex, blob, source_bytes: f.bytes.length,
    anchors: spans.map(span => ({ channel: 'content', byte_offset: span.offset, byte_length: span.length })),
    excerpts: spans.map(({ offset }) => ({ byte_offset: offset - 4095,
      untrusted_bytes_hex: hex(f.bytes.subarray(offset - 4095, offset + 4097)) })) }));
  Object.assign(f.reply, { files, candidate_files: 32, returned_files: 32, source_blobs_read: 32,
    source_bytes_read: 32 * f.bytes.length, excerpt_bytes: 1048576 });
  const limits = limitsFor(f, { maxFiles: 32, radiusBytes: 4095, maxExcerptBytes: 1048576 });
  Object.assign(result, f.retrieval, { context: context(f, limits) });
  return s;
}
test('malformed or over-budget final windows fail before any read and during summary validation', async () => {
  const s = fullSelection('sha1'), excerpts = s.result.context.files.at(-1).excerpts;
  const last = excerpts.at(-1), original = last.bytesHex, receipt = await run(s);
  s.calls.length = 0;
  for (const tail of ['A0', '0g', '0', '0\n', '2020']) {
    last.bytesHex = original.slice(0, -2) + tail;
    const reason = tail === '2020' ? /excerpt budget/ : /invalid exact bytes/;
    await assert.rejects(run(s), reason);
    assert.throws(() => contextVerificationSummary(s.result, receipt), reason);
  }
  last.bytesHex = original.slice(0, -2);
  excerpts.push({ offset: 32772, bytesHex: '20' });
  await assert.rejects(run(s), /invalid excerpt windows/);
  assert.throws(() => contextVerificationSummary(s.result, receipt), /invalid excerpt windows/);
  assert.equal(s.calls.length, 0);
});
for (const format of ['sha1', 'sha256']) {
  test(`${format}: full excerpt budget verifies every path and detects a final-byte mismatch`, async () => {
    const s = fullSelection(format), limits = { maxRequests: 32, maxSourceBytes: 1048736 };
    const receipt = await run(s, limits), summary = contextVerificationSummary(s.result, receipt);
    assert.equal(summary.excerptBytesVerified, 1048576);
    assert.equal(summary.sourceBytesRead, limits.maxSourceBytes);
    assert.equal(summary.requests, limits.maxRequests);
    assert.equal(summary.independentlyReplayableProof, false);
    assert.deepEqual(s.calls, s.result.context.files.map(file => file.pathHex));
    assert.deepEqual(summary.files.map(file => file.excerptBytes), Array(32).fill(32768));
    for (const file of summary.files) {
      assert.deepEqual(file.locations, Array.from({ length: 4 }, (_, queryIndex) => ({
        channel: 'content', queryIndex, offset: 8193 * queryIndex + 4095, length: 2, line: 1, column: 8193 * queryIndex + 4096
      })));
    }
    const last = s.result.context.files.at(-1).excerpts.at(-1);
    last.bytesHex = last.bytesHex.slice(0, -2) + 'ff';
    await assert.rejects(run(s, limits), /differs from the verified bytes/);
    assert.equal(s.calls.length, 64);
  });
  test(`${format}: whole context hash, all channels and exact accounting`, async () => {
    const s = sample(format), before = copy(s.result), result = await run(s);
    assert.equal(result.profile, CONTEXT_VERIFY_PROFILE); assert.equal(result.completeSelectedContext, true);
    assert.equal(result.files.length, 1); assert.equal(result.files[0].blob, oid(s.f.bytes, format));
    assert.equal(result.files[0].lexicalDocuments, 2); assert.equal(result.files[0].declarations, 1);
    assert.deepEqual(result.files[0].locations, [
      { channel: 'content', queryIndex: 0, offset: 11, length: 5, line: 1, column: 12 },
      { channel: 'path', queryIndex: 0, offset: 4, length: 5 },
      { channel: 'symbol', offset: 11, length: 5, line: 1, column: 12 },
    ]);
    assert.equal(result.requests, 1); assert.equal(result.sourceBytesRead, s.f.bytes.length);
    assert.equal(result.excerptBytesVerified, s.f.bytes.length); assert.deepEqual(s.result, before);
    assert.deepEqual(result.generationVector, before.vector);
    for (const key of ['searchCoverageVerified', 'repositoryMembershipVerified', 'declarationSemanticsVerified']) assert.equal(result[key], false);
    assert.equal(result.sourceMaterialUntrusted, true); assert.equal('bytes' in result.files[0], false);
  });
  test(`${format}: content omitted from a zero-radius excerpt is still hashed`, async () => {
    const s = sample(format); s.result.context.files[0].excerpts = [{ offset: 11, bytesHex: hex('Thing') }]; s.result.context.excerptBytes = 5;
    const read = async (file, charge) => { charge(); const bytes = new Uint8Array(s.f.bytes); bytes[0] ^= 1; return { bytes, kind: 'file' }; };
    await assert.rejects(run(s, {}, () => {}, webcrypto, read), /hash mismatch/);
  });
  test(`${format}: immutable caller bytes are owned across asynchronous hashing`, async () => {
    const s = sample(format), actual = new Uint8Array(s.f.bytes), loaded = { bytes: actual, kind: 'file' };
    const crypto = { subtle: { digest: async (alg, framed) => {
      actual.fill(0); loaded.kind = 'symlink'; s.result.context.files[0].blob = 'bad';
      return webcrypto.subtle.digest(alg, framed);
    } } };
    const result = await run(s, {}, () => {}, crypto, async (file, charge) => { charge(); return loaded; });
    assert.equal(result.files[0].kind, 'file'); assert.equal(result.files[0].blob, oid(s.f.bytes, format));
  });
  test(`${format}: two independent files are verified once each, not once per hit`, async () => {
    const s = sample(format), first = s.result.context.files[0], second = copy(first); second.pathHex = hex('src/thing2.rs');
    s.result.context.files.push(second); s.result.context.sourceBlobsRead = 2;
    s.result.context.sourceBytesRead *= 2; s.result.context.excerptBytes *= 2;
    for (const child of [s.result.content, s.result.path, s.result.symbols.result]) {
      const next = copy(child.hits[0]); next.pathHex = second.pathHex; child.hits.push(next);
    }
    // The second raw path's word is thing2, not thing; remove that path witness.
    s.result.path.hits.pop(); second.anchors = second.anchors.filter(a => a.channel !== 'path');
    let digests = 0; const crypto = { subtle: { digest: (...args) => { digests++; return webcrypto.subtle.digest(...args); } } };
    const result = await run(s, {}, () => {}, crypto);
    assert.equal(digests, 2); assert.equal(result.requests, 2); assert.deepEqual(s.calls, [first.pathHex, second.pathHex]);
  });
}
for (const [name, change, pattern] of [
  ['changed excerpt outside the match', s => { s.result.context.files[0].excerpts[0].bytesHex = '78' + s.result.context.files[0].excerpts[0].bytesHex.slice(2); }, /excerpt/],
  ['wrong declaration line', s => { s.result.symbols.result.hits[0].line = 2; }, /coordinates/],
  ['wrong declaration column', s => { s.result.symbols.result.hits[0].column = 11; }, /coordinates/],
  ['false raw identifier', s => { s.result.symbols.result.hits[0].rawIdentifier = true; }, /coordinates/],
  ['wrong full declaration name', s => { s.result.symbols.result.hits[0].nameHex = hex('Other'); }, /excerpt or declaration/],
  ['declaration excerpt differs', s => { s.result.symbols.result.hits[0].excerptHex = hex('pub struct Other;'); }, /excerpt or declaration/],
  ['wrong content first-word span', s => { s.result.content.hits[0].spans[0].offset = 10; s.result.context.files[0].anchors[0].offset = 10; }, /first complete word/],
  ['wrong path first-word span', s => { s.result.path.hits[0].spans[0].offset = 3; s.result.context.files[0].anchors[1].offset = 3; }, /first complete word/],
  ['changed anchor inventory', s => { s.result.context.files[0].anchors.pop(); }, /anchors/],
  ['changed blob domain', s => { s.result.context.files[0].blob = 'sha1:' + s.result.context.files[0].blob; }, /normalized/],
  ['changed source accounting', s => { s.result.context.sourceBytesRead++; }, /accounting/],
  ['changed excerpt accounting', s => { s.result.context.excerptBytes++; }, /accounting/],
  ['duplicate selected file', s => { s.result.context.files.push(copy(s.result.context.files[0])); }, /path order/],
]) test(`rejects ${name}`, async () => { const s = sample(); change(s); await assert.rejects(run(s), pattern); });
for (const [name, limits] of [
  ['one byte under', { maxSourceBytes: 17 }], ['zero requests', { maxRequests: 0 }], ['null bound', { maxSourceBytes: null }],
  ['rounded bound', { maxSourceBytes: 1.5 }], ['unbounded source', { maxSourceBytes: 67108865 }],
  ['unknown parameter', { retries: true }], ['negative bound', { maxRequests: -1 }],
]) test(`preflight ${name} performs no reads`, async () => {
  const s = sample(); await assert.rejects(run(s, limits)); assert.deepEqual(s.calls, []);
});
test('exact byte/request limits permit the complete selection', async () => {
  const s = sample(); const result = await run(s, { maxSourceBytes: s.f.bytes.length, maxRequests: 1 });
  assert.equal(result.sourceBytesRead, s.f.bytes.length); assert.equal(result.requests, 1);
});
for (const kind of ['symlink', 'gitlink', 'tree', null]) test(`refuses non-regular kind ${kind}`, async () => {
  const s = sample(); await assert.rejects(run(s, {}, () => {}, webcrypto, async (f, charge) => { charge(); return { bytes: s.f.bytes, kind }; }), /regular file/);
});
test('executable bytes are verified without executing them', async () => {
  const s = sample(), v = await run(s, {}, () => {}, webcrypto, async (f, charge) => { charge(); return { bytes: s.f.bytes, kind: 'executable' }; });
  assert.equal(v.files[0].kind, 'executable');
});
for (const charges of [0, 2]) test(`refuses ${charges} page charges for one page`, async () => {
  const s = sample(); await assert.rejects(run(s, {}, () => {}, webcrypto, async (f, charge) => {
    for (let i = 0; i < charges; i++) charge(); return { bytes: s.f.bytes, kind: 'file' };
  }), /regular file|budget/);
});
test('no successful prefix after a later file read fails', async () => {
  const s = sample(), second = copy(s.result.context.files[0]); second.pathHex = hex('z/thing.rs');
  s.result.context.files.push(second); s.result.context.sourceBlobsRead = 2; s.result.context.sourceBytesRead *= 2; s.result.context.excerptBytes *= 2;
  for (const child of [s.result.content, s.result.path, s.result.symbols.result]) { const hit = copy(child.hits[0]); hit.pathHex = second.pathHex;
    if (child === s.result.path) hit.spans[0].offset = 2; child.hits.push(hit); }
  second.anchors[1].offset = 2;
  let reads = 0; await assert.rejects(run(s, {}, () => {}, webcrypto, async (f, charge) => { reads++; if (reads === 2) throw Error('source moved'); return s.read(f, charge); }), /source moved/);
  assert.equal(reads, 2); assert.equal('verification' in s.result, false);
});
test('cancellation is checked before I/O and after hashing', async () => {
  const s = sample(); await assert.rejects(run(s, {}, () => { throw Error('cancelled'); }), /cancelled/); assert.equal(s.calls.length, 0);
  let cancelled = false; const crypto = { subtle: { digest: async (...args) => { const digest = await webcrypto.subtle.digest(...args); cancelled = true; return digest; } } };
  await assert.rejects(run(s, {}, () => { if (cancelled) throw Error('cancelled'); }, crypto), /cancelled/);
});
test('an empty selection reports zero checks, never search completeness', async () => {
  const s = sample(); s.result.context.files = []; s.result.context.sourceBlobsRead = 0; s.result.context.sourceBytesRead = 0; s.result.context.excerptBytes = 0;
  const v = await run(s); assert.equal(v.files.length, 0); assert.equal(v.requests, 0); assert.equal(v.searchCoverageVerified, false); assert.equal(s.calls.length, 0);
});
test('multi-page source is budgeted before read and hashed with all bytes', async () => {
  const s = sample(); s.f.bytes = Buffer.concat([s.f.bytes, Buffer.alloc(65536, 32)]);
  const id = oid(s.f.bytes, 'sha1'); s.result.context.files[0].sourceBytes = s.f.bytes.length; s.result.context.files[0].blob = id;
  s.result.context.sourceBytesRead = s.f.bytes.length;
  for (const child of [s.result.content, s.result.path, s.result.symbols.result]) for (const hit of child.hits) { hit.blob = id; if ('contentBytes' in hit) hit.contentBytes = s.f.bytes.length; }
  await assert.rejects(run(s, { maxRequests: 1 }), /budget/); assert.equal(s.calls.length, 0);
  const v = await run(s, { maxRequests: 2 }); assert.equal(v.requests, 2);
  assert.equal(v.files[0].blob, createHash('sha1').update(`blob ${s.f.bytes.length}\0`).update(s.f.bytes).digest('hex'));
});

test('path-only empty source still needs one read and the exact empty Git blob hash', async () => {
  const s = sample(); s.f.bytes = Buffer.alloc(0); const file = s.result.context.files[0];
  file.blob = oid(s.f.bytes, 'sha1'); file.sourceBytes = 0; file.anchors = file.anchors.filter(a => a.channel === 'path');
  file.excerpts = [{ offset: 0, bytesHex: '' }]; s.result.context.sourceBytesRead = 0; s.result.context.excerptBytes = 0;
  s.result.content.hits = []; s.result.symbols = { state: 'not_requested' };
  Object.assign(s.result.path.hits[0], { blob: file.blob, contentBytes: 0 });
  const receipt = await run(s, { maxSourceBytes: 1, maxRequests: 1 });
  assert.equal(receipt.requests, 1); assert.equal(receipt.sourceBytesRead, 0); assert.equal(receipt.files[0].blob, 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391');
  assert.deepEqual(contextVerificationSummary(s.result, receipt).files[0].locations,
    [{ channel: 'path', queryIndex: 0, offset: 4, length: 5 }]);
});
test('valid raw declaration names on a later line are verified with their exact coordinates', async () => {
  const s = sample(); s.f.bytes = Buffer.from('// fixture\n\tpub fn r#type() {}\n');
  const at = s.f.bytes.indexOf('type'), file = s.result.context.files[0], id = oid(s.f.bytes, 'sha1');
  Object.assign(file, { pathHex: hex('src/type.rs'), blob: id, sourceBytes: s.f.bytes.length,
    excerpts: [{ offset: 0, bytesHex: hex(s.f.bytes) }], anchors: [
      { channel: 'content', offset: at, length: 4 }, { channel: 'path', offset: 4, length: 4 }, { channel: 'symbol', offset: at, length: 4 }] });
  s.result.context.sourceBytesRead = s.f.bytes.length; s.result.context.excerptBytes = s.f.bytes.length;
  for (const [channel, offset] of [['content', at], ['path', 4]]) {
    s.result[channel].query.termsHex = [hex('type')]; Object.assign(s.result[channel].hits[0], {
      pathHex: file.pathHex, blob: id, contentBytes: s.f.bytes.length, spans: [{ queryIndex: 0, offset, length: 4 }] });
  }
  Object.assign(s.result.symbols.result.hits[0], { pathHex: file.pathHex, blob: id, offset: at, length: 4, nameHex: hex('type'),
    rawIdentifier: true, line: 2, column: at - 11 + 1, excerptOffset: 11, excerptHex: hex(s.f.bytes.subarray(11, -1)) });
  const receipt = await run(s); assert.equal(receipt.files[0].declarations, 1); assert.equal(receipt.files[0].blob, id);
  assert.deepEqual(contextVerificationSummary(s.result, receipt).files[0].locations.at(-1),
    { channel: 'symbol', offset: at, length: 4, line: 2, column: at - 11 + 1 });
});

test('the local summary checks the ordered locations and exports only known fields', async () => {
  const s = sample(), receipt = await run(s);
  const sparse = copy(receipt);
  delete sparse.files[0];
  assert.throws(() => contextVerificationSummary(s.result, sparse), /inventory/);
  for (const change of [
    rows => rows.pop(), rows => rows.reverse(), rows => { rows[0].queryIndex++; },
    rows => { rows[0].offset++; }, rows => { rows[0].column--; }, rows => { rows[0].line = 0; },
    rows => { rows[1].line = 1; }, rows => { rows[1].length++; }, rows => { rows[2].column++; },
  ]) {
    const altered = copy(receipt);
    change(altered.files[0].locations);
    assert.throws(() => contextVerificationSummary(s.result, altered), /location/);
  }
  receipt.files[0].locations[0].extra = 'private';
  const summary = contextVerificationSummary(s.result, receipt);
  receipt.files[0].locations[0].column = 0;
  assert.equal(summary.files[0].locations[0].column, 12);
  assert.equal(JSON.stringify(summary).includes('private'), false);
});

test('32 files with 32 terms in both channels fit the existing download limit', async () => {
  const s = sample('sha256'), { f, result } = s;
  const terms = Array.from({ length: 32 }, (_, i) => 'q' + String(i).padStart(2, '0'));
  const termsHex = terms.map(hex), words = terms.join(' ');
  f.bytes = Buffer.from(words);
  const blob = oid(f.bytes, 'sha256');
  const spans = terms.map((term, queryIndex) => ({ queryIndex, offset: queryIndex * 4, length: term.length }));
  const hits = Array.from({ length: 32 }, (_, i) => ({
    pathHex: hex(words + '-'.repeat(4096 - words.length - 2) + String(i).padStart(2, '0')),
    blob, contentBytes: f.bytes.length, spans
  }));
  const channels = ['content', 'path'];
  for (const channel of channels) f.retrieval[channel] = { query: { termsHex, channel }, hits };
  f.retrieval.symbols = { state: 'not_requested' };
  const files = hits.map(hit => ({ path_hex: hit.pathHex, blob, source_bytes: f.bytes.length,
    anchors: channels.flatMap(channel => spans.map(span => ({ channel, byte_offset: span.offset, byte_length: span.length }))),
    excerpts: [{ byte_offset: 0, untrusted_bytes_hex: hex(f.bytes) }] }));
  Object.assign(f.reply, { files, candidate_files: 32, returned_files: 32, source_blobs_read: 32,
    source_bytes_read: 32 * f.bytes.length, excerpt_bytes: 32 * f.bytes.length });
  Object.assign(result, f.retrieval, { context: context(f, limitsFor(f, { maxFiles: 32 })) });
  const summary = contextVerificationSummary(result, await run(s));
  assert.equal(summary.files.flatMap(file => file.locations).length, 2048);
  assert.equal(s.calls.length, 32);
  assert.ok(Buffer.byteLength(JSON.stringify(summary, null, 2)) <= 1024 * 1024);
});
