// Complete package/membership/source validators + actual shared Transport and
// real Fetch/WebCrypto/HTTP sockets. The peer is a native-schema fixture, not fg.
import test from 'node:test';
import assert from 'node:assert/strict';
import { acquireContextPackage, contextPackageCost, verifySourcePackage, encodeSourcePackage, encodeContextPackage,
  readSourcePackage, SOURCE_PACKAGE_BYTES, sourcePackageLimits } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-package.mjs';
import { UNICODE_WORDS } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-verify.mjs';
import { repository, definitions, basis, expectedFor, packageFor, online, hex, webcrypto, token } from './search-context-package-fixture.mjs';
const clone = value => structuredClone(value);
const decoded = text => new TextEncoder().encode(text);

function sharedContext(format) {
  const data = Buffer.from('word\r\nword\n'), paths = ['a/word', 'word'].map(hex);
  const repo = repository(format, [{ path: 'a/word', data }, { path: 'word', data, kind: 'executable' }]);
  const value = packageFor(repo, paths), result = basis(repo, paths);
  const { files } = result.context;
  Object.assign(result.context, { sourceBlobsRead: 2, sourceBytesRead: data.length * 2, excerptBytes: 8 });
  for (const channel of ['content', 'path']) {
    result[channel] = { query: { termsHex: [hex('word')] }, hits: [] };
    for (const file of files) {
      const offset = channel === 'content' ? 0 : file.pathHex.indexOf(hex('word')) / 2;
      const span = { offset, length: 4 };
      (file.anchors ??= []).push({ channel, ...span });
      file.excerpts = [{ offset: 0, bytesHex: hex('word') }];
      result[channel].hits.push({ pathHex: file.pathHex, blob: file.blob, contentBytes: data.length,
        spans: [{ queryIndex: 0, ...span }] });
    }
  }
  result.symbols = { state: 'not_requested' };
  return { repo, paths, result, value };
}
for (const format of ['sha1', 'sha256']) {
  test(`package checks each retained path against one verified blob without another digest (${format})`, async () => {
    const { repo, paths, result, value } = sharedContext(format);
    const ordinary = await encodeSourcePackage(value, expectedFor(repo, paths), webcrypto);
    const hashes = [], crypto = { subtle: { digest(alg, data) {
      hashes.push(Buffer.from(data).subarray(0, 4).toString()); return webcrypto.subtle.digest(alg, data);
    } } };
    const checking = encodeContextPackage(value, result, repo.commit, crypto);
    result.content.hits[0].spans[0].offset = 6; value.blobs[0].bytesHex = 'ff';
    const checked = await checking;
    assert.equal(checked.serialized, ordinary.serialized);
    assert.deepEqual(checked.verified, ordinary.verified);
    assert.deepEqual(hashes, ['comm', 'tree', 'tree', 'blob']);
    assert.deepEqual(checked.locations, [2, 0].map(offset => [
      { channel: 'content', queryIndex: 0, offset: 0, length: 4, line: 1, column: 1 },
      { channel: 'path', queryIndex: 0, offset, length: 4 },
    ]));
  });
  test(`valid package cannot vouch for altered witnesses on the last path (${format})`, async () => {
    const { repo, result, value } = sharedContext(format);
    const join = (basis, options) => encodeContextPackage(value, basis, repo.commit, webcrypto, () => {}, options);
    for (const [pattern, change] of [
      [/tree/i, r => { r.pin.tree = 'f'.repeat(repo.root.id.length); }],
      [/differs/, r => { r.context.files[1].excerpts[0].bytesHex = hex('Word'); }],
      [/first complete words/, r => { r.content.hits[1].spans[0].offset = r.context.files[1].anchors[0].offset = 6; }],
      [/first complete words/, r => { r.path.hits[1].spans[0].offset = r.context.files[1].anchors[1].offset = 1; }],
      [/size/, r => { r.context.files[1].sourceBytes++; r.context.sourceBytesRead++;
        r.content.hits[1].contentBytes++; r.path.hits[1].contentBytes++; }],
    ]) {
      const changed = clone(result); change(changed);
      await assert.rejects(join(changed), pattern);
    }
    await assert.rejects(join(result, { maxSourceBytes: 21 }), /budget/);
    await assert.rejects(join(result, { maxBlobRequests: 1 }), /budget/);
    const checked = await join(result, { maxSourceBytes: 22, maxBlobRequests: 2 });
    assert.equal(checked.locations.length, 2);
  });
  test(`cancel inside a packaged Unicode word after hashing and retry locally (${format})`, async () => {
    const word = Buffer.from('İ東京'), offset = 65535, paths = [hex('src')];
    const data = Buffer.concat([Buffer.from('\r\n'), Buffer.alloc(offset - 2, 32), word]);
    const repo = repository(format, [{ path: 'src', data }]);
    const value = packageFor(repo, paths), result = basis(repo, paths), [file] = result.context.files;
    const span = { offset, length: word.length };
    result.query.tokenProfile = UNICODE_WORDS;
    const query = { tokenProfile: UNICODE_WORDS, termsHex: [hex('i\u0307東京')] };
    result.content = { query, hits: [{ pathHex: file.pathHex, blob: file.blob, contentBytes: data.length,
      spans: [{ queryIndex: 0, ...span }] }] };
    result.path = { query, hits: [] }; result.symbols = { state: 'not_requested' };
    file.anchors = [{ channel: 'content', ...span }]; file.excerpts = [{ offset, bytesHex: hex(word) }];
    Object.assign(result.context, { sourceBlobsRead: 1, sourceBytesRead: data.length, excerptBytes: word.length });
    const abort = new AbortController(), original = clone(result);
    const crypto = { subtle: { async digest(alg, bytes) {
      const hash = await webcrypto.subtle.digest(alg, bytes);
      if (Buffer.from(bytes.subarray(0, 4)).toString() === 'blob') setTimeout(() => abort.abort(), 0);
      return hash;
    } } };
    await assert.rejects(encodeContextPackage(value, result, repo.commit, crypto,
      () => abort.signal.throwIfAborted()), { name: 'AbortError' });
    assert.deepEqual(result, original);
    const retry = await encodeContextPackage(value, result, repo.commit, webcrypto);
    assert.deepEqual(retry.locations, [[{ channel: 'content', queryIndex: 0, ...span, line: 2, column: 65534 }]]);
  });
  test(`large package charges both aliases and the empty file before metadata (${format})`, async t => {
    const page = 1024 * 1024, data = Buffer.alloc(page + 1, 255);
    const defs = [{ path: 'a', data }, { path: 'b', data }, { path: 'c', data: Buffer.alloc(0) }];
    const f = await online(t, { format, definitions: defs, paths: defs.map(d => hex(d.path)) });
    const capture = maxBlobRequests => acquireContextPackage(f.result, f.selection.ref, f.repo.commit,
      f.request, webcrypto, () => {}, { maxBlobRequests, maxSourceBytes: 2 * data.length });
    await assert.rejects(capture(4), /budget/); assert.equal(f.calls.length, 0);
    const answer = await capture(5);
    assert.equal(answer.metrics.blobRequests, 5); assert.equal(answer.metrics.sourceBytesRead, 2 * data.length);
    assert.equal(answer.verified.uniqueSourceBytes, data.length);
    assert.deepEqual(f.calls.filter(c => c.operation === 'blob').map(({ form }) =>
      [form.get('path_hex'), Number(form.get('offset')), Number(form.get('limit'))]),
    [[hex('a'), 0, page], [hex('a'), page, page], [hex('b'), 0, page], [hex('b'), page, page], [hex('c'), 0, 65536]]);
    assert.deepEqual((await readSourcePackage(decoded(answer.serialized), f.expected, webcrypto)).verified, answer.verified);
  });
  test(`portable source verifies all bytes and membership offline (${format})`, async () => {
    const repo = repository(format, definitions), value = packageFor(repo), expected = expectedFor(repo);
    const result = await verifySourcePackage(value, expected, webcrypto);
    assert.equal(result.commit, repo.commit); assert.equal(result.rootTree, repo.root.id);
    assert.equal(result.commitMembershipVerified, true); assert.equal(result.blobBytesVerified, true);
    for (const field of ['authorityVerified', 'freshnessVerified', 'signatureVerified', 'searchCoverageVerified', 'declarationSemanticsVerified', 'completeRepository']) assert.equal(result[field], false);
    assert.equal(result.files.length, 2); assert.equal(result.files[1].kind, 'executable');
    const encoded = await encodeSourcePackage(value, expected, webcrypto);
    const replayed = await readSourcePackage(decoded(encoded.serialized), expected, webcrypto);
    assert.deepEqual(replayed.package, value); assert.deepEqual(replayed.verified, result);
    assert.equal(encoded.serialized.includes(token), false);
    assert.deepEqual(value, packageFor(repo), 'caller evidence was not changed');
  });
  test(`acquisition uses fresh pinned metadata and only selected bodies (${format})`, async t => {
    const f = await online(t, { format });
    const answer = await acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto);
    assert.deepEqual(answer.package, packageFor(f.repo));
    assert.deepEqual(answer.metrics, { metadataRequests: 3, blobRequests: 2,
      sourceBytesRead: definitions[0].data.length + definitions[1].data.length });
    assert.deepEqual(f.calls.map(c => c.operation), ['commit', 'tree', 'tree', 'blob', 'blob']);
    for (const c of f.calls) {
      assert.equal(c.method, 'POST'); assert.equal(c.form.get('expected_head'), f.repo.snapshot);
      assert.equal(c.form.get('expected_commit'), f.repo.commit); assert.equal(c.headers['idempotency-key'], undefined);
      assert.equal(c.form.get('object_format'), format); assert.equal(c.form.get('ref'), f.selection.ref);
      assert.notEqual(c.form.get('path_hex'), hex('unused')); assert.notEqual(c.form.get('path_hex'), hex('unused/secret'));
    }
    const count = f.calls.length;
    await readSourcePackage(decoded(answer.serialized), f.expected, webcrypto);
    assert.equal(f.calls.length, count, 'offline replay never contacts the peer');
  });
  test(`empty, byte-only, shared and multi-page blobs (${format})`, async t => {
    const data = Buffer.alloc(65537, 255), raw = Buffer.from([255, 46, 114, 115]);
    const defs = [{ path: 'empty', data: Buffer.alloc(0) }, { path: raw, data }, { path: 'same', data }];
    const paths = defs.map(d => hex(d.path)); const f = await online(t, { format, definitions: defs, paths });
    const result = await acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto);
    assert.equal(result.package.blobs.length, 2); assert.equal(result.verified.files.length, 3);
    assert.equal(result.metrics.blobRequests, 5); assert.equal(result.metrics.sourceBytesRead, data.length * 2);
    assert.equal(result.verified.logicalSourceBytes, data.length * 2); assert.equal(result.verified.uniqueSourceBytes, data.length);
    const loaded = await readSourcePackage(decoded(result.serialized), f.expected, webcrypto);
    assert.deepEqual(loaded.verified, result.verified);
    assert.equal(f.calls.filter(c => c.operation === 'blob' && c.form.get('path_hex') === hex('empty')).length, 1);
  });
  test(`source and page bounds preflight the whole selection (${format})`, async t => {
    const f = await online(t, { format }), cost = contextPackageCost(f.result, f.repo.commit);
    for (const limits of [{ maxSourceBytes: cost.sourceBytes - 1 }, { maxBlobRequests: cost.blobRequests - 1 },
      { membership: { maxRequests: 2 } }]) {
      await assert.rejects(acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto, () => {}, limits));
      assert.equal(f.calls.length, 0);
    }
    const exact = { maxSourceBytes: cost.sourceBytes, maxBlobRequests: cost.blobRequests,
      membership: { maxTrees: 2, maxRequests: 3, maxEntries: 4, maxTreeBytes: f.repo.root.body.length + f.repo.dirs.get(hex('src')).body.length } };
    const answer = await acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto, () => {}, exact);
    assert.equal(answer.verified.logicalSourceBytes, cost.sourceBytes);
    assert.deepEqual(answer.limits, sourcePackageLimits(exact));
  });
  test(`wrong independent root refuses before any I/O (${format})`, async t => {
    const f = await online(t, { format });
    await assert.rejects(acquireContextPackage(f.result, f.selection.ref, 'f'.repeat(format === 'sha1' ? 40 : 64), f.request, webcrypto));
    assert.equal(f.calls.length, 0);
  });
  test(`a complete valid source is not a valid package for another selection (${format})`, async () => {
    const repo = repository(format, definitions), value = packageFor(repo), expected = expectedFor(repo);
    expected.files[0].pathHex = hex('other');
    await assert.rejects(verifySourcePackage(value, expected, webcrypto));
    await assert.rejects(verifySourcePackage(value, { ...expectedFor(repo), commit: 'f'.repeat(format === 'sha1' ? 40 : 64) }, webcrypto));
  });
}
const corruptions = {
  'blob changed': p => { p.blobs[0].bytesHex = '00' + p.blobs[0].bytesHex.slice(2); },
  'blob shortened': p => { p.blobs[0].bytesHex = p.blobs[0].bytesHex.slice(2); },
  'blob missing': p => p.blobs.pop(),
  'blob duplicated': p => p.blobs.push(clone(p.blobs[0])),
  'blob unordered': p => p.blobs.reverse(),
  'unselected blob': p => p.blobs.push({ oid: 'f'.repeat(40), bytesHex: 'ff' }),
  'qualified package identity': p => { p.blobs[0].oid = 'sha1:' + p.blobs[0].oid; },
  'wrong hash domain': p => { p.membership.objectFormat = 'sha256'; },
  'odd body encoding': p => { p.blobs[0].bytesHex += '1'; },
  'uppercase encoding': p => { p.blobs[0].bytesHex = 'FF' + p.blobs[0].bytesHex.slice(2); },
  'unknown package field': p => { p.authorityVerified = true; },
  'unknown blob field': p => { p.blobs[0].trusted = true; },
  'foreign schema': p => { p.schema += '-other'; },
  'changed original commit': p => { p.membership.commit.bodyHex += '00'; },
  'changed original tree': p => { p.membership.trees[0].bodyHex += '00'; },
  'missing parent': p => p.membership.trees.pop(),
  'extra parent': p => p.membership.trees.push(clone(p.membership.trees[0])),
  'unrelated parent': p => { p.membership.trees[1].pathHex = hex('unused'); },
  'changed file mode': p => { p.membership.files[0].kind = 'executable'; },
  'selected symlink': p => { p.membership.files[0].kind = 'symlink'; },
  'changed file identity': p => { p.membership.files[0].blob = 'f'.repeat(40); },
  'unknown proof fields': p => { p.membership.verified = true; },
};
for (const [name, corrupt] of Object.entries(corruptions)) test(`offline package rejects ${name}`, async () => {
  const repo = repository('sha1', definitions), p = packageFor(repo); corrupt(p);
  await assert.rejects(verifySourcePackage(p, expectedFor(repo), webcrypto));
  await assert.rejects(readSourcePackage(decoded(JSON.stringify(p)), expectedFor(repo), webcrypto));
});
for (const [name, change] of Object.entries({
  snapshot: v => { v.snapshot_token = `alg:2:${'f'.repeat(64)}`; },
  incarnation: v => { v.repository_incarnation = 'f'.repeat(32); },
  kind: v => { v.kind = v.kind === 'file' ? 'executable' : 'file'; },
  identity: v => { v.object_id = 'f'.repeat(40); },
  bytes: v => { v.content_hex = '00' + v.content_hex.slice(2); },
  range: v => { v.offset = 1; },
  continuation: v => { v.next_offset = 1; },
})) test(`acquisition rejects changed ${name} without returning a prefix`, async t => {
  const f = await online(t);
  f.control.mutate = (value, call) => { if (call.operation === 'blob' && call.form.get('path_hex') === hex('src/main.rs')) change(value); };
  await assert.rejects(acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto));
  assert.equal(f.calls.filter(c => c.operation === 'blob').length, 2);
});
test('all needed metadata must verify before any source body is read', async t => {
  const f = await online(t);
  f.control.mutate = (v, call) => { if (call.operation === 'tree') v.entries.pop(); };
  await assert.rejects(acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto));
  assert.equal(f.calls.some(c => c.operation === 'blob'), false);
});
test('deduplicated bodies still spend a logical-byte allowance per selected path', async () => {
  const repo = repository('sha1', [{ path: 'a', data: Buffer.from('abcd') }, { path: 'b', data: Buffer.from('abcd') }]);
  const paths = ['a', 'b'].map(hex), p = packageFor(repo, paths), expected = expectedFor(repo, paths);
  await assert.rejects(verifySourcePackage(p, expected, webcrypto, () => {}, { maxSourceBytes: 7 }));
  const result = await verifySourcePackage(p, expected, webcrypto, () => {}, { maxSourceBytes: 8 });
  assert.equal(result.logicalSourceBytes, 8); assert.equal(result.uniqueSourceBytes, 4);
});
test('untrusted package bytes are bounded and strict UTF-8', async () => {
  const repo = repository('sha1', definitions), expected = expectedFor(repo);
  for (const value of [new Uint8Array(), new Uint8Array(SOURCE_PACKAGE_BYTES + 1), new Uint8Array([255]), decoded('\ufeff{}'), decoded('{')]) {
    await assert.rejects(readSourcePackage(value, expected, webcrypto));
  }
});
test('oversized inventories and byte bodies refuse before crypto', async () => {
  const repo = repository('sha1', definitions), expected = expectedFor(repo); let digests = 0;
  const crypto = { subtle: { digest() { digests++; throw new Error('unexpected crypto'); } } };
  for (const change of [p => { p.blobs = Array(33).fill(p.blobs[0]); }, p => { p.blobs[0].bytesHex = 'ff'.repeat(9 * 1024 * 1024); },
    p => { p.membership.trees = Array(129).fill(p.membership.trees[0]); }]) {
    const p = packageFor(repo); change(p); await assert.rejects(verifySourcePackage(p, expected, crypto));
  }
  assert.equal(digests, 0);
});
test('offline hashing owns proof bytes, file bodies and expected pins before yielding', async () => {
  const repo = repository('sha1', definitions), original = packageFor(repo), p = clone(original), expected = expectedFor(repo);
  let release; const gate = new Promise(resolve => { release = resolve; }); let first = true;
  const crypto = { subtle: { async digest(...args) { if (first) { first = false; await gate; } return webcrypto.subtle.digest(...args); } } };
  const pending = encodeSourcePackage(p, expected, crypto);
  p.membership.commit.bodyHex = '00'; p.blobs[0].bytesHex = 'ff'; expected.commit = 'f'.repeat(40); expected.files.length = 0;
  release(); const checked = await pending;
  assert.deepEqual(JSON.parse(checked.serialized), original);
  assert.equal(checked.verified.commit, repo.commit);
});
test('cancellation during crypto refuses without a result', async () => {
  const repo = repository('sha1', definitions), controller = new AbortController();
  const crypto = { subtle: { async digest(...args) { const answer = await webcrypto.subtle.digest(...args); controller.abort(); return answer; } } };
  await assert.rejects(verifySourcePackage(packageFor(repo), expectedFor(repo), crypto, () => controller.signal.throwIfAborted()));
});
test('disconnect cancels the real response stream without retry', async t => {
  const f = await online(t); let reached;
  const arrived = new Promise(resolve => { reached = resolve; });
  f.control.respond = (req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.write('{'); reached(); };
  const pending = acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto);
  const refused = assert.rejects(pending); await arrived; f.transport.disconnect(); await refused;
  assert.equal(f.calls.length, 1);
});
test('real transport deadline bounds a stalled acquisition', async t => {
  const f = await online(t, { timeoutMs: 50 });
  f.control.respond = (req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.write('{'); };
  await assert.rejects(acquireContextPackage(f.result, f.selection.ref, f.repo.commit, f.request, webcrypto));
  assert.equal(f.calls.length, 1);
});
