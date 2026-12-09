// These tests run the production browser client and actual Git object hashes.
// HTTP replies are explicit contract fixtures, not native admission/CAS proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import { SourceEditClient, DRAFT_LIMIT, IMPORT_PAGE } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit.mjs';
import { FILE_LIMIT, INPUT_LIMIT, EDIT_LIMIT, fullFilePatch } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-patch.mjs';
import { fixture, setup, entry, pathHex, bytes, hex, hash, token, href, crypto } from './source-import-fixtures.mjs';
import { fixture as publicationFixture, metadata as commitMetadata } from './source-edit-fixtures.mjs';

const metadata = { author: 'Alice <a@example.invalid>', committer: 'Build <build@example.invalid>',
  timestamp: '1790000000', message: '\uFEFFKeep exact draft\r\nNo final newline 🧪' };
const image = (content, mode = 0o100644) => ({ bytes: typeof content === 'string' ? bytes(content) : content, mode });
const creation = (path = 'new', content = 'new\n') => ({ path_hex: pathHex(path), before: null, after: image(content) });
const draft = (edits = [creation()], renames = []) => ({ edits, renames, metadata: { ...metadata } });
const changed = (encoded, mutate) => { const value = JSON.parse(encoded); mutate(value); return JSON.stringify(value); };
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };
function state(c) { return { selection: c.selection, candidate: c.candidate, pending: c.pending }; }
function readOnlyCalls(f) {
  assert(f.calls.every(call => ['source/tree', 'source/blob'].includes(call.endpoint)));
  assert(f.calls.every(call => !new Headers(call.options.headers).has('Idempotency-Key')));
}
async function reconnect(f, options = {}) {
  const c = new SourceEditClient({ href, cryptoImpl: crypto, fetchImpl: f.fetchImpl, ...options });
  await c.connect(token); return c;
}
function mixedDraft() {
  const raw = { ...entry('unused', new Uint8Array([0, 255, 13, 10, 128]), 0o100755), path_hex: 'ff2f80' };
  const originals = [entry('text.txt', '\uFEFFbefore\r\nNo newline'), entry('deleted.bin', new Uint8Array([0, 1, 255])),
    entry('mode-only', ''), entry('old/source.bin', new Uint8Array([255, 0, 128]), 0o100755), raw,
    entry('untouched', 'keep')];
  const from = item => ({ bytes: item.bytes.slice(), mode: item.mode });
  const edits = [
    { path_hex: originals[0].path_hex, before: from(originals[0]), after: image('\uFEFFafter\r\nNo newline') },
    { path_hex: originals[1].path_hex, before: from(originals[1]), after: null },
    { path_hex: originals[2].path_hex, before: from(originals[2]), after: image('', 0o100755) },
    { path_hex: originals[3].path_hex, before: from(originals[3]), after: null },
    { path_hex: pathHex('new/destination.bin'), before: null, after: image(new Uint8Array([255, 0, 127]), 0o100644) },
    { path_hex: raw.path_hex, before: from(raw), after: image(new Uint8Array([0, 128, 13, 10]), 0o100755) },
    creation('empty', ''),
  ];
  return { originals, value: draft(edits, [{ source_hex: originals[3].path_hex, destination_hex: pathHex('new/destination.bin') }]) };
}

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm}: checkpoint restores a complete binary/raw-path/mode/delete/rename draft after disconnect`, async () => {
    const { originals, value } = mixedDraft(), { f, c } = await setup(originals, algorithm);
    const expected = structuredClone(value), encoded = c.exportDraft(value);
    assert.equal(typeof encoded, 'string'); assert(encoded.length <= DRAFT_LIMIT); assert.equal(f.calls.length, 0);
    const wire = JSON.parse(encoded);
    assert.deepEqual(Object.keys(wire).sort(), ['base', 'edits', 'metadata', 'origin', 'renames', 'route', 'type']);
    assert.equal(wire.type, 'frankengit-source-draft-v1'); assert.equal(wire.origin, new URL(href).origin);
    assert.equal(wire.route, '/repo.git'); assert.equal(wire.base.fields.expected_commit, f.commit);
    assert.equal(wire.base.tree, f.tree); assert.equal(wire.base.scope.format, algorithm);
    assert.equal(wire.base.snapshot, undefined); assert.equal(wire.base.sourceRcr, undefined);
    assert(!encoded.includes(token)); assert(!encoded.includes('fingerprint')); assert(!encoded.includes('candidate_commit'));
    for (const edit of value.edits) for (const side of ['before', 'after']) edit[side]?.bytes.fill(0);
    value.renames[0].destination_hex = pathHex('changed'); value.metadata.message = 'changed'; c.disconnect();
    const restored = await reconnect(f), result = await restored.restoreDraft(encoded);
    assert.deepEqual(result.edits, fullFilePatch(expected.edits, { allowBinary: true }).edits);
    assert.deepEqual(result.renames, expected.renames); assert.deepEqual(result.metadata, expected.metadata);
    assert.deepEqual(result.selection, restored.selection); assert.equal(result.selection.fields.expected_commit, f.commit);
    assert.equal(restored.candidate, null); assert.equal(restored.pending, null); readOnlyCalls(f);
    assert.equal(f.calls[0].command.get('limit'), '1');
    for (const call of f.calls.slice(1)) {
      assert.equal(call.command.get('expected_commit'), f.commit);
      assert.equal(call.command.get('expected_head'), f.common.snapshot_token);
    }
    assert.deepEqual(f.calls.filter(call => call.endpoint === 'source/blob').map(call => call.command.get('path_hex')).sort(),
      expected.edits.filter(edit => edit.before).map(edit => edit.path_hex).sort());
    assert.equal(restored.exportDraft({ edits: result.edits, renames: result.renames, metadata: result.metadata }), encoded);
    result.selection.fields.expected_commit = 'a'.repeat(algorithm === 'sha1' ? 40 : 64);
    result.edits[0].before?.bytes.fill(0); assert.equal(restored.selection.fields.expected_commit, f.commit);
  });
  test(`${algorithm}: unrelated authority movement rebinds reads while retaining the exact saved branch commit`, async () => {
    const { f, c } = await setup([entry()], algorithm), encoded = c.exportDraft(draft());
    f.common.snapshot_token = `alg:2:${'5'.repeat(64)}`; f.common.source_head = 'later-head'; f.common.source_rcr = 'later-rcr';
    const result = await c.restoreDraft(encoded);
    assert.equal(result.selection.fields.expected_commit, f.commit); assert.equal(result.selection.tree, f.tree);
    assert.equal(result.selection.snapshot, f.common.snapshot_token); assert.equal(result.selection.sourceRcr, 'later-rcr');
    assert(f.calls.slice(1).every(call => call.command.get('expected_head') === f.common.snapshot_token));
    assert.equal(c.exportDraft({ edits: result.edits, renames: result.renames, metadata: result.metadata }), encoded);
  });
}

test('metadata-only checkpoint permits unfinished identity/time fields and preserves literal text', async () => {
  const { f, c } = await setup([]), value = draft([]); value.metadata = { author: '', committer: 'unfinished', timestamp: '', message: '' };
  const encoded = c.exportDraft(value), result = await c.restoreDraft(encoded);
  assert.deepEqual(result.edits, []); assert.deepEqual(result.renames, []); assert.deepEqual(result.metadata, value.metadata);
  assert.equal(f.calls.length, 1); assert.equal(c.candidate, null); assert.equal(c.pending, null);
});
test('checkpoint bytes are deterministic under edit and rename ordering', async () => {
  const { c } = await setup([entry('old-a', 'A'), entry('old-b', 'B')]);
  const edits = ['a', 'b'].flatMap(letter => [
    { path_hex: pathHex(`old-${letter}`), before: image(letter.toUpperCase()), after: null },
    creation(`new-${letter}`, letter.toUpperCase()),
  ]), renames = ['a', 'b'].map(letter => ({ source_hex: pathHex(`old-${letter}`), destination_hex: pathHex(`new-${letter}`) }));
  assert.equal(c.exportDraft(draft(edits, renames)), c.exportDraft(draft([...edits].reverse(), [...renames].reverse())));
});
test('a checkpoint preserves the full retained-image allowance for compact mode-only patches', async () => {
  const payload = new Uint8Array(FILE_LIMIT).fill(97), count = INPUT_LIMIT / (2 * FILE_LIMIT);
  const originals = Array.from({ length: count }, (_, i) => entry(`mode-${i}`, payload));
  const { f, c } = await setup(originals), edits = originals.map(e => ({ path_hex: e.path_hex,
    before: image(e.bytes, 0o100644), after: image(e.bytes, 0o100755) }));
  const value = draft(edits), encoded = c.exportDraft(value);
  assert(encoded.length < DRAFT_LIMIT); assert(encoded.length > INPUT_LIMIT);
  const result = await c.restoreDraft(encoded); assert.deepEqual(result.edits, fullFilePatch(edits, { allowBinary: true }).edits);
  assert.equal(f.calls.filter(call => call.endpoint === 'source/blob').length, count);
  const over = draft([...edits, { path_hex: pathHex('one-byte-over'), before: null, after: image('x') }]);
  const before = state(c), requests = f.calls.length; assert.throws(() => c.exportDraft(over), /byte|budget/);
  assert.deepEqual(state(c), before); assert.equal(f.calls.length, requests);
});
for (const [name, mutate] of [
  ['duplicate rename group', value => { value.renames.push(structuredClone(value.renames[0])); }],
  ['reverse rename', value => { const p = value.renames[0]; [p.source_hex, p.destination_hex] = [p.destination_hex, p.source_hex]; }],
  ['missing destination effect', value => { value.edits = value.edits.filter(e => e.path_hex !== value.renames[0].destination_hex); }],
  ['modified rather than deleted source', value => { const e = value.edits.find(e => e.path_hex === value.renames[0].source_hex); e.after = { hex: '01', mode: 0o100644 }; }],
]) test(`a checkpoint refuses ${name} before reading the selected source`, async () => {
  const { originals, value } = mixedDraft(), { f, c } = await setup(originals), encoded = c.exportDraft(value), before = state(c);
  await assert.rejects(c.restoreDraft(changed(encoded, mutate))); assert.deepEqual(state(c), before); assert.equal(f.calls.length, 0);
});

for (const [name, mutate] of [
  ['unknown envelope field', value => { value.authorization = token; }],
  ['wrong profile', value => { value.type = 'frankengit-source-retry-v1'; }],
  ['another origin', value => { value.origin = 'https://elsewhere.invalid'; }],
  ['another repository route', value => { value.route = '/other.git'; }],
  ['candidate in base', value => { value.base.fields.candidate_commit = 'a'.repeat(40); }],
  ['snapshot masquerading as base authority', value => { value.base.snapshot = `alg:2:${'4'.repeat(64)}`; }],
  ['unknown repository scope field', value => { value.base.scope.write = true; }],
  ['inconsistent hash domain', value => { value.base.scope.format = 'sha256'; }],
  ['non-array edits', value => { value.edits = {}; }],
  ['duplicate path', value => { value.edits.push(structuredClone(value.edits[0])); }],
  ['file/directory overlap', value => { value.edits.push({ ...structuredClone(value.edits[0]), path_hex: pathHex('new/child') }); }],
  ['traversal', value => { value.edits[0].path_hex = pathHex('../outside'); }],
  ['Git control path', value => { value.edits[0].path_hex = pathHex('.GiT/config'); }],
  ['noncanonical hex', value => { value.edits[0].after.hex = 'FF'; }],
  ['odd byte hex', value => { value.edits[0].after.hex = 'f'; }],
  ['oversized file', value => { value.edits[0].after.hex = '00'.repeat(FILE_LIMIT + 1); }],
  ['unsupported mode', value => { value.edits[0].after.mode = 0o120000; }],
  ['two absent images', value => { value.edits[0].after = null; }],
  ['credential hidden in image', value => { value.edits[0].after.token = token; }],
  ['numeric draft timestamp', value => { value.metadata.timestamp = 1; }],
  ['oversized draft identity', value => { value.metadata.author = 'a'.repeat(1025); }],
  ['oversized draft timestamp', value => { value.metadata.timestamp = '1'.repeat(33); }],
  ['oversized draft message', value => { value.metadata.message = 'a'.repeat(64 * 1024 + 1); }],
  ['unknown metadata field', value => { value.metadata.force = true; }],
  ['rename without deleted source', value => { value.renames = [{ source_hex: pathHex('absent'), destination_hex: pathHex('new') }]; }],
  ['too many edits', value => { value.edits = Array.from({ length: EDIT_LIMIT + 1 }, (_, i) => ({ ...structuredClone(value.edits[0]), path_hex: pathHex(`x${i}`) })); }],
]) test(`checkpoint preflight refuses ${name} before network or prior-state mutation`, async () => {
  const { f, c } = await setup(), encoded = c.exportDraft(draft()), before = state(c);
  await assert.rejects(c.restoreDraft(changed(encoded, mutate)));
  assert.deepEqual(state(c), before); assert.equal(f.calls.length, 0); assert.equal(c.busy, false);
});
for (const value of ['{', '{}', '[]', 'null', ' '.repeat(DRAFT_LIMIT + 1)]) test(`malformed or oversized checkpoint (${value.length} bytes) refuses without reads`, async () => {
  const { f, c } = await setup(), before = state(c); await assert.rejects(c.restoreDraft(value));
  assert.deepEqual(state(c), before); assert.equal(f.calls.length, 0);
});

for (const [name, alter] of [
  ['branch tip moved', f => { f.common.source_commit = 'a'.repeat(40); }],
  ['root tree moved', f => { f.common.root_tree = 'a'.repeat(40); }],
  ['tenant changed', f => { f.common.tenant_id = '5'.repeat(32); }],
  ['repository changed', f => { f.common.repository_id = '5'.repeat(32); }],
  ['repository recreated', f => { f.common.repository_incarnation = '5'.repeat(32); }],
  ['different ref returned', f => { f.common.ref = 'refs/heads/other'; f.common.ref_hex = pathHex(f.common.ref); }],
]) test(`current source refusal: ${name} preserves the original selection`, async () => {
  const { f, c } = await setup(), encoded = c.exportDraft(draft()), before = state(c); alter(f);
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before); assert.equal(c.busy, false);
  assert.equal(f.calls.length, 1); readOnlyCalls(f);
});

for (const [name, change] of [
  ['wrong before bytes', value => { value.edits[0].before.hex = hex(bytes('a forged base')); }],
  ['wrong before mode', value => { value.edits[0].before.mode = 0o100755; }],
  ['false creation over an existing file', value => { value.edits[0].before = null; }],
  ['claimed old file is absent', value => { value.edits[0].path_hex = pathHex('absent'); }],
]) test(`restore verifies ${name} against actual tree/blob identities`, async () => {
  const { f, c } = await setup(), edits = [{ path_hex: pathHex('file.txt'), before: image('before\n'), after: image('after') }];
  const encoded = c.exportDraft(draft(edits)), before = state(c);
  await assert.rejects(c.restoreDraft(changed(encoded, change))); assert.deepEqual(state(c), before); readOnlyCalls(f);
});
for (const [name, originals, path] of [
  ['ordinary file ancestor', [entry('parent')], 'parent/child'],
  ['occupied directory', [entry('parent/child')], 'parent'],
  ['symlink endpoint', [entry('special', 'target', 0o120000)], 'special'],
  ['symlink ancestor', [entry('special', 'target', 0o120000)], 'special/child'],
  ['gitlink endpoint', [entry('special', '', 0o160000)], 'special'],
]) test(`restore cannot treat ${name} as an absent destination`, async () => {
  const { f, c } = await setup(originals), encoded = c.exportDraft(draft([creation(path)])), before = state(c);
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before);
  assert(!f.calls.some(call => call.endpoint === 'source/blob'));
});
for (const [name, corrupt] of [
  ['missing listing rows', reply => { reply.entries = []; reply.next_after_hex = null; }],
  ['changed entry mode', reply => { reply.entries[0].kind = 'executable'; }],
  ['changed blob identity', reply => { reply.entries[0].object_id = 'a'.repeat(40); }],
  ['invented continuation', reply => { reply.next_after_hex = 'ff'; }],
  ['changed pinned head', reply => { reply.snapshot_token = `alg:2:${'8'.repeat(64)}`; }],
]) test(`${name} cannot supply checkpoint absence evidence`, async () => {
  const { f, c } = await setup(), encoded = c.exportDraft(draft()), before = state(c);
  f.config.tree = (reply, command) => { if (command.get('limit') !== '1') corrupt(reply); };
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before);
});
test('restoration exhausts an exactly full directory page before proving an absent path', async () => {
  const { f, c } = await setup(Array.from({ length: IMPORT_PAGE }, (_, i) => entry(`x${String(i).padStart(3, '0')}`, '')));
  const result = await c.restoreDraft(c.exportDraft(draft([creation('missing', '')])));
  assert.equal(result.edits[0].before, null); assert.equal(f.calls.length, 3);
  assert.equal(f.calls.at(-1).command.get('after_hex'), pathHex(`x${String(IMPORT_PAGE - 1).padStart(3, '0')}`));
});
for (const status of [401, 403, 409, 500]) test(`HTTP ${status} during checkpoint reads leaves the original state intact`, async () => {
  const { f, c } = await setup(), encoded = c.exportDraft(draft()), before = state(c);
  f.config.status = (endpoint, command) => command.get('limit') === '1' ? null : status;
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before); assert.equal(c.busy, false);
});
test('a later incomplete blob cannot adopt an earlier successfully verified edit', async () => {
  const originals = [entry('a', 'A'), entry('b', 'B')], { f, c } = await setup(originals);
  const value = draft(originals.map(e => ({ path_hex: e.path_hex, before: image(e.bytes), after: image('changed') })));
  const encoded = c.exportDraft(value), before = state(c);
  f.config.blob = reply => { if (reply.path_hex === pathHex('b')) reply.next_offset = 1; };
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before);
  assert.deepEqual(f.calls.filter(call => call.endpoint === 'source/blob').map(call => call.command.get('path_hex')), [pathHex('a'), pathHex('b')]);
});

for (const action of ['invalidateCandidate', 'disconnect']) test(`checkpoint cancellation by ${action} cannot adopt late native reads`, async () => {
  const { f, c } = await setup(), encoded = c.exportDraft(draft()), originalSelection = c.selection;
  const entered = deferred(), released = deferred();
  f.config.wait = async (endpoint, command) => { if (command.get('limit') !== '1') { entered.resolve(); await released.promise; } };
  const restoring = c.restoreDraft(encoded); await entered.promise;
  assert(c.busy); assert.throws(() => c.exportDraft(draft()));
  c[action](); released.resolve(); await assert.rejects(restoring);
  assert.equal(c.busy, false); assert.equal(c.candidate, null); assert.equal(c.pending, null);
  assert.deepEqual(c.selection, action === 'disconnect' ? null : originalSelection);
});
test('an expired checkpoint operation retains the old base and releases its busy state', async () => {
  const { f, c } = await setup(undefined, 'sha1', { importTimeoutMs: 10 }), encoded = c.exportDraft(draft()), before = state(c);
  f.config.wait = async (endpoint, command) => { if (command.get('limit') !== '1') await new Promise(r => setTimeout(r, 35)); };
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before); assert.equal(c.busy, false);
});

// This fixture composes real tree/blob identities with the existing explicitly
// synthetic prepare/inspect protocol fixture so candidate ownership is exercised
// through the production client rather than manufactured private state.
async function withCandidate() {
  const originals = [entry('file.txt', 'before\r\n')], f = fixture(originals);
  const edits = [{ path_hex: originals[0].path_hex, before: image(originals[0].bytes), after: image('after', 0o100755) }];
  const publication = await publicationFixture('sha1', edits), body = bytes(`tree ${publication.tree}\nparent ${f.commit}\nauthor ${commitMetadata.author} 1 +0000\ncommitter ${commitMetadata.committer} 1 +0000\n\n${commitMetadata.message}`);
  const candidate = hash('commit', body);
  Object.assign(publication.prepared, { source_commit: f.commit, source_rcr: f.common.source_rcr, candidate_commit: candidate });
  Object.assign(publication.inspection, { expected_commit: f.commit, parents: [f.commit], candidate_commit: candidate,
    candidate_commit_body_hex: hex(body), source_head: f.common.source_head, snapshot_token: f.common.snapshot_token });
  publication.inspection.comparison.before_tree = f.tree;
  const c = await reconnect(f, { fetchImpl: (url, options) => /\/source\/(?:tree|blob)$/.test(new URL(url).pathname)
    ? f.fetchImpl(url, options) : publication.fetchImpl(url, options) });
  await c.select(f.common.ref, 'sha1'); await c.prepareEdits(edits, commitMetadata); f.calls.length = 0; publication.calls.length = 0;
  return { f, c, publication, edits };
}
test('a failed checkpoint restore retains the prior inspected candidate; success invalidates it', async () => {
  const { f, c, publication, edits } = await withCandidate(), encoded = c.exportDraft(draft(edits)), before = state(c);
  assert(before.candidate); f.config.blob = reply => { reply.content_hex = hex(bytes('forged')); reply.total_bytes = 6; reply.returned_bytes = 6; };
  await assert.rejects(c.restoreDraft(encoded)); assert.deepEqual(state(c), before);
  f.config.blob = null; await c.restoreDraft(encoded); assert.equal(c.candidate, null); assert.equal(c.pending, null);
  assert.equal(publication.calls.length, 0); await assert.rejects(c.stageApply());
});
test('a checkpoint cannot replace or export an original pending publication', async () => {
  const { f, c, publication, edits } = await withCandidate(), encoded = c.exportDraft(draft(edits));
  await c.stageApply(); const before = state(c), reads = f.calls.length, writes = publication.calls.length;
  assert.throws(() => c.exportDraft(draft(edits))); await assert.rejects(c.restoreDraft(encoded));
  assert.deepEqual(state(c), before); assert.equal(f.calls.length, reads); assert.equal(publication.calls.length, writes);
});
test('disconnected and recovery-only sessions cannot read or adopt a checkpoint', async () => {
  const { f, c } = await setup(), encoded = c.exportDraft(draft()); c.disconnect();
  assert.throws(() => c.exportDraft(draft())); await assert.rejects(c.restoreDraft(encoded));
  await c.connect(token, { recoveryOnly: true, originalPrincipal: '9'.repeat(32) });
  assert.throws(() => c.exportDraft(draft())); await assert.rejects(c.restoreDraft(encoded));
  assert.equal(f.calls.length, 0); assert.equal(c.selection, null); assert.equal(c.pending, null);
});
