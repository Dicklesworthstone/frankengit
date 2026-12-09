// Actual browser reconciliation and Git object hashing with explicit HTTP
// contract fixtures. These tests do not execute native admission or prove CAS.
import test from 'node:test';
import assert from 'node:assert/strict';
import { SourceEditClient, IMPORT_PAGE } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit.mjs';
import { fullFilePatch, FILE_LIMIT, INPUT_LIMIT } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-patch.mjs';
import { fixture, entry, bytes, hex, pathHex, hash, token, href, crypto } from './source-import-fixtures.mjs';
import { fixture as publicationFixture, metadata as commitMetadata, decodeUpload } from './source-edit-fixtures.mjs';

const metadata = { author: '', committer: 'Unfinished draft identity', timestamp: '', message: '\uFEFFKeep the draft\r\nNo final newline' };
const image = (content, mode = 0o100644) => ({ bytes: typeof content === 'string' ? bytes(content) : content.slice(), mode });
const edit = (path, before, after) => ({ path_hex: pathHex(path), before, after });
const draft = (edits, renames = []) => ({ edits, renames, metadata: { ...metadata } });
const normalized = edits => edits.length ? fullFilePatch(edits, { allowBinary: true }).edits : [];
const savedState = client => ({ selection: client.selection, candidate: client.candidate, pending: client.pending });
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };
const find = (preview, path) => preview.entries.find(row => row.key === pathHex(path));
const choice = (path, value) => ({ key: pathHex(path), choice: value });

async function setup(originals, current, algorithm = 'sha1', options = {}) {
  const old = fixture(originals, algorithm), next = fixture(current, algorithm), calls = [];
  Object.assign(next.common, { source_head: 'current-source-head', snapshot_token: `alg:2:${'5'.repeat(64)}`, source_rcr: 'current-source-rcr' });
  let active = old, publisher = null;
  const fetchImpl = async (url, request) => {
    const endpoint = new URL(url).pathname.split('/api/v1/')[1], source = active;
    calls.push({ endpoint, command: new URLSearchParams(typeof request.body === 'string' ? request.body : ''), request, source });
    return ['source/tree', 'source/blob'].includes(endpoint) ? source.fetchImpl(url, request) : publisher.fetchImpl(url, request);
  };
  const c = new SourceEditClient({ href, cryptoImpl: crypto, fetchImpl, ...options });
  await c.connect(token); await c.select(old.common.ref, algorithm); calls.length = 0; old.calls.length = 0;
  return { c, old, next, calls, useCurrent() { active = next; }, use(source) { active = source; }, setPublisher(value) { publisher = value; } };
}
function assertReadPins(h) {
  assert(h.calls.every(call => ['source/tree', 'source/blob'].includes(call.endpoint)));
  assert(h.calls.every(call => call.command.get('ref') === h.old.common.ref));
  assert(h.calls.every(call => !new Headers(call.request.headers).has('Idempotency-Key')));
  assert.equal(h.calls[0].command.has('expected_commit'), false);
  for (const call of h.calls.slice(1)) {
    assert.equal(call.command.get('expected_commit'), h.next.commit);
    assert.equal(call.command.get('expected_head'), h.next.common.snapshot_token);
  }
}

test('metadata-only refresh adopts an explicitly reviewed current base without inventing edits', async () => {
  const h = await setup([], [entry('current', 'source')]), encoded = h.c.exportDraft(draft([])); h.useCurrent();
  const previous = savedState(h.c), preview = await h.c.previewDraftRefresh(encoded);
  assert.deepEqual(savedState(h.c), previous); assert.deepEqual(preview.entries, []); assert.equal(preview.conflicts, 0);
  const result = h.c.acceptDraftRefresh(preview.id, []);
  assert.deepEqual(result.edits, []); assert.deepEqual(result.renames, []); assert.deepEqual(result.metadata, metadata);
  assert.equal(result.selection.fields.expected_commit, h.next.commit); assert.equal(h.calls.length, 1);
});
for (const options of [null, [], { mergeText: null }, { mergeText: 'true' }, { mergeText: 1 }, { force: true }]) test(`invalid refresh profile ${JSON.stringify(options)} refuses before native reads`, async () => {
  const h = await setup([], []), encoded = h.c.exportDraft(draft([edit('new', null, image('local'))])), previous = savedState(h.c); h.useCurrent();
  await assert.rejects(h.c.previewDraftRefresh(encoded, options)); assert.deepEqual(savedState(h.c), previous); assert.equal(h.calls.length, 0);
});

for (const algorithm of ['sha1', 'sha256']) test(`${algorithm}: preview and explicit adoption preserve an entire multi-file draft on the new base`, async () => {
  const raw = 'ff2f80', source = 'old/payload.bin', destination = 'new/payload.bin';
  const original = [entry('kept', 'old'), entry('local-mode', 'old'), entry('source-mode', 'old'),
    entry('gone', 'delete'), entry('delete-local', 'delete'), entry('converged', 'old'),
    entry(source, new Uint8Array([255, 0, 128]), 0o100755), entry('untouched', 'old'),
    entry('text', '\uFEFFfirst\r\nmiddle\r\nlast')];
  const current = [entry('kept', 'old'), entry('local-mode', 'current'), entry('source-mode', 'old', 0o100755),
    entry('delete-local', 'delete'), entry('converged', 'same result'),
    entry(source, new Uint8Array([255, 0, 128]), 0o100755), entry('untouched', 'remote'),
    entry('text', '\uFEFFfirst\r\nmiddle\r\nremote last')];
  const input = draft([
    edit('kept', image('old'), image('local')), edit('local-mode', image('old'), image('old', 0o100755)),
    edit('source-mode', image('old'), image('local')), edit('gone', image('delete'), null),
    edit('delete-local', image('delete'), null), edit('converged', image('old'), image('same result')),
    edit(source, image(new Uint8Array([255, 0, 128]), 0o100755), null),
    edit(destination, null, image(new Uint8Array([0, 255, 42]), 0o100644)),
    { path_hex: raw, before: null, after: image(new Uint8Array([0, 255, 13, 10])) },
    edit('text', image('\uFEFFfirst\r\nmiddle\r\nlast'), image('\uFEFFlocal first\r\nmiddle\r\nlast')),
  ], [{ source_hex: pathHex(source), destination_hex: pathHex(destination) }]);
  const h = await setup(original, current, algorithm), encoded = h.c.exportDraft(input), previous = savedState(h.c); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded, { mergeText: true });
  assert.deepEqual(savedState(h.c), previous); assert.equal(preview.from.fields.expected_commit, h.old.commit);
  assert.equal(preview.selection.fields.expected_commit, h.next.commit); assert.equal(preview.selection.tree, h.next.tree);
  assert.equal(preview.mergeText, true); assert.equal(preview.conflicts, 0); assert.equal(find(preview, 'text').status, 'merged');
  assert.equal(find(preview, source).kind, 'rename'); assert.equal(find(preview, source).paths.length, 2);
  assert(preview.scannedPages > 0); assert(preview.sourceBytes > 0); assertReadPins(h);
  const reads = h.calls.length, result = h.c.acceptDraftRefresh(preview.id, []);
  assert.equal(h.calls.length, reads); assert.equal(result.selection.fields.expected_commit, h.next.commit);
  assert.equal(result.selection.snapshot, h.next.common.snapshot_token); assert.deepEqual(result.metadata, metadata);
  assert.deepEqual(result.renames, input.renames); assert.equal(h.c.candidate, null); assert.equal(h.c.pending, null);
  const expected = [
    edit('kept', image('old'), image('local')), edit('local-mode', image('current'), image('current', 0o100755)),
    edit('source-mode', image('old', 0o100755), image('local', 0o100755)), edit('delete-local', image('delete'), null),
    edit(source, image(new Uint8Array([255, 0, 128]), 0o100755), null), edit(destination, null, image(new Uint8Array([0, 255, 42]))),
    { path_hex: raw, before: null, after: image(new Uint8Array([0, 255, 13, 10])) },
    edit('text', image('\uFEFFfirst\r\nmiddle\r\nremote last'), image('\uFEFFlocal first\r\nmiddle\r\nremote last')),
  ];
  assert.deepEqual(result.edits, normalized(expected));
  assert(!h.calls.some(call => call.endpoint === 'source/blob' && call.command.get('path_hex') === pathHex('untouched')));
  const checkpoint = JSON.parse(h.c.exportDraft({ edits: result.edits, renames: result.renames, metadata: result.metadata }));
  assert.equal(checkpoint.base.fields.expected_commit, h.next.commit); assert.equal(checkpoint.base.tree, h.next.tree);
  assert.throws(() => h.c.acceptDraftRefresh(preview.id, []));
});

for (const [name, before, local, current] of [
  ['different additions', null, image('local'), image('remote')],
  ['addition with differing mode', null, image('same', 0o100755), image('same')],
  ['local deletion versus source content', image('base'), null, image('remote')],
  ['local deletion versus source mode', image('base'), null, image('base', 0o100755)],
  ['source deletion versus local content', image('base'), image('local'), null],
  ['source deletion versus local mode', image('base'), image('base', 0o100755), null],
  ['different content', image('base'), image('local'), image('remote')],
  ['binary content', image(new Uint8Array([0, 1])), image(new Uint8Array([0, 2])), image(new Uint8Array([0, 3]))],
]) for (const selectedChoice of ['local', 'selected']) test(`${name}: explicit ${selectedChoice} choice uses verified current before-images`, async () => {
  const h = await setup(before ? [entry('x', before.bytes, before.mode)] : [], current ? [entry('x', current.bytes, current.mode)] : []);
  const encoded = h.c.exportDraft(draft([edit('x', before, local)])), previous = savedState(h.c); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded, { mergeText: name === 'binary content' });
  assert.equal(preview.conflicts, 1); const row = find(preview, 'x'); assert.equal(row.status, 'conflict');
  assert.equal(typeof row.reason, 'string'); assert.equal(row.results, null);
  assert.deepEqual(row.paths, [{ path_hex: pathHex('x'), before, local, selected: current }]);
  assert.deepEqual(savedState(h.c), previous);
  const result = h.c.acceptDraftRefresh(preview.id, [choice('x', selectedChoice)]);
  assert.deepEqual(result.edits, selectedChoice === 'selected' ? [] : normalized([edit('x', current, local)]));
  assert.deepEqual(result.renames, []); assert.equal(result.selection.fields.expected_commit, h.next.commit); assertReadPins(h);
});

for (const [name, before, local, current, result] of [
  ['identical additions', null, image('same'), image('same'), null],
  ['both delete', image('base'), null, null, null],
  ['same content combines independent local mode', image('base'), image('same', 0o100755), image('same'), image('same', 0o100755)],
  ['binary source content with local chmod', image(new Uint8Array([0, 1])), image(new Uint8Array([0, 1]), 0o100755), image(new Uint8Array([0, 255])), image(new Uint8Array([0, 255]), 0o100755)],
  ['binary local content with source chmod', image(new Uint8Array([0, 1])), image(new Uint8Array([0, 255])), image(new Uint8Array([0, 1]), 0o100755), image(new Uint8Array([0, 255]), 0o100755)],
]) test(`${name} reconciles without a conflict or text conversion`, async () => {
  const h = await setup(before ? [entry('x', before.bytes, before.mode)] : [], current ? [entry('x', current.bytes, current.mode)] : []);
  const encoded = h.c.exportDraft(draft([edit('x', before, local)])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded); assert.equal(preview.conflicts, 0);
  const adopted = h.c.acceptDraftRefresh(preview.id, []);
  assert.deepEqual(adopted.edits, result === null ? [] : normalized([edit('x', current, result)]));
});
test('text combination requires explicit opt-in; overlapping changes remain conflicts', async () => {
  const h = await setup([entry('x', 'first\nmiddle\nlast\n')], [entry('x', 'first\nmiddle\nremote\n')]);
  const encoded = h.c.exportDraft(draft([edit('x', image('first\nmiddle\nlast\n'), image('local\nmiddle\nlast\n'))])); h.useCurrent();
  const exact = await h.c.previewDraftRefresh(encoded); assert.equal(exact.mergeText, false); assert.equal(exact.conflicts, 1);
  const merged = await h.c.previewDraftRefresh(encoded, { mergeText: true }); assert.equal(merged.conflicts, 0);
  assert.throws(() => h.c.acceptDraftRefresh(exact.id, [choice('x', 'local')]));
  const result = h.c.acceptDraftRefresh(merged.id, []); assert.deepEqual(result.edits[0].after.bytes, bytes('local\nmiddle\nremote\n'));
  const conflict = await setup([entry('x', 'same\n')], [entry('x', 'remote\n')]);
  const conflictDraft = conflict.c.exportDraft(draft([edit('x', image('same\n'), image('local\n'))])); conflict.useCurrent();
  const preview = await conflict.c.previewDraftRefresh(conflictDraft, { mergeText: true }); assert.equal(preview.conflicts, 1);
});

for (const [name, source, destination] of [
  ['source content changed', image('remote'), null],
  ['source mode changed', image('base', 0o100755), null],
  ['source was deleted', null, null],
  ['destination occupied', image('base'), image('occupied')],
  ['destination already matches but source survives', image('base'), image('desired', 0o100755)],
  ['source deleted with another destination result', null, image('occupied')],
]) for (const selectedChoice of ['local', 'selected']) test(`rename ${name}: ${selectedChoice} resolves both endpoints together`, async () => {
  const current = [...(source ? [entry('old', source.bytes, source.mode)] : []), ...(destination ? [entry('new', destination.bytes, destination.mode)] : [])];
  const h = await setup([entry('old', 'base')], current), desired = image('desired', 0o100755);
  const renames = [{ source_hex: pathHex('old'), destination_hex: pathHex('new') }];
  const encoded = h.c.exportDraft(draft([edit('old', image('base'), null), edit('new', null, desired)], renames)); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), row = find(preview, 'old');
  assert.equal(preview.entries.length, 1); assert.equal(row.kind, 'rename'); assert.equal(row.status, 'conflict'); assert.equal(preview.conflicts, 1);
  assert.deepEqual(new Set(row.paths.map(path => path.path_hex)), new Set([pathHex('old'), pathHex('new')]));
  const previous = savedState(h.c); assert.throws(() => h.c.acceptDraftRefresh(preview.id, [choice('new', selectedChoice)]));
  assert.throws(() => h.c.acceptDraftRefresh(preview.id, [{ ...choice('old', 'file'), ...image('one endpoint') }]), /whole-move/);
  assert.deepEqual(savedState(h.c), previous);
  const result = h.c.acceptDraftRefresh(preview.id, [choice('old', selectedChoice)]), expected = [];
  if (selectedChoice === 'local') {
    if (source) expected.push(edit('old', source, null));
    if (!destination || destination.mode !== desired.mode || hex(destination.bytes) !== hex(desired.bytes)) expected.push(edit('new', destination, desired));
  }
  assert.deepEqual(result.edits, normalized(expected));
  assert.deepEqual(result.renames, selectedChoice === 'local' && source && !destination ? renames : []);
  assertReadPins(h);
});
test('a fully converged rename disappears as one unit instead of recreating or deleting either endpoint', async () => {
  const h = await setup([entry('old', 'base')], [entry('new', 'desired', 0o100755)]);
  const encoded = h.c.exportDraft(draft([edit('old', image('base'), null), edit('new', null, image('desired', 0o100755))],
    [{ source_hex: pathHex('old'), destination_hex: pathHex('new') }])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded); assert.equal(preview.conflicts, 0); assert.equal(find(preview, 'old').status, 'converged');
  const result = h.c.acceptDraftRefresh(preview.id, []); assert.deepEqual(result.edits, []); assert.deepEqual(result.renames, []);
});

test('acceptance requires exactly all conflicts once and retains the plan after invalid choices', async () => {
  const h = await setup([entry('a', 'base'), entry('b', 'base')], [entry('a', 'remote'), entry('b', 'remote')]);
  const encoded = h.c.exportDraft(draft(['a', 'b'].map(path => edit(path, image('base'), image('local'))))); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), previous = savedState(h.c);
  assert.equal(preview.conflicts, 2);
  for (const choices of [[], [choice('a', 'local')], [choice('a', 'local'), choice('a', 'local')],
    [choice('a', 'local'), choice('b', 'selected'), choice('extra', 'local')],
    [choice('a', 'local'), choice('b', 'force')], [{ ...choice('a', 'local'), force: true }, choice('b', 'selected')]]) {
    assert.throws(() => h.c.acceptDraftRefresh(preview.id, choices)); assert.deepEqual(savedState(h.c), previous);
  }
  const result = h.c.acceptDraftRefresh(preview.id, [choice('b', 'selected'), choice('a', 'local')]);
  assert.deepEqual(result.edits, normalized([edit('a', image('remote'), image('local'))]));
});
test('conflict choices cannot grow the complete resulting patch beyond its budget or consume the preview on refusal', async () => {
  const line = char => `${char.repeat(127)}\n`, base = line('b').repeat(800), local = line('l') + line('b').repeat(799), remote = line('r').repeat(800);
  const originals = Array.from({ length: 6 }, (_, i) => entry(`file-${i}`, base));
  const h = await setup(originals, originals.map(e => ({ ...e, bytes: bytes(remote) })));
  const encoded = h.c.exportDraft(draft(originals.map(e => ({ path_hex: e.path_hex, before: image(base), after: image(local) })))); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), previous = savedState(h.c); assert.equal(preview.conflicts, 6);
  assert.throws(() => h.c.acceptDraftRefresh(preview.id, preview.entries.map(row => ({ key: row.key, choice: 'local' }))), /Encoded patch exceeds 1 MiB/);
  assert.throws(() => h.c.acceptDraftRefresh(preview.id, preview.entries.map(row =>
    ({ key: row.key, choice: 'file', ...image(local) }))), /Encoded patch exceeds 1 MiB/);
  assert.deepEqual(savedState(h.c), previous);
  const result = h.c.acceptDraftRefresh(preview.id, preview.entries.map(row => ({ key: row.key, choice: 'selected' })));
  assert.deepEqual(result.edits, []); assert.equal(result.selection.fields.expected_commit, h.next.commit);
});
test('manual file resolutions validate bytes and regular modes even if the result converges', async () => {
  const h = await setup([], [entry('new', 'remote')]);
  const encoded = h.c.exportDraft(draft([edit('new', null, image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), previous = savedState(h.c);
  const key = pathHex('new'), valid = { key, choice: 'file', ...image('remote') };
  for (const bad of [{ mode: 0o120000 }, { bytes: [0] }, { bytes: new Uint8Array(FILE_LIMIT + 1) },
    { path_hex: key }, { key: 'ff' }, { choice: 'selected' }]) {
    assert.throws(() => h.c.acceptDraftRefresh(preview.id, [{ ...valid, ...bad }]));
    assert.deepEqual(savedState(h.c), previous);
  }
  assert.deepEqual(h.c.acceptDraftRefresh(preview.id, [valid]).edits, []);
});
test('manual resolution can recreate a deleted path as an empty executable or replace binary bytes exactly', async () => {
  const h = await setup([entry('gone', 'old'), entry('bin', 'original')], [entry('bin', Uint8Array.of(0, 255))]);
  const encoded = h.c.exportDraft(draft([edit('gone', image('old'), image('changed')), edit('bin', image('original'), null)])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded);
  const custom = Uint8Array.of(255, 0, 13, 10, 128);
  const result = h.c.acceptDraftRefresh(preview.id, [
    { ...choice('gone', 'file'), ...image('', 0o100755) }, { ...choice('bin', 'file'), mode: 0o100644, bytes: custom },
  ]);
  custom.fill(0);
  assert.deepEqual(result.edits, normalized([edit('gone', null, image('', 0o100755)),
    edit('bin', image(Uint8Array.of(0, 255)), image(Uint8Array.of(255, 0, 13, 10, 128)))]));
  assert.equal(result.selection.fields.expected_commit, h.next.commit);
});
test('individually bounded clean merges still obey the complete retained-image limit at adoption', async () => {
  const lines = (char, count) => `${char.repeat(127)}\n`.repeat(count);
  const base = lines('b', 1600), prefix = lines('l', 160), suffix = lines('r', 160);
  const originals = Array.from({ length: 9 }, (_, i) => entry(`file-${i}`, base));
  const h = await setup(originals, originals.map(e => ({ ...e, bytes: bytes(base + suffix) })));
  const input = draft(originals.map(e => ({ path_hex: e.path_hex, before: image(base), after: image(prefix + base) })));
  assert((bytes(base + suffix).length + bytes(prefix + base + suffix).length) * 9 > INPUT_LIMIT);
  const encoded = h.c.exportDraft(input); h.useCurrent(); const previous = savedState(h.c);
  const preview = await h.c.previewDraftRefresh(encoded, { mergeText: true }); assert.equal(preview.conflicts, 0);
  assert.throws(() => h.c.acceptDraftRefresh(preview.id, []), /byte|budget|limit/i); assert.deepEqual(savedState(h.c), previous);
});

test('mutating a displayed preview cannot alter the retained accepted byte/mode plan', async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'base', 0o100755)]);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), id = preview.id;
  preview.selection.fields.expected_commit = 'a'.repeat(40); preview.selection.scope.repository = 'forged';
  for (const row of preview.entries) {
    for (const path of row.paths) for (const key of ['before', 'local', 'selected']) path[key]?.bytes.fill(0);
    for (const result of row.results ?? []) result.image?.bytes.fill(0);
  }
  const result = h.c.acceptDraftRefresh(id, []);
  assert.equal(result.selection.fields.expected_commit, h.next.commit);
  assert.deepEqual(result.edits, normalized([edit('x', image('base', 0o100755), image('local', 0o100755))]));
});
for (const action of ['invalidateCandidate', 'clearSelection', 'disconnect', 'discardDraftRefresh']) test(`${action} invalidates the retained refresh approval`, async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'base')]);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), previous = savedState(h.c), reads = h.calls.length;
  h.c[action](preview.id); assert.throws(() => h.c.acceptDraftRefresh(preview.id, []));
  assert.equal(h.calls.length, reads); assert.equal(h.c.pending, null);
  if (action === 'discardDraftRefresh') assert.deepEqual(savedState(h.c), previous);
});
test('a newer preview supersedes the old approval even when no source bytes changed', async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'base')]);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const first = await h.c.previewDraftRefresh(encoded), second = await h.c.previewDraftRefresh(encoded);
  assert.notEqual(first.id, second.id); assert.throws(() => h.c.acceptDraftRefresh(first.id, []));
  assert.deepEqual(h.c.acceptDraftRefresh(second.id, []).edits, normalized([edit('x', image('base'), image('local'))]));
});
test('adoption retains the reviewed exact new base if the branch moves again after preview', async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'base'), entry('other', 'current')]);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), reads = h.calls.length;
  const later = fixture([entry('x', 'later')]); h.use(later);
  const result = h.c.acceptDraftRefresh(preview.id, []); assert.equal(h.calls.length, reads);
  assert.equal(result.selection.fields.expected_commit, h.next.commit); assert.notEqual(result.selection.fields.expected_commit, later.commit);
});

for (const [name, corrupt] of [
  ['different source branch', (f, reply) => { reply.ref = 'refs/heads/elsewhere'; reply.ref_hex = pathHex(reply.ref); }],
  ['repository incarnation changed', (f, reply) => { reply.repository_incarnation = '8'.repeat(32); }],
  ['missing inventory children', (f, reply, command) => { if (command.get('limit') !== '1') { reply.entries = []; reply.next_after_hex = null; } }],
  ['later page at another head', (f, reply, command) => { if (command.get('limit') !== '1') reply.snapshot_token = `alg:2:${'8'.repeat(64)}`; }],
  ['changed directory identity', (f, reply, command) => { if (command.get('limit') !== '1') reply.object_id = 'a'.repeat(40); }],
]) test(`${name} aborts the complete preview without changing the old state`, async () => {
  const h = await setup([], [entry('x', 'current')]), encoded = h.c.exportDraft(draft([edit('new', null, image('local'))])); h.useCurrent();
  const previous = savedState(h.c); h.next.config.tree = (reply, command) => corrupt(h.next, reply, command);
  await assert.rejects(h.c.previewDraftRefresh(encoded)); assert.deepEqual(savedState(h.c), previous); assert.equal(h.c.busy, false);
});
for (const status of [401, 403, 404, 409, 500]) test(`HTTP ${status} does not become upstream deletion or partial refresh`, async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'current')]);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const previous = savedState(h.c); h.next.config.status = (endpoint, command) => command.get('limit') === '1' ? null : status;
  await assert.rejects(h.c.previewDraftRefresh(encoded)); assert.deepEqual(savedState(h.c), previous);
});
for (const [name, current, path] of [
  ['occupied file ancestor', [entry('parent', 'file')], 'parent/child'],
  ['new directory at edited path', [entry('parent/child', 'file')], 'parent'],
  ['symlink at edited path', [entry('special', 'target', 0o120000)], 'special'],
  ['gitlink ancestor', [entry('special', '', 0o160000)], 'special/child'],
]) test(`${name} refuses refresh without treating structural change as absence`, async () => {
  const h = await setup([], current), encoded = h.c.exportDraft(draft([edit(path, null, image('local'))])); h.useCurrent();
  const previous = savedState(h.c); await assert.rejects(h.c.previewDraftRefresh(encoded)); assert.deepEqual(savedState(h.c), previous);
  assert(!h.calls.some(call => call.endpoint === 'source/blob'));
});
test('a malformed later blob does not return a refresh prefix', async () => {
  const h = await setup([entry('a', 'base'), entry('b', 'base')], [entry('a', 'remote'), entry('b', 'remote')]);
  const encoded = h.c.exportDraft(draft(['a', 'b'].map(path => edit(path, image('base'), image('local'))))); h.useCurrent();
  const previous = savedState(h.c); h.next.config.blob = reply => { if (reply.path_hex === pathHex('b')) reply.next_offset = 1; };
  await assert.rejects(h.c.previewDraftRefresh(encoded)); assert.deepEqual(savedState(h.c), previous);
  assert.deepEqual(h.calls.filter(call => call.endpoint === 'source/blob').map(call => call.command.get('path_hex')), [pathHex('a'), pathHex('b')]);
});
test('refresh proves absence only after the empty terminal page of an exactly full directory', async () => {
  const current = Array.from({ length: IMPORT_PAGE }, (_, i) => entry(`x${String(i).padStart(3, '0')}`, ''));
  const h = await setup([], current), encoded = h.c.exportDraft(draft([edit('missing', null, image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded); assert.equal(preview.conflicts, 0);
  assert.equal(h.calls.length, 3); assert.equal(h.calls.at(-1).command.get('after_hex'), pathHex(`x${String(IMPORT_PAGE - 1).padStart(3, '0')}`));
});
for (const action of ['invalidateCandidate', 'disconnect']) test(`late refresh reads after ${action} cannot adopt or provide a usable plan`, async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'current')]);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])), previous = savedState(h.c); h.useCurrent();
  const entered = deferred(), release = deferred();
  h.next.config.wait = async endpoint => { if (endpoint === 'source/blob') { entered.resolve(); await release.promise; } };
  const work = h.c.previewDraftRefresh(encoded); await entered.promise;
  await assert.rejects(h.c.previewDraftRefresh(encoded)); h.c[action](); release.resolve(); await assert.rejects(work);
  assert.equal(h.c.busy, false); assert.equal(h.c.pending, null);
  assert.deepEqual(h.c.selection, action === 'disconnect' ? null : previous.selection);
});
test('refresh deadline retains existing work without a selectable partial plan', async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'current')], 'sha1', { importTimeoutMs: 10 });
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])), previous = savedState(h.c); h.useCurrent();
  h.next.config.wait = async endpoint => { if (endpoint === 'source/blob') await new Promise(r => setTimeout(r, 35)); };
  await assert.rejects(h.c.previewDraftRefresh(encoded)); assert.deepEqual(savedState(h.c), previous); assert.equal(h.c.busy, false);
});

async function configurePublisher(h, edits, source) {
  const publication = await publicationFixture(source.algorithm, edits), body = bytes(`tree ${publication.tree}\nparent ${source.commit}\nauthor ${commitMetadata.author} 1 +0000\ncommitter ${commitMetadata.committer} 1 +0000\n\n${commitMetadata.message}`);
  const candidate = hash('commit', body, source.algorithm);
  Object.assign(publication.prepared, { source_commit: source.commit, source_rcr: source.common.source_rcr, candidate_commit: candidate });
  Object.assign(publication.inspection, { expected_commit: source.commit, parents: [source.commit], candidate_commit: candidate,
    candidate_commit_body_hex: hex(body), source_head: source.common.source_head, snapshot_token: source.common.snapshot_token });
  publication.inspection.comparison.before_tree = source.tree; h.setPublisher(publication);
  return publication;
}
async function withCandidate() {
  const h = await setup([entry('x', 'base')], [entry('x', 'base', 0o100755)]), edits = [edit('x', image('base'), image('local'))];
  const publication = await configurePublisher(h, edits, h.old);
  await h.c.prepareEdits(edits, commitMetadata); h.calls.length = 0;
  return { ...h, encoded: h.c.exportDraft(draft(edits)), publication };
}
for (const algorithm of ['sha1', 'sha256']) test(`${algorithm}: refreshed edits prepare and inspect an exact candidate with the new parent before any write`, async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'base', 0o100755)], algorithm);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded), result = h.c.acceptDraftRefresh(preview.id, []);
  await configurePublisher(h, result.edits, h.next); h.calls.length = 0;
  const candidate = await h.c.prepareEdits(result.edits, commitMetadata);
  assert.deepEqual(h.calls.map(call => call.endpoint), ['source/prepare', 'source/inspect']);
  const upload = decodeUpload(h.calls[0].request);
  assert.equal(upload.command.get('expected_commit'), h.next.commit); assert.notEqual(h.next.commit, h.old.commit);
  assert.equal(upload.command.get('ref'), h.old.common.ref);
  assert.deepEqual(upload.payload, fullFilePatch(result.edits, { allowBinary: true }).bytes);
  assert.equal(candidate.fields.expected_commit, h.next.commit); assert.deepEqual(candidate.inspection.parents, [h.next.commit]);
  const pending = await h.c.stageApply(); assert.equal(pending.fields.expected_commit, h.next.commit);
  assert.equal(pending.fields.candidate_commit, candidate.fields.candidate_commit); assert.equal(h.calls.length, 2);
});
for (const algorithm of ['sha1', 'sha256']) test(`${algorithm}: a manual overlap resolution prepares the reviewed bytes and stages against the new parent`, async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'remote')], algorithm);
  const encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))])); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(encoded, { mergeText: true });
  const manual = { ...choice('x', 'file'), ...image('local + remote\r\nno final newline', 0o100755) };
  const result = h.c.acceptDraftRefresh(preview.id, [manual]);
  assert.deepEqual(result.edits, normalized([edit('x', image('remote'), image('local + remote\r\nno final newline', 0o100755))]));
  await configurePublisher(h, result.edits, h.next); h.calls.length = 0;
  const candidate = await h.c.prepareEdits(result.edits, commitMetadata);
  assert.deepEqual(candidate.inspection.parents, [h.next.commit]);
  const upload = decodeUpload(h.calls[0].request);
  assert.equal(upload.command.get('expected_commit'), h.next.commit);
  assert.deepEqual(upload.payload, fullFilePatch(result.edits, { allowBinary: true }).bytes);
  const request = await h.c.stageApply();
  assert.equal(request.fields.candidate_commit, candidate.fields.candidate_commit);
  assert.equal(request.fields.expected_commit, h.next.commit);
  assert.deepEqual(h.calls.map(call => call.endpoint), ['source/prepare', 'source/inspect']);
});
test('preview and failed reads preserve the original inspected candidate until explicit adoption', async () => {
  const h = await withCandidate(), previous = savedState(h.c); assert(previous.candidate); h.useCurrent();
  h.next.config.status = 500; await assert.rejects(h.c.previewDraftRefresh(h.encoded)); assert.deepEqual(savedState(h.c), previous);
  h.next.config.status = null; const preview = await h.c.previewDraftRefresh(h.encoded); assert.deepEqual(savedState(h.c), previous);
  h.c.acceptDraftRefresh(preview.id, []); assert.equal(h.c.candidate, null); assert.equal(h.c.pending, null);
});
test('a pending original publication blocks preview and adoption without changing its key or bytes', async () => {
  const h = await withCandidate(); h.useCurrent(); const preview = await h.c.previewDraftRefresh(h.encoded);
  await h.c.stageApply(); const previous = savedState(h.c), count = h.calls.length;
  await assert.rejects(h.c.previewDraftRefresh(h.encoded)); assert.throws(() => h.c.acceptDraftRefresh(preview.id, []));
  assert.deepEqual(savedState(h.c), previous); assert.equal(h.calls.length, count);
});
test('recovery-only and disconnected connections cannot refresh a saved draft', async () => {
  const h = await setup([entry('x', 'base')], [entry('x', 'current')]), encoded = h.c.exportDraft(draft([edit('x', image('base'), image('local'))]));
  h.c.disconnect(); await assert.rejects(h.c.previewDraftRefresh(encoded));
  await h.c.connect(token, { recoveryOnly: true, originalPrincipal: '9'.repeat(32) }); await assert.rejects(h.c.previewDraftRefresh(encoded));
  assert.equal(h.calls.length, 0); assert.equal(h.c.selection, null); assert.equal(h.c.pending, null);
});
test('saved original images remain local assertions; accepted effects always use verified current originals', async () => {
  const h = await setup([entry('x', 'old native')], [entry('x', 'current native')]);
  const wire = JSON.parse(h.c.exportDraft(draft([edit('x', image('old native'), image('local desired'))])));
  wire.edits[0].before.hex = hex(bytes('asserted saved original')); h.useCurrent();
  const preview = await h.c.previewDraftRefresh(JSON.stringify(wire));
  assert.deepEqual(find(preview, 'x').paths[0].before.bytes, bytes('asserted saved original'));
  assert.deepEqual(find(preview, 'x').paths[0].selected.bytes, bytes('current native'));
  const result = h.c.acceptDraftRefresh(preview.id, [choice('x', 'local')]);
  assert.deepEqual(result.edits, normalized([edit('x', image('current native'), image('local desired'))]));
  assert(h.calls.every(call => call.source === h.next));
});
