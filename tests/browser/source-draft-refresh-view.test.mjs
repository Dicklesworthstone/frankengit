// Actual source client/controller exercised through DOM and HTTP doubles with
// independently hashed native objects. No browser engine or Rust node runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { DRAFT_LIMIT } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit.mjs';
import { fixture, entry, upload, bytes, hex, pathHex } from './source-import-fixtures.mjs';
import { fixture as publicationFixture, metadata, actor } from './source-edit-fixtures.mjs';
import { setup, current, queued, chooseDraft, descendants, writes } from './source-draft-view-fixtures.mjs';

function movingSource(before, after, algorithm = 'sha1') {
  const initial = fixture(before, algorithm), latest = fixture(after, algorithm), calls = [];
  Object.assign(latest.common, { source_head: 'head-current', snapshot_token: `alg:2:${'5'.repeat(64)}`, source_rcr: 'rcr-current' });
  let selected = initial;
  return { algorithm, initial, latest, calls,
    move() { selected = latest; },
    async fetchImpl(url, options) {
      calls.push({ endpoint: new URL(url).pathname.split('/api/v1/')[1], options });
      return selected.fetchImpl(url, options);
    } };
}
const selects = s => descendants(s.el('refresh-preview'), 'select');
async function choose(s, choice = 'local', index = 0) { const control = selects(s)[index]; assert(control); control.value = choice; await control.fire('change'); }
async function preview(s, saved = false) { await s.el(saved ? 'preview-saved-refresh' : 'preview-draft-refresh').fire(); }
async function conflict({ algorithm = 'sha1', binary = false } = {}) {
  const old = binary ? Uint8Array.of(0, 1, 255) : 'old\n', selected = binary ? Uint8Array.of(0, 2, 254) : 'upstream\n';
  const local = binary ? Uint8Array.of(0, 3, 253) : 'draft\n';
  const source = movingSource([entry('file.txt', old)], [entry('file.txt', selected, 0o100755)], algorithm);
  const s = await setup({ algorithm, source }); await queued(s, { content: local }); source.move(); await preview(s);
  assert.equal(selects(s).length, 1, s.el('status').textContent); return { ...s, source, local, selected };
}

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm}: current draft refresh preserves queued bytes and adopts the reviewed tip only on explicit action`, async () => {
    const source = movingSource([entry()], [entry(), entry('upstream', 'new independent file\n')], algorithm);
    const s = await setup({ algorithm, source }); await queued(s, { content: 'my draft\r\n', mode: 0o100755 });
    const oldQueue = s.app.queued, oldSelection = s.client.selection; source.move(); await preview(s);
    assert.deepEqual(s.app.queued, oldQueue); assert.deepEqual(s.client.selection, oldSelection);
    assert.match(s.el('refresh-preview').textContent, /Saved original images.*Current file bytes/s);
    assert(s.el('refresh-preview').textContent.includes(source.initial.commit)); assert(s.el('refresh-preview').textContent.includes(source.latest.commit));
    assert(s.el('refresh-preview').textContent.includes('100755')); assert.equal(selects(s).length, 0);
    assert(s.el('prepare-edits').disabled); assert(s.el('stage').disabled); assert(!s.el('adopt-draft-refresh').disabled);
    assert.equal(writes(s).length, 0); await s.el('adopt-draft-refresh').fire();
    assert.equal(s.client.selection.fields.expected_commit, source.latest.commit); assert.equal(s.client.selection.tree, source.latest.tree);
    assert.deepEqual(s.app.queued, oldQueue); assert.equal(s.client.pending, null); assert.equal(s.client.candidate, null);
    assert.equal(s.el('refresh-preview').textContent, ''); assert(!s.el('prepare-edits').disabled); assert(s.el('stage').disabled);
    assert.equal(writes(s).length, 0); assert.match(s.el('status').textContent, /prepare and inspect a fresh native candidate/);
  });
  test(`${algorithm}: opt-in line merge carries both nonoverlapping CRLF changes without adding a final newline`, async () => {
    const source = movingSource([entry('file.txt', 'a\r\nb\r\nc')], [entry('file.txt', 'a\r\nb\r\nC')], algorithm);
    const s = await setup({ algorithm, source }); await queued(s, { content: 'A\r\nb\r\nc' }); source.move();
    await preview(s); assert.equal(selects(s).length, 1, 'content changes on both sides require a choice by default');
    s.el('refresh-merge-text').checked = true; await s.el('refresh-merge-text').fire('change');
    assert.equal(s.el('refresh-preview').textContent, ''); await preview(s); assert.equal(selects(s).length, 0, s.el('status').textContent);
    assert.match(s.el('refresh-preview').textContent, /merged/); assert.match(s.el('refresh-preview').textContent, /Bounded text merge details/);
    await s.el('adopt-draft-refresh').fire(); assert.deepEqual(s.app.queued[0].after.bytes, bytes('A\r\nb\r\nC'));
    assert.deepEqual(s.app.queued[0].before.bytes, bytes('a\r\nb\r\nC')); assert.equal(writes(s).length, 0);
  });
  test(`${algorithm}: binary conflict shows exact alternatives and requires a choice before adopting`, async () => {
    const s = await conflict({ algorithm, binary: true }), old = s.app.queued, selected = s.client.selection;
    assert.match(s.el('refresh-preview').textContent, /00 01 ff/); assert.match(s.el('refresh-preview').textContent, /00 02 fe/);
    assert.match(s.el('refresh-preview').textContent, /00 03 fd/); assert.match(s.el('refresh-preview').textContent, /100755/);
    assert(s.el('adopt-draft-refresh').disabled); await s.el('adopt-draft-refresh').fire('click', true);
    assert.deepEqual(s.app.queued, old); assert.deepEqual(s.client.selection, selected); assert.match(s.el('status').textContent, /every conflict/);
    await choose(s, 'selected'); await s.el('adopt-draft-refresh').fire();
    assert.equal(s.app.queued.length, 0); assert.equal(s.client.selection.fields.expected_commit, s.source.latest.commit); assert.equal(writes(s).length, 0);
  });
}

test('a raw-byte rename conflict resolves both endpoints as one unit and retains paired removal', async () => {
  const raw = '6f6c642fff', destination = '6e65772ffe';
  const source = movingSource([{ path_hex: raw, bytes: bytes('old'), mode: 0o100644 }], [{ path_hex: raw, bytes: bytes('upstream'), mode: 0o100755 }]);
  const s = await setup({ source }); await queued(s, { path: raw, kind: 'rename', destination, content: Uint8Array.of(0, 255) });
  source.move(); await preview(s); assert.equal(selects(s).length, 1, s.el('status').textContent);
  assert.match(s.el('refresh-preview').textContent, /complete move/); assert(s.el('refresh-preview').textContent.includes(raw)); assert(s.el('refresh-preview').textContent.includes(destination));
  assert(!selects(s)[0].children.some(option => ['text', 'upload'].includes(option.value)));
  await choose(s, 'upload'); assert(s.el('adopt-draft-refresh').disabled);
  await choose(s); await s.el('adopt-draft-refresh').fire(); assert.equal(s.app.queued.length, 2);
  assert.deepEqual(s.app.queued.find(e => e.path_hex === raw).before.bytes, bytes('upstream'));
  assert.deepEqual(s.app.queued.find(e => e.path_hex === destination).after.bytes, Uint8Array.of(0, 255));
  assert.equal(s.el('edits').children.length, 1); assert.match(s.el('edits').textContent, /Rename/);
  await s.el('edits').children[0].children.at(-1).fire(); assert.equal(s.app.queued.length, 0);
});
test('text conflict edits require review of the chosen mode and line endings before adoption', async () => {
  const s = await conflict(), original = s.app.queued, panel = s.el('refresh-preview');
  await choose(s, 'text');
  const [, mode, endings] = selects(s), [input] = descendants(panel, 'textarea'), [review] = descendants(panel, 'button');
  assert.equal(input.value, 'draft\n'); assert(s.el('adopt-draft-refresh').disabled);
  await review.fire(); assert.match(s.el('status').textContent, /Choose the resolved file mode/);
  mode.value = '100755'; await mode.fire('change'); await review.fire(); assert(s.el('adopt-draft-refresh').disabled);
  endings.value = 'crlf'; await endings.fire('change');
  input.value = 'local and upstream\nlast'; await input.fire('input'); await review.fire();
  assert.match(panel.textContent, /Reviewed file result: 24 bytes; mode 100755/);
  assert(!s.el('adopt-draft-refresh').disabled); assert.deepEqual(s.app.queued, original);
  input.value += '!'; await input.fire('input'); assert(s.el('adopt-draft-refresh').disabled);
  assert(!panel.textContent.includes('Reviewed file result')); await review.fire(); await s.el('adopt-draft-refresh').fire();
  assert.deepEqual(s.app.queued[0].before.bytes, bytes('upstream\n'));
  assert.deepEqual(s.app.queued[0].after, { bytes: bytes('local and upstream\r\nlast!'), mode: 0o100755 });
  assert.equal(s.client.selection.fields.expected_commit, s.source.latest.commit); assert.equal(writes(s).length, 0);
});
test('uploaded conflict results support binary and empty files and invalidate on reselection', async () => {
  const s = await conflict({ algorithm: 'sha256', binary: true }), panel = s.el('refresh-preview');
  await choose(s, 'upload');
  const [, mode] = selects(s), [input] = descendants(panel, 'input'), [review] = descendants(panel, 'button');
  mode.value = '100644'; await mode.fire('change');
  const binary = Uint8Array.of(255, 0, 13, 128), file = upload('manual.bin', binary);
  input.files = [file]; await input.fire('change'); await review.fire(); assert.equal(file.reads, 1);
  assert.match(panel.textContent, /ff 00 0d 80/); assert(!s.el('adopt-draft-refresh').disabled);
  let reads = 0; input.files = [{ size: 256 * 1024 + 1, arrayBuffer() { reads++; } }];
  await input.fire('change'); assert(s.el('adopt-draft-refresh').disabled);
  await review.fire(); assert.equal(reads, 0); assert(s.el('adopt-draft-refresh').disabled); assert(!panel.textContent.includes('Reviewed file result'));
  input.files = [upload('empty', '')]; await input.fire('change'); await review.fire();
  assert.match(panel.textContent, /Reviewed file result: 0 bytes; mode 100644/);
  await s.el('adopt-draft-refresh').fire();
  assert.deepEqual(s.app.queued[0].after, { bytes: new Uint8Array(), mode: 0o100644 });
  assert.equal(writes(s).length, 0);
});
test('a cancelled file review drains its read and preserves the preview for another choice', async () => {
  const s = await conflict(), old = s.app.queued, base = s.client.selection, panel = s.el('refresh-preview');
  await choose(s, 'upload'); const [, mode] = selects(s), [input] = descendants(panel, 'input'), [review] = descendants(panel, 'button');
  mode.value = '100644'; await mode.fire('change');
  let release; input.files = [{ size: 1, arrayBuffer: () => new Promise(resolve => { release = resolve; }) }];
  await input.fire('change'); const work = review.fire(); assert(release);
  assert.equal(s.el('discard-draft-refresh').textContent, 'Cancel resolution read'); await s.el('discard-draft-refresh').fire();
  assert(s.el('preview-draft-refresh').disabled); release(Uint8Array.of(255).buffer); await work;
  assert.match(s.el('status').textContent, /Resolution read cancelled/); assert(!panel.textContent.includes('Reviewed file result'));
  assert.deepEqual(s.app.queued, old); assert.deepEqual(s.client.selection, base); assert(s.el('adopt-draft-refresh').disabled);
  await choose(s, 'local'); await s.el('adopt-draft-refresh').fire();
  assert.equal(s.client.selection.fields.expected_commit, s.source.latest.commit); assert.equal(writes(s).length, 0);
});

test('keeping a rename whose destination now exists creates explicit effects instead of a false absent-destination move', async () => {
  const source = movingSource([entry('old', 'original')], [entry('old', 'upstream'), entry('new', 'occupied')]);
  const s = await setup({ source }); await queued(s, { path: pathHex('old'), kind: 'rename', destination: pathHex('new') });
  source.move(); await preview(s); await choose(s); await s.el('adopt-draft-refresh').fire();
  assert.equal(s.app.queued.length, 2); assert.equal(s.el('edits').children.length, 2); assert(!s.el('edits').textContent.includes('Rename'));
  assert.deepEqual(s.app.queued.find(e => e.path_hex === pathHex('new')).before.bytes, bytes('occupied'));
});

test('an archived draft can be reviewed after restart and branch movement without silently importing its old base', async () => {
  const source = movingSource([entry()], [entry(), entry('new-upstream', 'keep')]);
  const first = await setup({ source }); await queued(first, { content: 'saved bytes' });
  first.el('timestamp').value = 'still undecided'; first.el('message').value = '<script>local draft</script>'; await first.el('save-draft').fire();
  await first.el('disconnect').fire(); source.move();
  const s = await setup({ source, select: false }); chooseDraft(s, first.saved[0]);
  await s.el('restore-draft').fire(); assert.equal(s.client.selection, null); assert.equal(s.app.queued.length, 0);
  await preview(s, true); assert(!s.el('adopt-draft-refresh').disabled, s.el('status').textContent);
  assert.equal(s.client.selection, null); assert.equal(s.app.queued.length, 0); await s.el('adopt-draft-refresh').fire();
  assert.equal(s.client.selection.fields.expected_commit, source.latest.commit); assert.deepEqual(s.app.queued[0].after.bytes, bytes('saved bytes'));
  assert.equal(s.el('timestamp').value, 'still undecided'); assert.equal(s.el('message').value, '<script>local draft</script>'); assert.equal(writes(s).length, 0);
});

test('saved-draft preview keeps active typed work and requires explicit consent before replacing it', async () => {
  const source = movingSource([entry()], [entry(), entry('upstream', 'new')]);
  const s = await setup({ source }); await queued(s, { content: 'saved' }); await s.el('save-draft').fire();
  await current(s, { path: pathHex('local-new'), kind: 'create', content: 'not queued' }); s.el('message').value = 'active metadata';
  const original = s.app.queued; chooseDraft(s, s.saved[0]); source.move(); await preview(s, true);
  assert.equal(s.el('file-hex').value, hex(bytes('not queued'))); assert.deepEqual(s.app.queued, original);
  await s.el('adopt-draft-refresh').fire(); assert.equal(s.confirmation.messages.length, 1); assert.deepEqual(s.app.queued, original);
  assert.equal(s.el('file-hex').value, hex(bytes('not queued'))); assert.equal(s.el('message').value, 'active metadata');
  s.confirmation.allow = true; await s.el('adopt-draft-refresh').fire(); assert.equal(s.el('file-hex').value, ''); assert.equal(s.el('message').value, '');
  assert.deepEqual(s.app.queued[0].after.bytes, bytes('saved'));
});

for (const changed of ['metadata', 'file bytes', 'queue', 'branch', 'merge option', 'saved file', 'LFS selection']) test(`${changed} changes invalidate a ready refresh and its retained conflict controls`, async () => {
  const s = await conflict(), stale = selects(s)[0], old = s.client.selection;
  if (changed === 'metadata') { s.el('message').value = 'new metadata'; await s.el('message').fire('input'); }
  if (changed === 'file bytes') { s.el('file-hex').value = '00'; await s.el('file-hex').fire('input'); }
  if (changed === 'queue') await s.el('edits').children[0].children.at(-1).fire();
  if (changed === 'branch') { s.el('branch').value = 'refs/heads/another'; await s.el('branch').fire('input'); }
  if (changed === 'merge option') { s.el('refresh-merge-text').checked = true; await s.el('refresh-merge-text').fire('change'); }
  if (changed === 'saved file') { chooseDraft(s, '{}'); await s.el('draft-file').fire('change'); }
  if (changed === 'LFS selection') { s.el('lfs-file').files = [upload('payload', 'bytes')]; await s.el('lfs-file').fire('change'); }
  assert.equal(s.el('refresh-preview').textContent, ''); assert(s.el('adopt-draft-refresh').disabled);
  stale.value = 'local'; await stale.fire('change', true); await s.el('adopt-draft-refresh').fire('click', true);
  assert.deepEqual(s.client.selection, old); assert.equal(writes(s).length, 0);
});

test('an older preview selector cannot satisfy a replacement preview conflict', async () => {
  const s = await conflict(), stale = selects(s)[0]; await preview(s); assert.equal(selects(s).length, 1);
  stale.value = 'local'; await stale.fire('change'); assert(s.el('adopt-draft-refresh').disabled);
  await choose(s); assert(!s.el('adopt-draft-refresh').disabled); await s.el('discard-draft-refresh').fire();
  assert.equal(s.el('refresh-preview').textContent, ''); assert.deepEqual(s.app.queued[0].after.bytes, bytes('draft\n'));
});

test('preview never silently omits an unqueued file action or selected patch', async () => {
  const s = await setup(); await current(s, { content: 'unqueued' }); const calls = s.f.calls.length;
  await preview(s); assert.equal(s.f.calls.length, calls); assert.match(s.el('status').textContent, /Queue this file first/);
  await s.el('queue-file').fire(); s.el('patch').files = [upload('changes.patch', 'patch')]; await preview(s);
  assert.equal(s.f.calls.length, calls); assert.match(s.el('status').textContent, /Import or clear selected files/);
});

test('cancel refresh during native reads retains original queue and base and drains before another operation', async () => {
  const source = movingSource([entry()], [entry(), entry('upstream', 'new')]); const s = await setup({ source });
  await queued(s, { content: 'retained' }); const before = s.app.queued, base = s.client.selection; source.move(); let release, enter;
  const entered = new Promise(resolve => { enter = resolve; }); source.latest.config.wait = () => new Promise(resolve => { release = resolve; enter(); });
  const work = s.el('preview-draft-refresh').fire(); await entered;
  assert.equal(s.el('discard-draft-refresh').textContent, 'Cancel refresh read'); assert(!s.el('discard-draft-refresh').disabled);
  await s.el('discard-draft-refresh').fire(); assert(s.el('preview-draft-refresh').disabled, 'active read must drain before another operation');
  assert.deepEqual(s.app.queued, before); source.latest.config.wait = null; release(); await work;
  assert.deepEqual(s.app.queued, before); assert.deepEqual(s.client.selection, base); assert.equal(s.el('refresh-preview').textContent, '');
  assert(!s.el('preview-draft-refresh').disabled); assert.match(s.el('status').textContent, /Refresh cancelled/);
});

test('cancel saved-file read keeps active draft and prevents network reads after late local completion', async () => {
  const s = await setup(); await queued(s, { content: 'keep' }); await s.el('save-draft').fire(); const data = bytes(s.saved[0]);
  const before = s.app.queued, base = s.client.selection, calls = s.f.calls.length; let release;
  chooseDraft(s, { size: data.length, arrayBuffer: () => new Promise(resolve => { release = resolve; }) });
  const work = s.el('preview-saved-refresh').fire(); while (!release) await new Promise(resolve => setImmediate(resolve));
  await s.el('discard-draft-refresh').fire(); assert(s.el('preview-saved-refresh').disabled); assert.deepEqual(s.app.queued, before);
  release(data.buffer); await work; assert.equal(s.f.calls.length, calls); assert.deepEqual(s.app.queued, before); assert.deepEqual(s.client.selection, base);
  assert.equal(s.el('refresh-preview').textContent, ''); assert(!s.el('preview-saved-refresh').disabled); assert.match(s.el('status').textContent, /Refresh cancelled/);
});

test('saved refresh bounds local bytes before allocation and failed native reads keep existing work', async () => {
  const s = await setup(); await queued(s, { content: 'keep' }); const old = s.app.queued, base = s.client.selection; let reads = 0;
  chooseDraft(s, { size: DRAFT_LIMIT + 1, async arrayBuffer() { reads++; throw new Error('oversized read'); } });
  await preview(s, true); assert.equal(reads, 0); assert.deepEqual(s.app.queued, old);
  s.f.config.status = 403; await preview(s); assert.deepEqual(s.app.queued, old); assert.deepEqual(s.client.selection, base);
  assert.equal(s.el('refresh-preview').textContent, ''); assert.equal(s.client.pending, null);
});

test('outstanding publication and recovery-only connections cannot preview, adopt or discard draft refreshes', async () => {
  const source = await publicationFixture(), s = await setup({ source }); await queued(s, { content: 'after', mode: 0o100755 });
  for (const [id, value] of Object.entries(metadata)) s.el(id).value = String(value);
  await s.el('prepare-edits').fire(); await s.el('stage').fire(); assert(s.client.pending, s.el('status').textContent);
  const key = s.client.pending.key, calls = s.f.calls.length; let reads = 0;
  chooseDraft(s, { size: 2, async arrayBuffer() { reads++; return bytes('{}').buffer; } });
  for (const id of ['preview-draft-refresh','preview-saved-refresh','adopt-draft-refresh','discard-draft-refresh']) {
    assert(s.el(id).disabled); await s.el(id).fire('click', true);
  }
  assert.equal(reads, 0); assert.equal(s.f.calls.length, calls); assert.equal(s.client.pending.key, key);
  await s.el('disconnect').fire(); s.el('recovery-only').checked = true; s.el('original-principal').value = actor;
  s.el('token').value = '8'.repeat(64); await s.el('connect').fire(); assert(s.client.recoveryOnly);
  for (const id of ['preview-draft-refresh','preview-saved-refresh','adopt-draft-refresh','discard-draft-refresh']) {
    assert(s.el(id).disabled); await s.el(id).fire('click', true);
  }
  assert.equal(reads, 0); assert.equal(s.f.calls.length, calls); assert.equal(s.client.pending.key, key);
});
