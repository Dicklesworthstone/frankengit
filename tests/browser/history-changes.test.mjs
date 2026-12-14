import test from 'node:test';
import assert from 'node:assert/strict';
import { HistoryClient } from '../../crates/fgit-node/src/smart_http/server/browser/history.mjs';
import { bytes, commit, crypto, deferred, fixture, hash, hex, href, json, token } from './history-fixtures.mjs';

function client(f) {
  const c = new HistoryClient({ href, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
  c.connect(token); return c;
}

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm}: compare the verified commit, parent, and root under the original ref pin`, async () => {
    const f = fixture(algorithm, 'ff'), c = client(f);
    const page = await c.open(f.ref, algorithm);
    page.commits[0].parents.length = 0;
    const r = await c.commitChanges(f.tip.object_id, f.base.object_id);
    assert.equal(r.raw.parent_header_checked, true);
    assert.deepEqual(r.changes, [{ path_hex: 'ff', before: { object_id: f.oldBlob, kind: 'file' }, after: { object_id: f.blob, kind: 'file' } }]);
    const root = await c.commitChanges(f.base.object_id);
    assert.equal(root.raw.parent, null); assert.equal(root.changes[0].before, null);
    for (const call of f.calls.slice(1)) {
      assert.equal(call.endpoint, 'historical-tree');
      assert.equal(call.form.get('expected_head'), f.head);
      assert.equal(call.form.get('expected_ref_tip'), f.tip.object_id);
      assert.equal(call.options.credentials, 'omit');
    }
    await c.log({ limit: 1 });
    const offPage = await c.commitChanges(f.tip.object_id, f.base.object_id);
    assert.equal(offPage.raw.parent_header_checked, false);
    assert.deepEqual(offPage.changes, r.changes);
    const before = f.calls.length;
    await assert.rejects(c.commitChanges(f.base.object_id), /history page/);
    await assert.rejects(c.commitChanges(f.tip.object_id), /parent recorded/);
    assert.equal(f.calls.length, before);
  });
}

test('an expired changed-path result cannot select a patch for download', async t => {
  const f = fixture(), c = client(f), clone = structuredClone;
  await c.open(f.ref, f.algorithm);
  let now = 0, expired = false;
  t.mock.method(performance, 'now', () => now);
  t.mock.method(globalThis, 'structuredClone', value => {
    const output = clone(value);
    if (value?.raw?.type === 'browser_commit_changed_paths' && !expired) { now += 30_000; expired = true; }
    return output;
  });
  await assert.rejects(c.commitChanges(f.tip.object_id, f.base.object_id), { name: 'AbortError' });
  const count = f.calls.length;
  await assert.rejects(c.commitPatch(f.tip.object_id, f.base.object_id, f.path), /current commit and parent/);
  assert.equal(f.calls.length, count);
  assert.equal((await c.commitChanges(f.tip.object_id, f.base.object_id)).changes.length, 1);
});

function mergeFixture() {
  const f = fixture(), trees = new Map();
  const modes = { file: '100644', executable: '100755', directory: '40000', symlink: '120000', gitlink: '160000' };
  function tree(items) {
    const entries = items.map(([name, kind, object_id]) => ({ name_hex: hex(bytes(name)), kind, object_id }));
    const order = r => r.name_hex + (r.kind === 'directory' ? '2f' : '00');
    const raw = Buffer.concat(entries.toSorted((a, b) => order(a).localeCompare(order(b))).flatMap(r =>
      [bytes(modes[r.kind] + ' '), Buffer.from(r.name_hex, 'hex'), Buffer.from([0]), Buffer.from(r.object_id, 'hex')]));
    const id = hash('tree', raw); trees.set(id, entries.toSorted((a, b) => a.name_hex.localeCompare(b.name_hex))); return id;
  }
  const shared = tree([['untouched', 'file', f.blob]]);
  const nested = tree([['raw', 'symlink', f.oldBlob]]);
  const first = commit(tree([['shared', 'directory', shared]]), [], 'first', 'sha1');
  const second = commit(tree([['a', 'file', f.blob], ['dir', 'file', f.oldBlob], ['link', 'gitlink', first.object_id], ['shared', 'directory', shared]]), [], 'second', 'sha1');
  const merge = commit(tree([['a', 'executable', f.blob], ['dir', 'directory', nested], ['shared', 'directory', shared]]), [first.object_id, second.object_id], 'merge', 'sha1');
  const records = [merge, first, second];
  f.config.respond = ({ endpoint, form }) => {
    if (endpoint === 'log') return json({ ...f.log(form), commits: records, total_commits: 3, source_commit: merge.object_id });
    assert.equal(endpoint, 'historical-tree');
    const at = form.get('at_commit'), row = records.find(row => row.object_id === at), path = form.get('path_hex');
    if (path !== null) assert.equal(path, hex(bytes('dir')), 'identical subtrees and gitlinks stay unexpanded');
    const id = path === null ? row.tree : nested;
    const raw = f.historical(form, 'tree');
    return json({ ...raw, source_ref_tip: merge.object_id, source: { ...raw.source, object_id: id, root_tree: row.tree, entries: trees.get(id) } });
  };
  return { f, first, second, merge };
}
test('merge parents, mode and type changes, nested files and pruned unchanged directories', async () => {
  const { f, first, second, merge } = mergeFixture(), c = client(f); await c.open(f.ref, 'sha1');
  const r = await c.commitChanges(merge.object_id, second.object_id);
  assert.deepEqual(r.changes.map(row => [Buffer.from(row.path_hex, 'hex').toString(), row.before?.kind, row.after?.kind]),
    [['a', 'file', 'executable'], ['dir', 'file', 'directory'], ['dir/raw', undefined, 'symlink'], ['link', 'gitlink', undefined]]);
  const r1 = await c.commitChanges(merge.object_id, first.object_id);
  assert.equal(r1.changes.length, 3); assert.equal(r1.changes[0].before, null);
});
test('incomplete listings, substituted roots and stale snapshots reject the comparison', async () => {
  for (const corrupt of [
    r => { r.source.entries = []; },
    r => { r.source.root_tree = r.source.object_id = '7'.repeat(40); },
    r => { r.source.entries[0].kind = 'executable'; },
    r => { r.source.snapshot_token = 'alg:1:' + 'a'.repeat(64); },
  ]) {
    const f = fixture(), c = client(f); await c.open(f.ref, f.algorithm);
    f.config.mutate = (r, call) => { if (call.form.get('at_commit') === f.base.object_id) corrupt(r); };
    await assert.rejects(c.commitChanges(f.tip.object_id, f.base.object_id));
  }
});
test('disconnect discards a late commit comparison and its selected log page', async () => {
  const f = fixture(), c = client(f); await c.open(f.ref, f.algorithm);
  const response = deferred(), entered = deferred();
  f.config.respond = call => { entered.resolve(call); return response.promise; };
  const pending = c.commitChanges(f.tip.object_id, f.base.object_id);
  const call = await entered.promise; c.disconnect(); response.resolve(json(f.historical(call.form, 'tree')));
  await assert.rejects(pending); assert.equal(c.selection, null);
});

test('read every changed directory page and refuse an oversized change set', async () => {
  for (const count of [105, 513]) {
    const f = fixture(), entries = Array.from({ length: count }, (_, i) => ({
      name_hex: hex(bytes(String(i).padStart(4, '0'))), kind: 'file', object_id: f.blob,
    }));
    const rawTree = Buffer.concat(entries.flatMap(row => [bytes('100644 '), Buffer.from(row.name_hex, 'hex'), Buffer.from([0]), Buffer.from(row.object_id, 'hex')]));
    const root = commit(hash('tree', rawTree), [], 'root', 'sha1');
    f.config.respond = ({ endpoint, form }) => {
      if (endpoint === 'log') return json({ ...f.log(form), source_commit: root.object_id, total_commits: 1, commits: [root] });
      const raw = f.historical(form, 'tree'), after = form.get('after_hex'), start = after ? entries.findIndex(row => row.name_hex === after) + 1 : 0;
      const page = entries.slice(start, start + Number(form.get('limit')));
      return json({ ...raw, source_ref_tip: root.object_id, source: { ...raw.source, root_tree: root.tree, object_id: root.tree,
        entries: page, next_after_hex: start + page.length === count ? null : page.at(-1).name_hex } });
    };
    const c = client(f); await c.open(f.ref, 'sha1');
    if (count > 512) await assert.rejects(c.commitChanges(root.object_id), /changed-path budget/);
    else assert.deepEqual((await c.commitChanges(root.object_id)).changes.map(row => row.path_hex), entries.map(row => row.name_hex));
    assert.equal(f.calls.length, 1 + Math.ceil(count / 100));
  }
});

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm}: export the selected parent change and root addition as exact unified patches`, async () => {
    const f = fixture(algorithm, 'ff'), c = client(f);
    await c.open(f.ref, algorithm, { limit: 1 });
    const r = await c.commitChanges(f.tip.object_id, f.base.object_id);
    r.changes[0].after.object_id = f.oldBlob; r.raw.parent_tree = f.tip.tree;
    const patch = await c.commitPatch(f.tip.object_id, f.base.object_id, f.path);
    assert.equal(patch.raw.parent_header_checked, false);
    assert.equal(patch.raw.parent_tree, f.base.tree); assert.equal(patch.raw.root_tree, f.tip.tree);
    assert.equal(patch.raw.old_blob, f.oldBlob); assert.equal(patch.raw.new_blob, f.blob);
    assert.equal(patch.raw.hunks, 1); assert.equal(patch.raw.patch_bytes, patch.bytes.length);
    assert.match(Buffer.from(patch.bytes).toString(), /-one\r\n\+ONE\r\n two\n\\ No newline at end of file/);
    assert.deepEqual(f.calls.slice(-2).map(call => call.form.get('at_commit')), [f.base.object_id, f.tip.object_id]);
    for (const call of f.calls.slice(-2)) {
      assert.equal(call.endpoint, 'historical-blob'); assert.equal(call.form.get('path_hex'), 'ff');
      assert.equal(call.form.get('expected_head'), f.head); assert.equal(call.form.get('expected_ref_tip'), f.tip.object_id);
    }
    const previous = f.calls.length;
    await assert.rejects(c.commitPatch(f.base.object_id, f.tip.object_id, f.path), /current commit and parent/);
    await assert.rejects(c.commitPatch(f.tip.object_id, f.base.object_id, '6f'), /path in the current/);
    assert.equal(f.calls.length, previous);
    await c.log(); await assert.rejects(c.commitPatch(f.tip.object_id, f.base.object_id, f.path));
    await c.commitChanges(f.base.object_id);
    const added = await c.commitPatch(f.base.object_id, null, f.path);
    assert.equal(added.raw.old_blob, null); assert.equal(added.raw.new_blob, f.oldBlob);
    assert.match(Buffer.from(added.bytes).toString(), /new file mode 100644/);
    assert.equal(f.calls.at(-1).form.get('at_commit'), f.base.object_id);
  });
}

// Build the changed tree and wire bytes independently of the patch implementation.
function oneFileHistory(before, after) {
  const f = fixture(), modes = { file: '100644', executable: '100755', symlink: '120000' };
  function side(value, parents) {
    const object = value && hash('blob', value.bytes), entries = value ? [{ name_hex: f.path, kind: value.kind, object_id: object }] : [];
    const tree = hash('tree', value ? Buffer.concat([bytes(modes[value.kind] + ' '), Buffer.from(f.path, 'hex'),
      Buffer.from([0]), Buffer.from(object, 'hex')]) : Buffer.alloc(0));
    return { commit: commit(tree, parents, 'change', 'sha1'), value, entries, object };
  }
  const a = side(before, []), b = side(after, [a.commit.object_id]);
  f.config.respond = ({ endpoint, form }) => {
    if (endpoint === 'log') return json({ ...f.log(form), source_commit: b.commit.object_id, commits: [b.commit, a.commit] });
    const at = form.get('at_commit'), s = at === b.commit.object_id ? b : a;
    const raw = f.historical(form, endpoint.slice(11));
    raw.source_ref_tip = b.commit.object_id; raw.source.root_tree = s.commit.tree;
    if (endpoint === 'historical-tree') Object.assign(raw.source, { object_id: s.commit.tree, entries: s.entries });
    else {
      assert(s.value, 'must never fetch an absent side');
      const n = Math.min(Number(form.get('limit')), s.value.bytes.length);
      Object.assign(raw.source, { kind: s.value.kind, object_id: s.object, total_bytes: s.value.bytes.length,
        returned_bytes: n, content_hex: hex(s.value.bytes.subarray(0, n)), next_offset: n < s.value.bytes.length ? n : null });
    }
    return json(raw);
  };
  return { f, parent: a.commit.object_id, tip: b.commit.object_id };
}
test('diff distinguishes deletion, mode-only changes, unsupported types, binary data and text limits', async () => {
  const file = { kind: 'file', bytes: bytes('old\n') };
  for (const [before, after, expected] of [
    [file, null, 'deleted file mode 100644'],
    [file, { ...file, kind: 'executable' }, 'old mode 100644\nnew mode 100755'],
    [file, { kind: 'symlink', bytes: bytes('target') }, /regular or executable/],
    [file, { kind: 'file', bytes: Uint8Array.of(0) }, /NUL-free/],
    [file, { kind: 'file', bytes: Uint8Array.of(255) }, /not UTF-8/],
    [file, { kind: 'file', bytes: new Uint8Array(1024 * 1024 + 1) }, /at most 1 MiB/],
    [file, { kind: 'file', bytes: bytes('new\n'.repeat(300)) }, /source_patch_diff_distance_limit/],
  ]) {
    const { f, tip, parent } = oneFileHistory(before, after), c = client(f); await c.open(f.ref, f.algorithm);
    await c.commitChanges(tip, parent);
    const beforeRead = f.calls.length, patch = c.commitPatch(tip, parent, f.path);
    if (typeof expected === 'string') {
      const result = await patch; assert.ok(Buffer.from(result.bytes).toString().includes(expected));
      if (after === null) { assert.equal(result.raw.new_blob, null); assert.equal(f.calls.length - beforeRead, 1); }
      else { assert.equal(result.raw.hunks, 0); assert.equal(result.raw.new_mode, 0o100755); }
    } else {
      await assert.rejects(patch, expected);
      if (after.kind === 'symlink') assert.equal(f.calls.length, beforeRead);
    }
  }
});
test('historical patch rejects substituted blobs, modes, roots and bytes on either side', async () => {
  const f = fixture(), c = client(f); await c.open(f.ref, f.algorithm); await c.commitChanges(f.tip.object_id, f.base.object_id);
  for (const commit of [f.tip, f.base]) for (const alter of [
    source => { source.kind = 'executable'; },
    source => { source.root_tree = f.blob; },
    source => { source.content_hex = '77' + source.content_hex.slice(2); },
    source => { source.content_hex = hex(bytes('12345678')); source.object_id = hash('blob', bytes('12345678')); },
  ]) {
    f.config.mutate = (r, { form }) => { if (form.get('at_commit') === commit.object_id) alter(r.source); };
    await assert.rejects(c.commitPatch(f.tip.object_id, f.base.object_id, f.path), /historical|checked changed-path/i);
  }
});
test('cancelling an in-flight historical patch stops before the after side', async () => {
  const f = fixture(), c = client(f); await c.open(f.ref, f.algorithm); await c.commitChanges(f.tip.object_id, f.base.object_id);
  const first = deferred(), reply = deferred(), calls = f.calls.length;
  f.config.respond = call => { first.resolve(call); return reply.promise; };
  const p = c.commitPatch(f.tip.object_id, f.base.object_id, f.path), request = await first.promise;
  c.disconnect(); reply.resolve(json(f.historical(request.form, 'blob')));
  await assert.rejects(p); assert.equal(f.calls.length, calls + 1);
  await assert.rejects(c.commitPatch(f.tip.object_id, f.base.object_id, f.path));
});
