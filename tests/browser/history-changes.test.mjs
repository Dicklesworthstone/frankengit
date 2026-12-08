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
