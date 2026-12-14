// Native-shaped peers exercise the shipped client and byte validators. They do
// not independently establish native ancestry, path membership or deployment.
import test from 'node:test';
import assert from 'node:assert/strict';
import { HistoryClient } from '../../crates/fgit-node/src/smart_http/server/browser/history.mjs';
import { HISTORY_LIMITS } from '../../crates/fgit-node/src/smart_http/server/browser/history-data.mjs';
import { fixture, token, crypto, href, bytes, hex, hash, commit, json, deferred } from './history-fixtures.mjs';

const client = f => new HistoryClient({ href, fetchImpl: f.fetchImpl, cryptoImpl: crypto });
const query = (f, extra = {}) => ({ first_parent: true, path_hex: f.path, limit: 1, ...extra });
async function opened(f, options = query(f), reference = f.ref) {
  const c = client(f); c.connect(token);
  const first = await c.open(reference, f.algorithm, options);
  return { c, first };
}
function sparse(algorithm = 'sha1', path = '66696c65') {
  const f = fixture(algorithm, path);
  const middle = commit(f.base.tree, [f.base.object_id], 'no path change', algorithm);
  const change = commit(f.tip.tree, [middle.object_id], 'path change', algorithm);
  const tip = commit(f.tip.tree, [change.object_id], 'metadata after path change', algorithm);
  f.records.splice(0, f.records.length, tip, change, middle, f.base);
  f.common.source_commit = tip.object_id;
  return { f, tip, change, middle };
}

for (const algorithm of ['sha1', 'sha256']) {
  test(algorithm + ': a path page matching every scanned position must follow the first parent', async () => {
    const f = fixture(algorithm), side = commit(f.base.tree, [], 'side\n', algorithm);
    const merge = commit(f.tip.tree, [f.base.object_id, side.object_id], 'merge\n', algorithm);
    f.records[0] = merge; f.common.source_commit = merge.object_id;
    const options = query(f, { limit: 2 });
    const { first } = await opened(f, options);
    assert.equal(first.scannedCommits, 2); assert.equal(first.commits.length, 2);
    assert.equal(first.commits[1].id, f.base.object_id);
    f.config.mutate = page => { page.commits[1] = side; };
    await assert.rejects(opened(f, options), /first-parent/i);
    f.config.mutate = page => { page.visited_parent_edges++; };
    await assert.rejects(opened(f, options), /first-parent/i);
    f.config.mutate = page => { page.metadata_bytes++; };
    await assert.rejects(opened(f, options), /first-parent/i);
  });
  test(`${algorithm}: recent path opens directly without a full-DAG request and returns sparse matches below the tip`, async () => {
    const { f, tip, change } = sparse(algorithm, '6469722fff');
    f.config.respond = call => call.form.get('first_parent') === 'true' && call.form.get('path_hex') === f.path ? json(f.log(call.form)) : json({}, 413);
    const { c, first } = await opened(f);
    assert.equal(f.calls.length, 1);
    assert.equal(f.calls[0].form.get('path_hex'), f.path);
    assert.equal(f.calls[0].form.get('first_parent'), 'true');
    assert.equal(f.calls[0].form.has('after'), false);
    assert.equal(first.selection.tip, tip.object_id);
    assert.deepEqual(first.commits.map(row => row.id), [change.object_id]);
    assert.equal(first.scannedCommits, 2); assert.equal(first.visitedCommits, 3);
    assert.equal(first.rootReached, false); assert.equal(first.path_hex, f.path);
    assert.equal(first.nextCursor, `fgfpp1/${f.head}/${hex(bytes(f.ref))}/${algorithm}/${tip.object_id}/${f.path}/2`);
    assert.equal(Object.hasOwn(first, 'total'), false);
    const next = await c.log(query(f, { cursor: first.nextCursor }));
    assert.equal(f.calls.length, 2);
    assert.equal(f.calls[1].form.get('expected_head'), f.head);
    assert.equal(f.calls[1].form.get('expected_commit'), tip.object_id);
    assert.deepEqual(next.commits.map(row => row.id), [f.base.object_id]);
    assert.equal(next.after, 2); assert.equal(next.scannedCommits, 2); assert.equal(next.visitedCommits, 4);
    assert.equal(next.rootReached, true); assert.equal(next.nextCursor, null);
    const all = await c.log(query(f, { limit: 20 }));
    assert.deepEqual(all.commits.map(row => row.id), [change.object_id, f.base.object_id]);
    assert.notEqual(all.commits[0].parents[0], all.commits[1].id, 'filtered rows are not an adjacent commit chain');
  });

  test(`${algorithm}: a never-present path and an unmatched root after a full page have valid empty terminal results`, async () => {
    const f = fixture(algorithm), root = commit(hash('tree', bytes(''), algorithm), [], 'root before file', algorithm);
    const addition = commit(f.tip.tree, [root.object_id], 'add path', algorithm);
    f.records.splice(0, f.records.length, addition, root);
    f.common.source_commit = addition.object_id;
    f.config.pathMatches = new Set([addition.object_id]);
    const { c, first } = await opened(f);
    assert.equal(first.rootReached, false, 'loading the root for comparison does not evaluate it');
    assert.equal(first.visitedCommits, 2); assert.equal(first.scannedCommits, 1);
    const last = await c.log(query(f, { cursor: first.nextCursor }));
    assert.deepEqual(last.commits, []); assert.equal(last.rootReached, true);
    assert.equal(last.after, 1); assert.equal(last.scannedCommits, 1); assert.equal(last.visitedCommits, 2);
    assert.equal(last.nextCursor, null);
    const absent = await c.log(query(f, { path_hex: hex(bytes('never-present')), limit: 20 }));
    assert.deepEqual(absent.commits, []); assert.equal(absent.rootReached, true); assert.equal(absent.nextCursor, null);
    assert.equal(absent.scannedCommits, 2);
  });

  test(`${algorithm}: raw reference and maximum raw path survive canonical continuation`, async () => {
    const f = fixture(algorithm, 'ff'.repeat(4096)), rawRef = hex(bytes('refs/heads/')) + 'ff';
    f.common.ref_hex = rawRef;
    const { c, first } = await opened(f, query(f), 'hex:' + rawRef);
    assert.ok(first.nextCursor.length > 8192 && first.nextCursor.length <= HISTORY_LIMITS.pathCursorBytes);
    assert.equal(f.calls[0].form.get('ref_hex'), rawRef); assert.equal(f.calls[0].form.has('ref'), false);
    const next = await c.log(query(f, { cursor: first.nextCursor }));
    assert.equal(next.path_hex, f.path); assert.equal(next.rootReached, true);
    assert.equal(f.calls[1].form.get('path_hex'), f.path); assert.equal(f.calls[1].form.get('ref_hex'), rawRef);
  });
}

test('path cursor bindings, canonical spelling and profile conflicts refuse before sending a request', async () => {
  const { f } = sparse(), { c, first } = await opened(f), cursor = first.nextCursor, before = f.calls.length;
  for (const options of [
    { ...query(f), after: 0 }, { ...query(f), message_contains_hex: '61' },
    { ...query(f), path_hex: null }, { ...query(f), path_hex: '2e2e2f61' },
    { ...query(f), path_hex: '6F' }, { ...query(f), path_hex: 'ff'.repeat(4097) },
    { ...query(f), path_hex: hex(bytes('other')), cursor }, { first_parent: true, cursor },
    { path_hex: f.path, cursor }, { ...query(f), first_parent: false },
    { ...query(f), limit: 0 }, { ...query(f), limit: 101 },
    ...[
      '', cursor + '/extra', cursor.replace('fgfpp1/', 'fgfpp2/'), cursor.replace('alg:1:', 'alg:01:'),
      cursor.replace(f.head, `alg:1:${'a'.repeat(64)}`), cursor.replace(hex(bytes(f.ref)), hex(bytes('refs/heads/other'))),
      cursor.replace('/sha1/', '/sha256/'), cursor.replace(f.common.source_commit, f.base.object_id),
      cursor.replace(`/${f.path}/`, '/6f74686572/'), cursor.replace(/\/2$/, '/02'),
      cursor.replace(/\/2$/, '/0'), cursor.replace(/\/2$/, '/4097'),
      `fgfp1/${f.head}/${hex(bytes(f.ref))}/${f.algorithm}/${f.common.source_commit}/2`,
      'x'.repeat(HISTORY_LIMITS.pathCursorBytes + 1),
    ].map(value => query(f, { cursor: value })),
  ]) await assert.rejects(c.log(options));
  assert.equal(f.calls.length, before);
  await assert.rejects(c.open(f.ref, f.algorithm, query(f, { cursor })));
  assert.equal(f.calls.length, before); assert.equal(c.selection, null);
});

test('profile, filter, counters, body and native summary tampering cannot become successful path pages', async () => {
  const changes = [
    r => r.type = 'source_first_parent_log', r => r.profile = 'first-parent-prefix-v1', r => r.ordering = 'date',
    r => r.path_selection = 'changed-against-any-parent-v1', r => r.path_hex = '61',
    r => r.history_simplified = true, r => r.renames_followed = true, r => r.author_identity_verified = true,
    r => r.page_complete = false, r => r.root_reached = 'false', r => r.root_reached = true,
    r => r.scanned_commits--, r => r.scanned_commits = 0, r => r.scanned_commits = 4096,
    r => r.visited_commits--, r => r.visited_parent_edges = 0, r => r.visited_parent_edges = 16385,
    r => r.metadata_bytes = 0, r => r.metadata_bytes = 4194305, r => r.metadata_bytes = r.commits[0].body_hex.length / 2 - 1,
    r => r.tree_entries = -1, r => r.tree_entries = 100001, r => r.cached_bytes = 0, r => r.cached_bytes = 33554433,
    r => r.total_commits = 2, r => r.total_commits_scope = 'all', r => r.next_after = null,
    r => r.message_contains_hex = '61', r => r.next_cursor = null, r => r.next_cursor += '/extra',
    r => r.next_cursor = r.next_cursor.replace(/\/2$/, '/1'), r => r.commits = [],
    r => r.commits.push(r.commits[0]), r => r.commits[0].body_hex += '00',
    r => r.commits[0].parents = [], r => r.commits[0].tree = 'a'.repeat(40),
    r => r.after++, r => r.limit++, r => r.published = true,
  ];
  for (const change of changes) {
    const { f } = sparse(); f.config.mutate = change;
    const c = client(f); c.connect(token);
    await assert.rejects(c.open(f.ref, f.algorithm, query(f)));
    assert.equal(c.selection, null);
  }
  const { f } = sparse(), { c } = await opened(f);
  f.config.mutate = r => r.commits.reverse();
  await assert.rejects(c.log(query(f, { limit: 20 })), /record order or root/);
});

test('all-matching fresh path pages still bind the first returned commit to the selected tip', async () => {
  const f = fixture(); f.common.source_commit = 'a'.repeat(40);
  const c = client(f); c.connect(token);
  await assert.rejects(c.open(f.ref, f.algorithm, query(f, { limit: 20 })), /tip changed/);
  assert.equal(c.selection, null);
});

test('snapshot movement, quota refusal and revoked credentials do not retry or turn errors into empty pages', async () => {
  for (const status of [401, 403, 404, 409, 413, 429, 503]) {
    const { f } = sparse(), { c, first } = await opened(f);
    f.config.respond = () => json({}, status);
    await assert.rejects(c.log(query(f, { cursor: first.nextCursor })));
    assert.equal(f.calls.length, 2); assert.equal(c.connected, status !== 401);
  }
  for (const change of [r => r.repository_incarnation = '9'.repeat(32), r => r.snapshot_token = `alg:1:${'a'.repeat(64)}`,
    r => r.ref_hex = hex(bytes('refs/heads/other')), r => r.source_commit = 'a'.repeat(40)]) {
    const { f } = sparse(), { c, first } = await opened(f); f.config.mutate = change;
    await assert.rejects(c.log(query(f, { cursor: first.nextCursor })));
    assert.equal(c.selection.head, f.head); assert.equal(c.selection.tip, f.common.source_commit);
  }
});

test('cancellation during transport or native hash verification cannot expose a stale successful page', async () => {
  const { f } = sparse(), { c, first } = await opened(f), delayed = deferred();
  f.config.respond = () => delayed.promise;
  const pending = c.log(query(f, { cursor: first.nextCursor })), rejected = assert.rejects(pending);
  c.cancel();
  delayed.resolve(json(f.log(new URLSearchParams({ first_parent: 'true', path_hex: f.path, cursor: first.nextCursor, limit: '1' }))));
  await rejected; assert.equal(c.selection.tip, f.common.source_commit);

  const second = sparse().f, blocked = deferred(); let entered = deferred();
  const slowCrypto = { subtle: { async digest(...args) { entered.resolve(); await blocked.promise; return crypto.subtle.digest(...args); } } };
  const slow = new HistoryClient({ href, fetchImpl: second.fetchImpl, cryptoImpl: slowCrypto }); slow.connect(token);
  const opening = slow.open(second.ref, second.algorithm, query(second)), failed = assert.rejects(opening);
  await entered.promise; slow.cancel(); blocked.resolve(); await failed;
  assert.equal(slow.selection, null); assert.equal(second.calls.length, 1);
});
