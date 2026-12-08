import assert from 'node:assert/strict';
import test from 'node:test';
import { HistoryClient } from '../../crates/fgit-node/src/smart_http/server/browser/history.mjs';
import { bytes, crypto, fixture, hex, href, token } from './history-fixtures.mjs';

function connected(f) {
  const client = new HistoryClient({ href, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
  client.connect(token);
  return client;
}
const options = { first_parent: true, message_contains_hex: hex(bytes('root')), scan_limit: 1 };
for (const algorithm of ['sha1', 'sha256']) {
  test(algorithm + ': empty recent search window and exact matched page resume across arbitrary ref bytes', async () => {
    const f = fixture(algorithm), client = connected(f);
    f.common.ref_hex = hex(bytes('refs/heads/')) + 'ff';
    const first = await client.open('hex:' + f.common.ref_hex, algorithm, options);
    assert.equal(first.commits.length, 0); assert.equal(first.scannedCommits, 1); assert.equal(first.stopReason, 'scan_limit');
    const next = await client.log({ ...options, cursor: first.nextCursor });
    assert.equal(next.stopReason, 'root_reached'); assert.equal(next.nextCursor, null);
    assert.deepEqual(next.commits.map(row => row.id), [f.base.object_id]);
    assert.equal(f.calls[1].form.get('expected_commit'), f.tip.object_id);
    assert.equal(f.calls[1].form.get('ref_hex'), f.common.ref_hex);
    assert.equal(f.calls[1].form.get('expected_head'), f.head);
  });
}

test('query, profile, position and source must agree before using a cursor', async () => {
  const f = fixture(), client = connected(f), first = await client.open(f.ref, f.algorithm, options);
  const bad = [ { ...options, message_contains_hex: '00' }, { ...options, first_parent: false }, { ...options, scan_limit: 4097 },
    { first_parent: true }, { first_parent: true, path_hex: '61' }, { ...options, after: 1 } ];
  for (const args of bad) await assert.rejects(client.log({ ...args, cursor: first.nextCursor }));
  for (const cursor of [first.nextCursor.replace(f.head, 'alg:1:' + 'f'.repeat(64)), first.nextCursor.replace('/1', '/01'), first.nextCursor + '/more']) {
    await assert.rejects(client.log({ ...options, cursor }));
  }
  assert.equal(f.calls.length, 1);
});

test('a valid native commit must still match the message body and advertised window', async () => {
  for (const mutate of [
    r => { r.message_contains_hex = '00'; }, r => { r.scope = 'complete'; }, r => { r.stop_reason = 'scan_limit'; },
    r => { r.scan_limit = 1; }, r => { r.visited_commits++; }, r => { r.total_commits = 1; },
    r => { r.scanned_commits--; }, r => { r.visited_parent_edges = 0; }, r => { r.metadata_bytes = 1; },
    r => { r.commits[0].body_hex += '00'; }, (r, f) => { r.commits = [f.tip]; }, r => { r.next_cursor = 'invented'; },
  ]) {
    const f = fixture(), client = connected(f); f.config.mutate = r => mutate(r, f);
    await assert.rejects(client.open(f.ref, f.algorithm, { ...options, scan_limit: 2 }));
    assert.equal(client.selection, null);
  }
  const f = fixture(), client = connected(f);
  const result = await client.open(f.ref, f.algorithm, { ...options, scan_limit: 2, message_contains_hex: hex(bytes('Untrusted <')) });
  assert.equal(result.stopReason, 'root_reached'); assert.equal(result.commits.length, 0, 'header text is excluded');
});

test('match limit, scan window and hard prefix horizon remain distinct', async () => {
  const f = fixture(), client = connected(f);
  const q = { ...options, limit: 1, message_contains_hex: '0a' };
  const first = await client.open(f.ref, f.algorithm, q);
  assert.equal(first.stopReason, 'match_limit'); assert.ok(first.nextCursor);
  // Simulate a validated sparse deep window. No complete ancestry is claimed.
  const cursor = first.nextCursor.replace(/\/1$/, '/4095');
  f.config.mutate = r => Object.assign(r, { after: 4095, scanned_commits: 1, visited_commits: 4096, visited_parent_edges: 4096,
    metadata_bytes: 600000, commits: [], root_reached: false, next_cursor: null, stop_reason: 'commit_limit' });
  const end = await client.log({ ...q, cursor });
  assert.equal(end.rootReached, false); assert.equal(end.stopReason, 'commit_limit'); assert.equal(end.nextCursor, null);
});
