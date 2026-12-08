import test from 'node:test';
import assert from 'node:assert/strict';
import { HistoryClient } from '../../crates/fgit-node/src/smart_http/server/browser/history.mjs';
import { fixture, token, crypto, href, bytes, hex, hash, commit } from './history-fixtures.mjs';

async function opened(f) {
  const client = new HistoryClient({ href, fetchImpl: f.fetchImpl, cryptoImpl: crypto });
  client.connect(token); await client.open(f.ref, f.algorithm); return client;
}

for (const algorithm of ['sha1', 'sha256']) {
  test(`${algorithm}: message search finds an older commit and keeps its authorized ref tip`, async () => {
    const f = fixture(algorithm), client = await opened(f), query = hex(bytes('root'));
    const page = await client.log({ message_contains_hex: query, limit: 1 });
    assert.equal(page.total, 1); assert.equal(page.next, null);
    assert.equal(page.commits[0].id, f.base.object_id);
    assert.equal(page.selection.tip, f.tip.object_id);
    assert.equal(page.message_contains_hex, query);
    const form = f.calls.at(-1).form;
    assert.equal(form.get('message_contains_hex'), query);
    assert.equal(form.get('expected_head'), f.head);
    assert.equal(form.get('expected_commit'), f.tip.object_id);
    assert.equal(form.has('path_hex'), false);
    await client.historical('tree', page.commits[0].id);
    assert.equal(f.calls.at(-1).form.get('expected_ref_tip'), f.tip.object_id);
  });

  test(`${algorithm}: message match totals and offsets precede pagination and exclude headers`, async () => {
    const f = fixture(algorithm), client = await opened(f);
    const first = await client.log({ message_contains_hex: '0a', limit: 1 });
    assert.equal(first.total, 2); assert.equal(first.next, 1);
    const last = await client.log({ message_contains_hex: first.message_contains_hex, after: first.next, limit: 1 });
    assert.equal(last.commits[0].id, f.base.object_id); assert.equal(last.next, null);
    for (const needle of ['Root', 'Untrusted', 'parent ', 'never-in-these-messages']) {
      const none = await client.log({ message_contains_hex: hex(bytes(needle)) });
      assert.equal(none.total, 0); assert.deepEqual(none.commits, []); assert.equal(none.next, null);
    }
  });

  test(`${algorithm}: non-UTF8 and NUL message bytes are matched without text normalization`, async () => {
    const f = fixture(algorithm), original = Buffer.from(f.base.body_hex, 'hex');
    const body = Buffer.concat([original.subarray(0, original.indexOf(Buffer.from('\n\n')) + 2), Buffer.from([255, 0, 10, 65])]);
    Object.assign(f.base, { body_hex: hex(body), object_id: hash('commit', body, algorithm) });
    Object.assign(f.tip, commit(f.tip.tree, [f.base.object_id], 'unchanged message\n', algorithm));
    f.common.source_commit = f.tip.object_id;
    const client = await opened(f), page = await client.log({ message_contains_hex: 'ff000a' });
    assert.equal(page.total, 1); assert.equal(page.commits[0].message_hex, 'ff000a41');
    assert.equal(page.commits[0].id, f.base.object_id);
  });
}

test('message query shape, byte limit and incompatible profiles refuse before networking', async () => {
  const f = fixture(), client = await opened(f), before = f.calls.length;
  for (const query of [
    { message_contains_hex: '' }, { message_contains_hex: 'f' }, { message_contains_hex: 'FF' },
    { message_contains_hex: '00'.repeat(4097) }, { message_contains_hex: 'zz' },
    { message_contains_hex: '61', path_hex: f.path }, { message_contains_hex: '61', first_parent: true, after: 0 },
    { message_contains_hex: '61', cursor: 'unbound' }, { message_contains: 'text' },
  ]) await assert.rejects(client.log(query));
  assert.equal(f.calls.length, before);
  assert.equal((await client.log({ message_contains_hex: '61'.repeat(4096) })).total, 0);
  assert.equal(f.calls.length, before + 1);
});

test('a message response must retain the exact query, matching-count semantics and native message predicate', async () => {
  for (const change of [
    reply => { reply.message_contains_hex = '6368616e6765'; },
    reply => { delete reply.message_contains_hex; },
    reply => { reply.message_selection = 'case-insensitive'; },
    reply => { reply.total_commits_scope = 'all'; },
    reply => { reply.history_simplified = true; },
    reply => { reply.path_hex = '66696c65'; },
    reply => { reply.type = 'source_path_log'; },
    (reply, f) => { reply.commits = [structuredClone(f.tip)]; },
    reply => { reply.snapshot_token = `alg:1:${'a'.repeat(64)}`; },
  ]) {
    const f = fixture(), client = await opened(f);
    f.config.mutate = reply => change(reply, f);
    await assert.rejects(client.log({ message_contains_hex: hex(bytes('root')) }));
  }
});

test('an unsolicited message filter cannot silently narrow an unfiltered page', async () => {
  const f = fixture(), client = await opened(f);
  f.config.mutate = reply => { reply.message_contains_hex = '0a'; reply.message_selection = 'byte-exact-contains-v1'; };
  await assert.rejects(client.log(), /Unexpected commit message filter/);
});
