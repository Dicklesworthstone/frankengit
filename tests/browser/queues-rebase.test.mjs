// Browser lifecycle with controlled HTTP peers. Native series hashes are real;
// publication and repository storage are doubled, not native integration proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import { QueueClient } from '../../crates/fgit-node/src/smart_http/server/browser/queues.mjs';
import { Transport } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-core.mjs';
import { PullClient } from '../../crates/fgit-node/src/smart_http/server/browser/pulls.mjs';
import { queuePreparationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/queues-candidate.mjs';
import { queueCommand } from '../../crates/fgit-node/src/smart_http/server/browser/queues-protocol.mjs';
import { queueFixture, queueRebaseFixture, candidatePublication } from './queues-candidate-fixtures.mjs';
import { token, actor, json, webcrypto, deferred, show as prShow, row, data } from './pulls-fixtures.mjs';
import { recovered } from './pulls-candidate-fixtures.mjs';

const href = 'https://forge.example/team/repo.git/ui/queues/';
function harness(f = queueRebaseFixture(), respond = () => null) {
  const calls = []; let client;
  const fetchImpl = async (url, options) => {
    const call = { path: new URL(url).pathname, query: new URL(url).searchParams, ...options }; calls.push(call);
    const response = await respond(call, client); if (response != null) return response;
    if (call.path.endsWith('/queues')) return json(f.page);
    if (call.path.endsWith('/prepare-rebase')) return f.prepared();
    if (call.path.endsWith('/inspect-rebase')) return json(f.inspection);
    if (call.path.endsWith('/land-rebase')) return json(candidatePublication(client.pending));
    throw new Error(`Unexpected queue rebase request ${call.path}`);
  };
  client = new QueueClient({ href, fetchImpl, cryptoImpl: webcrypto });
  const connect = async () => { await client.connect(token); await client.list(); };
  const prepare = () => client.prepareCandidate(7, f.fields, f.commitMetadata);
  const stage = () => client.stageCandidate(7, f.fields, 'rebase');
  return { f, calls, client, connect, prepare, stage };
}

test('queue rebase prepares and inspects every rewritten commit before an explicit guarded landing', async () => {
  for (const algorithm of ['sha1', 'sha256']) for (const raw of [false, true]) for (const profile of [undefined, 'path-merge-v1', 'exact-renames-v1']) {
    const h = harness(queueRebaseFixture(algorithm, raw, profile)); await h.connect();
    const result = await h.prepare(), report = result.candidate.inspection;
    assert.equal(result.candidate.method, 'rebase'); assert.equal(report.commit_count, 2);
    assert.equal(report.source_comparison.entries.length, 0);
    assert.equal(report.commits[0].comparison.entries[0].kind, 'added');
    assert.equal(report.commits[1].comparison.entries[0].kind, 'deleted');
    assert.equal(result.candidate.queue_snapshot, h.f.page.snapshot_token);
    assert.equal(h.client.pending, null); assert.deepEqual(h.client.exportCandidateBundle(), h.f.bundle);
    const [prepare, inspect] = h.calls.slice(1), command = new URLSearchParams(prepare.body);
    assert.match(prepare.path, /queues\/7\/prepare-rebase$/); assert.match(inspect.path, /pulls\/1\/inspect-rebase$/);
    assert.equal(command.get('merge_profile'), profile ?? 'builtin-attributes-v1');
    assert.equal(command.get('upstream'), h.f.commitMetadata.upstream);
    assert.equal(command.get('source_ref_hex'), h.f.refs.source_ref_hex);
    assert.equal(command.get('pull_request_version'), '4'); assert.equal(command.get('policy_epoch'), '1');
    assert.equal(command.get('committer'), h.f.commitMetadata.committer); assert.equal(command.get('empty'), 'stop');
    assert.equal(command.get('pull_request'), '1'); assert.equal(command.get('expected_queue_version'), '3');
    assert.equal(command.get('expected_incarnation'), h.f.scope.incarnation);
    assert.equal(command.has('expected_version'), false); assert.equal(command.has('author'), false); assert.equal(command.has('message'), false);
    for (const call of [prepare, inspect]) {
      assert.equal(call.headers['Idempotency-Key'], undefined); assert.equal(call.credentials, 'omit'); assert.equal(call.redirect, 'error');
    }
    const pending = await h.stage(); assert.equal(pending.action, 'land-rebase'); assert.equal(h.calls.length, 3);
    const landing = Object.fromEntries(new URLSearchParams(pending.body));
    for (const [key, value] of Object.entries(queueCommand('land-rebase', h.f.landingFields, h.f.scope))) assert.equal(landing[key], String(value));
    const resultCopy = h.client.candidate; resultCopy.fields.expected_version++;
    assert.equal(h.client.pending.fields.expected_version, 3);
    assert.equal((await h.client.send()).outcome, 'committed');
    assert.match(h.calls.at(-1).path, /queues\/7\/land-rebase$/); assert.equal(h.calls.at(-1).headers['Idempotency-Key'], pending.key);
    assert.equal(h.client.pending, null); assert.equal(h.client.candidateReady, false);
  }
});

test('queue rebase requires explicit upstream, empty policy and committer without merge-only authority or metadata', async () => {
  const h = harness(); await h.connect();
  for (const change of [{ upstream: h.f.fields.expected_source_tip }, { empty: 'guess' }, { committer: 'bad\nIdentity' },
    { author: 'Other <author@example.invalid>' }, { message: 'new message' }, { merge_profile: 'recursive-path-merge-v1' }, { force: true }]) {
    assert.throws(() => queuePreparationRequest(7, h.f.fields, { ...h.f.commitMetadata, ...change }, h.f.scope));
  }
  for (const change of [{ expected_version: 4 }, { pull_request: 2 }, { source_ref_hex: `${h.f.refs.source_ref_hex}ee` },
    { target_ref_hex: `${h.f.refs.target_ref_hex}ee` }, { expected_source_tip: 'e'.repeat(40) }]) {
    await assert.rejects(h.client.prepareCandidate(7, { ...h.f.fields, ...change }, h.f.commitMetadata));
  }
  assert.equal(h.calls.length, 1); assert.equal(h.client.candidateReady, false);
});

test('substituted PR observations and incomplete or generic inspections never become a queue rebase candidate', async () => {
  const mutations = [r => { r.subject.pull_request_version++; }, r => { r.subject.policy_epoch++; },
    r => { r.subject.source_ref_hex += 'aa'; }, r => { r.subject.target_tip = 'f'.repeat(40); },
    r => { r.all_rewritten_commits = false; }, r => { r.commit_count--; }, r => { r.commits.reverse(); },
    r => { r.commits[0].commit_hex += '0a'; }, r => { r.commits[1].parent = r.subject.target_tip; },
    r => { r.commits[0].comparison.entries = []; }, r => { r.bundle.sha256 = 'a'.repeat(64); }];
  for (const mutate of mutations) {
    const f = queueRebaseFixture(), report = structuredClone(f.inspection); mutate(report);
    const h = harness(f, c => c.path.endsWith('/inspect-rebase') ? json(report) : null); await h.connect();
    await assert.rejects(h.prepare()); assert.equal(h.client.candidateReady, false); await assert.rejects(h.stage());
    assert.equal(h.calls.length, 3);
  }
  for (const mutate of [m => { m.queue.number++; }, m => { m.queue.expected_version++; },
    m => { delete m.queue; }, m => { m.type = 'pull_request_rebase_preparation'; }]) {
    const f = queueRebaseFixture(); mutate(f.metadata);
    const h = harness(f); await h.connect(); await assert.rejects(h.prepare());
    assert.equal(h.calls.length, 2); assert.equal(h.client.candidateReady, false);
  }
  const h = harness(queueRebaseFixture(), c => c.path.endsWith('/inspect-rebase') ? json(queueFixture().inspection) : null);
  await h.connect(); await assert.rejects(h.prepare(), /complete series/); assert.equal(h.client.pending, null);
  for (const field of ['pull_request_version', 'policy_epoch']) {
    const f = queueRebaseFixture(); f.metadata.subject[field]++;
    const h = harness(f); await h.connect(); await assert.rejects(h.prepare(), /subject changed/); assert.equal(h.calls.length, 2);
  }
});

test('conflicts and became-empty stops expose provisional steps without inspection or landing material', async () => {
  for (const state of ['conflicted', 'became_empty']) {
    const f = queueRebaseFixture(), metadata = { ...f.metadata, state, candidate_commit: null, root_tree: null, bundle: null,
      series_complete: false, provisional_steps: true, steps: f.metadata.steps.slice(0, 1), step_count: 1,
      stopped_commit: f.metadata.steps[1].original, conflicts: state === 'conflicted'
        ? [{ path_hex: '66696c65', kind: 'content', base: null, ours: null, theirs: null }] : [] };
    const h = harness(f, c => c.path.endsWith('/prepare-rebase') ? json(metadata, 409) : null); await h.connect();
    const result = await h.prepare(); assert.equal(result.metadata.state, state); assert.equal(result.candidate, null);
    assert.equal(h.client.candidateReady, false); await assert.rejects(h.stage()); assert.equal(h.calls.length, 2);
  }
});

test('imported queue rebase artifacts retain exact selection and always obtain a new complete native inspection', async () => {
  for (const algorithm of ['sha1', 'sha256']) for (const raw of [false, true]) {
    const h = harness(queueRebaseFixture(algorithm, raw)); await h.connect(); await h.prepare();
    const serialized = h.client.exportReviewCandidate(), receipt = JSON.parse(serialized);
    assert.equal(receipt.method, 'rebase'); assert.equal(receipt.fields.source_tip, h.f.fields.expected_source_tip);
    h.client.invalidateCandidate();
    const before = h.calls.length, result = await h.client.importCandidate(7, h.f.fields, serialized, 'rebase');
    assert.equal(h.calls.length, before + 1); assert.match(h.calls.at(-1).path, /inspect-rebase$/);
    assert.equal(result.metadata, null); assert.equal(result.candidate.metadata, null);
    assert.equal(result.candidate.inspection.commit_count, 2); assert.equal(JSON.parse(h.client.exportReviewCandidate()).sha256, receipt.sha256);
    const reviewer = new PullClient({ href: href.replace('/queues/', '/pulls/'), cryptoImpl: webcrypto,
      fetchImpl: async (url, options) => {
        if (new URL(url).pathname.endsWith('/pulls/1')) return json(prShow({ object_format: algorithm,
          pull_request: row(1, { version: 4, data: data({ ...h.f.refs, object_format: algorithm,
            source_tip: h.f.fields.expected_source_tip, target_tip: h.f.fields.expected_target_tip }) }) }));
        assert.match(String(url), /inspect-rebase$/); assert.equal(options.headers['Idempotency-Key'], undefined); return json(h.f.inspection);
      } });
    // Bind a reviewer to the same repository through its normal read path.
    await reviewer.connect('d'.repeat(64)); await reviewer.show(1);
    await reviewer.importCandidate(serialized); assert.equal(reviewer.candidate.method, 'rebase');
    const pending = await h.stage(); assert.equal(pending.action, 'land-rebase');
  }
});

test('imported artifacts reject method, scope, subject, bytes and queue substitution before inspection', async () => {
  const source = harness(); await source.connect(); await source.prepare(); const original = JSON.parse(source.client.exportReviewCandidate());
  for (const mutate of [r => { r.method = 'squash'; }, r => { r.scope.incarnation = '9'.repeat(32); }, r => { r.number++; },
    r => { r.fields.policy_epoch++; }, r => { r.fields.pull_request_version++; }, r => { r.fields.source_tip = 'e'.repeat(40); },
    r => { delete r.fields.source_ref; r.fields.source_ref_hex = '726566732f68656164732f6f74686572'; }, r => { r.sha256 = 'f'.repeat(64); }]) {
    const h = harness(); await h.connect(); const changed = structuredClone(original); mutate(changed);
    await assert.rejects(h.client.importCandidate(7, h.f.fields, JSON.stringify(changed), 'rebase'));
    assert.equal(h.calls.length, 1); assert.equal(h.client.candidateReady, false);
  }
  const h = harness(); await h.connect();
  await assert.rejects(h.client.importCandidate(7, { ...h.f.fields, expected_version: 4 }, JSON.stringify(original), 'rebase'), /version/);
  assert.equal(h.calls.length, 1);
});

test('lost rebase replies preserve original method, exact multipart bytes and recovery key through edits and reload', async () => {
  const h = harness(queueRebaseFixture(), c => c.path.endsWith('/land-rebase') ? Promise.reject(new Error('reply lost')) : null);
  await h.connect(); await h.prepare(); const pending = await h.stage();
  await assert.rejects(h.client.send(), /reply lost/); const sent = new Uint8Array(await h.calls.at(-1).body.arrayBuffer());
  h.client.invalidateCandidate(); const serialized = h.client.exportReceipt(); h.client.disconnect();
  const restored = harness(); await restored.client.connect(token); await restored.client.restoreReceipt(serialized);
  assert.equal(restored.client.pending.action, 'land-rebase'); assert.equal(restored.client.pending.key, pending.key);
  assert.equal(restored.calls.length, 0); assert.equal((await restored.client.send()).outcome, 'committed');
  assert.deepEqual(new Uint8Array(await restored.calls[0].body.arrayBuffer()), sent);
  assert.equal(restored.calls[0].headers['Idempotency-Key'], pending.key);
  for (const method of ['land-squash', 'land-candidate']) {
    const changed = JSON.parse(serialized); changed.request.action = method; const other = harness(); await other.client.connect(token);
    await assert.rejects(other.client.restoreReceipt(JSON.stringify(changed)), /key/); assert.equal(other.calls.length, 0);
  }
});

test('rebase refusals are terminal; mismatched merge receipts retain custody and rotated recovery uses only the original outcome', async () => {
  const refused = harness(queueRebaseFixture(), (c, client) => c.path.endsWith('/land-rebase') ? json(candidatePublication(client.pending, false), 409) : null);
  await refused.connect(); await refused.prepare(); await refused.stage();
  assert.equal((await refused.client.send()).outcome, 'refused'); assert.equal(refused.client.pending, null);
  const h = harness(queueRebaseFixture(), (c, client) => {
    if (!c.path.endsWith('/land-rebase')) return null;
    const reply = candidatePublication(client.pending); reply.proposed_action.method = 'squash'; return json(reply);
  });
  await h.connect(); await h.prepare(); const pending = await h.stage(); await assert.rejects(h.client.send());
  assert.equal(h.client.pending.key, pending.key); const receipt = h.client.exportReceipt();
  const recovering = harness(h.f, c => c.path.endsWith('/outcomes') ? json(recovered({ state: 'committed', terminal: true,
    decision: { kind: 'committed', decision_sequence: 8, repository_commit_id: 'original-rebase-rcr' } })) : null);
  await recovering.client.connect('d'.repeat(64), { recoveryOnly: true, originalPrincipal: actor });
  await recovering.client.restoreReceipt(receipt); await assert.rejects(recovering.client.send());
  assert.equal((await recovering.client.recover()).rcr, 'original-rebase-rcr');
  assert.equal(recovering.calls.length, 1); assert.match(recovering.calls[0].path, /outcomes$/);
  assert.equal(recovering.calls[0].headers['Idempotency-Key'], pending.key);
});

test('cancelled rebase inspection cannot install a late candidate or create a publication request', async () => {
  const entered = deferred(), late = deferred();
  const h = harness(queueRebaseFixture(), c => { if (c.path.endsWith('/inspect-rebase')) { entered.resolve(); return late.promise; } return null; });
  await h.connect(); const preparing = h.prepare(); await entered.promise;
  h.client.invalidateCandidate(); late.resolve(json(h.f.inspection)); await assert.rejects(preparing);
  assert.equal(h.client.candidateReady, false); assert.equal(h.client.pending, null); assert.equal(h.calls.length, 3);
});

test('queue rebase transport grants only read-only prepare/inspect and explicit keyed queue publication', async () => {
  const calls = [], transport = new Transport({ href, pageSuffix: '/ui/queues/', cryptoImpl: webcrypto,
    fetchImpl: async (url, options) => { calls.push({ url, options }); return json({}); } });
  await transport.connect(token);
  const preparation = { method: 'POST', body: 'a=b', binary: true, statuses: [200, 409] };
  const inspection = { method: 'POST', body: new Blob(['a']), contentType: 'multipart/form-data; boundary=test' };
  for (const [path, options] of [['queues/7/prepare-rebase', { ...preparation, key: 'hidden-write' }],
    ['queues/7/prepare-rebase', { ...preparation, read: false }], ['queues/7/prepare-rebase?force=1', preparation],
    ['pulls/1/inspect-rebase', { ...inspection, binary: true }], ['pulls/1/resolve-rebase', preparation],
    ['pulls/1/merge', { ...inspection, key: 'other', read: false }], ['pulls/1/reviews/approve', { ...inspection, key: 'other', read: false }],
    ['source/rebase/apply', { ...inspection, key: 'other', read: false }], ['queues/7/land-rebase', inspection],
    ['queues/7/land-rebase', { ...inspection, key: 'missing-nonread' }]]) await assert.rejects(transport.request(path, options));
  assert.equal(calls.length, 0);
  await transport.request('pulls/1/inspect-rebase', inspection);
  await transport.request('queues/7/land-rebase', { ...inspection, key: 'original-rebase-key', read: false, statuses: [200, 409] });
  assert.equal(calls.length, 2); assert.equal(calls[0].options.headers['Idempotency-Key'], undefined);
  assert.equal(calls[1].options.headers['Idempotency-Key'], 'original-rebase-key');
});

test('queue membership follows the preparation and inspection snapshots even when the PR is unchanged', async () => {
  const atPreparation = `alg:1:${'e'.repeat(64)}`, atInspection = `alg:1:${'d'.repeat(64)}`;
  for (const change of ['unrelated', 'dequeued during preparation', 'dequeued during inspection']) {
    const f = queueRebaseFixture(), checks = [];
    const h = harness(f, call => {
      if (call.path.endsWith('/prepare-rebase')) return change === 'dequeued during preparation'
        ? json({ type: 'merge_queue_error', code: 'preparation_subject_moved' }, 409)
        : f.prepared({ ...f.metadata, snapshot_token: atPreparation });
      if (call.path.endsWith('/inspect-rebase')) return json({ ...f.inspection, snapshot_token: atInspection });
      if (!call.path.endsWith('/queues/7')) return null;
      const pin = call.query.get('expected_head');
      assert.equal(pin, atInspection); checks.push(pin);
      const moved = change === 'dequeued during inspection';
      const queue = moved ? { ...f.queue, entries: [], order: [], version: f.queue.version + 1 } : f.queue;
      return json({ ...f.show, snapshot_token: pin, version: queue.version, queue });
    });
    await h.connect();
    if (change === 'unrelated') {
      const result = await h.prepare();
      assert.deepEqual(checks, [atInspection]);
      assert.equal(result.candidate.queue_snapshot, atInspection);
      assert.equal((await h.stage()).action, 'land-rebase');
    } else {
      await assert.rejects(h.prepare(), change.endsWith('preparation') ? /Queue head changed/ : /exact queue version/);
      assert.deepEqual(checks, change.endsWith('preparation') ? [] : [atInspection]);
      assert.equal(h.client.candidateReady, false);
      assert.equal(h.client.pending, null);
      assert.throws(() => h.client.exportReviewCandidate());
    }
    assert.ok(h.calls.every(call => !call.path.endsWith('/land-rebase')));
  }
});
