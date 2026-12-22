// Production client against explicit transport doubles; no native authority or
// live-browser qualification is implied by these bounded contract tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { IssueClient, mutationRequest } from '../../crates/fgit-node/src/smart_http/server/browser/issues.mjs';
import { MilestoneClient } from '../../crates/fgit-node/src/smart_http/server/browser/milestones.mjs';

const href = 'https://forge.example/repo.git/ui/issues/';
const token = 'c'.repeat(64), replacement = '9'.repeat(64);
const scope = Object.freeze({ tenant: '1'.repeat(32), repository: '2'.repeat(32),
  principal: 'ab'.repeat(16), incarnation: 'cd'.repeat(16) });
const ids = { schema_version: 1, tenant_id: scope.tenant, repository_id: scope.repository,
  principal_id: scope.principal, repository_incarnation: scope.incarnation };
const fields = { body: 'Original draft & %2F\n🦀' };
const json = (value, status = 200) => new Response(JSON.stringify(value),
  { status, headers: { 'Content-Type': 'application/json' } });
function outcome(state = 'key_not_observed', extra = {}) {
  const terminal = state === 'committed' || state === 'refused';
  return { ...ids, type: 'transaction_outcome', selector: 'transaction', command_index: null,
    read_only: true, request_reexecuted: false, absence_proves_non_commit: false,
    session_completeness_established: false, state, terminal,
    transaction: terminal || state === 'undecided' ? { tx_id: 'original-tx' } : null,
    decision: state === 'committed' ? { kind: state, decision_sequence: 2, repository_commit_id: 'original-rcr' }
      : state === 'refused' ? { kind: state, decision_sequence: 2, refusal_record_id: 'original-refusal', code: 'EvidenceStale' } : null,
    ...extra };
}
function publication(extra = {}) {
  return { ...ids, type: 'issue_publication', number: 1, expected_version: null,
    action: 'append-comment', tx_id: 'original-tx', outcome: 'committed', decision_sequence: 2,
    repository_commit_id: 'original-rcr', refusal_code: null, refusal_record_id: null,
    delivery_acknowledged: null, ...extra };
}
function harness(peer = () => assert.fail('Unexpected network request')) {
  const calls = [];
  const client = new IssueClient({ href, cryptoImpl: webcrypto, fetchImpl: async (url, options) => {
    const call = { path: new URL(url).pathname, ...options };
    calls.push(call); return peer(call, calls.length);
  } });
  return { client, calls };
}
async function prepared(binding = scope) {
  const h = harness(); await h.client.connect(token);
  await h.client.stage(1, null, 'append-comment', fields, binding);
  const receipt = h.client.exportReceipt(), request = JSON.parse(receipt).request;
  assert.equal(h.calls.length, 0); h.client.disconnect();
  return { receipt, request };
}
async function restored(peer, secret = replacement) {
  const saved = await prepared(), h = harness(peer);
  await h.client.connect(secret); await h.client.restoreReceipt(saved.receipt);
  return { ...saved, ...h };
}

test('scoped forms preserve legacy bytes and append exactly the native identity pair', () => {
  const legacy = mutationRequest(1, 0, 'open', { title: 'Imported', body: 'A & B', labels: ['z', 'a'] });
  assert.equal(legacy.body, 'expected_version=0&title=Imported&body=A+%26+B&label=a&label=z');
  assert.equal(mutationRequest(1, 0, 'open', legacy.fields,
    { tenant: scope.tenant, repository: scope.repository }).body, legacy.body);
  assert.equal(mutationRequest(1, 0, 'open', legacy.fields, scope).body,
    legacy.body + '&expected_principal=' + scope.principal + '&expected_incarnation=' + scope.incarnation);
  for (const binding of [{ ...scope, principal: undefined }, { ...scope, extra: 'unknown' },
    { tenant: scope.tenant, repository: scope.repository, principal: scope.principal },
    { ...scope, principal: scope.principal.toUpperCase() }, { ...scope, incarnation: '' }]) {
    assert.throws(() => mutationRequest(1, null, 'append-comment', fields, binding));
  }
});

test('scoped preparation is offline and retains the original fingerprint without a bearer secret', async () => {
  const { receipt, request } = await prepared();
  assert.equal(JSON.parse(receipt).schema, 'frankengit-issue-retry-v2');
  assert.deepEqual(request.binding, scope);
  assert.equal(request.credential_fingerprint, createHash('sha256').update(token).digest('hex'));
  assert.equal(receipt.includes(token), false); assert.equal(receipt.includes(replacement), false);
  assert.equal(new URLSearchParams(request.body).get('expected_principal'), scope.principal);
  assert.equal(new URLSearchParams(request.body).get('expected_incarnation'), scope.incarnation);
});

test('replacement credentials recover before one explicit exact request and never rewrite custody', async () => {
  const h = await restored(call => json(call.path.endsWith('/outcomes') ? outcome() : publication()));
  assert.equal(h.client.recoveryRequired, true);
  await assert.rejects(h.client.send(), /Recover/); assert.equal(h.calls.length, 0);
  const exported = JSON.parse(h.client.exportReceipt()).request;
  assert.equal(exported.credential_fingerprint, h.request.credential_fingerprint);
  assert.equal(exported.body, h.request.body); assert.equal(exported.key, h.request.key);
  const observed = await h.client.recover();
  assert.equal(observed.terminal, false); assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0].body, undefined); assert.ok(h.calls[0].path.endsWith('/outcomes'));
  assert.equal(h.calls[0].headers.Authorization, 'Bearer ' + replacement);
  assert.equal(h.calls[0].headers['Idempotency-Key'], h.request.key);
  assert.equal(h.client.recoveryRequired, false);
  const terminal = await h.client.send(); assert.equal(terminal.tx, 'original-tx');
  assert.equal(h.calls.length, 2); assert.ok(h.calls[1].path.endsWith('/issues/1/append-comment'));
  assert.equal(h.calls[1].body, h.request.body);
  assert.equal(h.calls[1].headers['Idempotency-Key'], h.request.key);
  assert.equal(h.client.pending, null); assert.equal(h.client.recoveryRequired, false);
});

for (const state of ['committed', 'refused']) {
  test('rotated recovery retains the original ' + state + ' decision without publication', async () => {
    const h = await restored(() => json(outcome(state)));
    const result = await h.client.recover();
    assert.equal(result.terminal, true); assert.equal(result.outcome, state);
    assert.equal(result.tx, 'original-tx');
    assert.equal(result.rcr, state === 'committed' ? 'original-rcr' : null);
    assert.equal(result.refusal, state === 'refused' ? 'EvidenceStale' : null);
    assert.equal(h.client.pending, null); assert.equal(h.calls.length, 1);
    assert.ok(h.calls[0].path.endsWith('/outcomes')); assert.equal(h.calls[0].body, undefined);
  });
}

for (const state of ['key_not_observed', 'seal_not_observed', 'undecided']) {
  test(state + ' requires the saved principal and incarnation before permitting a retry', async () => {
    for (const field of ['principal_id', 'repository_incarnation']) {
      const h = await restored(() => json(outcome(state, { [field]: 'e'.repeat(32) })));
      await assert.rejects(h.client.recover(), /identity changed/);
      assert.equal(h.client.pending.key, h.request.key);
      assert.equal(h.client.recoveryRequired, true);
      await assert.rejects(h.client.send(), /Recover/); assert.equal(h.calls.length, 1);
    }
    const h = await restored(() => json(outcome(state)));
    assert.deepEqual(await h.client.recover(), { state, terminal: false });
    assert.equal(h.client.pending.key, h.request.key);
    assert.equal(h.client.recoveryRequired, false); assert.equal(h.calls.length, 1);
  });
}

test('terminal outcomes from another identity cannot settle a saved scoped request', async () => {
  for (const state of ['committed', 'refused']) for (const field of ['principal_id', 'repository_incarnation']) {
    const h = await restored(() => json(outcome(state, { [field]: 'e'.repeat(32) })));
    await assert.rejects(h.client.recover(), /identity changed/);
    assert.equal(h.client.pending.key, h.request.key); assert.equal(h.client.recoveryRequired, true);
    await assert.rejects(h.client.send(), /Recover/); assert.equal(h.calls.length, 1);
  }
});

test('a mismatched or missing publication identity preserves recovery responsibility', async () => {
  for (const changed of [{ principal_id: 'e'.repeat(32) }, { repository_incarnation: 'e'.repeat(32) },
    { repository_incarnation: undefined }]) {
    const h = harness(() => json(publication(changed)));
    await h.client.connect(token); await h.client.stage(1, null, 'append-comment', fields, scope);
    const key = h.client.pending.key;
    await assert.rejects(h.client.send(), error => error.outcomeUnknown === true && /identity changed/.test(error.message));
    assert.equal(h.client.pending.key, key); assert.equal(h.client.recoveryRequired, true);
    await assert.rejects(h.client.send(), /Recover/); assert.equal(h.calls.length, 1);
  }
});

test('failed sends require fresh recovery before another exact retry', async () => {
  let lose = true;
  const h = await restored(call => {
    if (call.path.endsWith('/outcomes')) return json(outcome('undecided'));
    if (lose) { lose = false; throw new TypeError('lost response'); }
    return json(publication());
  });
  await h.client.recover(); await assert.rejects(h.client.send(), /lost response/);
  assert.equal(h.client.recoveryRequired, true); assert.equal(h.calls.length, 2);
  await assert.rejects(h.client.send(), /Recover/); assert.equal(h.calls.length, 2);
  await h.client.recover(); await h.client.send();
  assert.equal(h.calls.length, 4);
  const attempts = h.calls.filter(call => !call.path.endsWith('/outcomes'));
  assert.equal(attempts.length, 2);
  for (const call of attempts) {
    assert.equal(call.body, h.request.body); assert.equal(call.headers['Idempotency-Key'], h.request.key);
  }
});

test('a revoked credential preserves pending work and a replacement can recover its original outcome', async () => {
  const h = harness(call => call.headers.Authorization === 'Bearer ' + token
    ? new Response('', { status: 401 }) : json(outcome('committed')));
  await h.client.connect(token); await h.client.stage(1, null, 'append-comment', fields, scope);
  const request = JSON.parse(h.client.exportReceipt()).request;
  await assert.rejects(h.client.send(), error => error.status === 401);
  assert.equal(h.client.connected, false); assert.equal(h.client.pending.key, request.key);
  await h.client.connect(replacement);
  await assert.rejects(h.client.send(), /Recover/);
  assert.equal(JSON.parse(h.client.exportReceipt()).request.credential_fingerprint, request.credential_fingerprint);
  assert.equal((await h.client.recover()).tx, 'original-tx');
  assert.equal(h.calls.length, 2); assert.ok(h.calls[1].path.endsWith('/outcomes'));
  assert.equal(h.client.pending, null);
});

test('disconnect and a late recovery reply cannot authorize a reconnected session', async () => {
  let release;
  const h = await restored(() => new Promise(resolve => { release = resolve; }));
  const lookup = h.client.recover();
  const rejected = assert.rejects(lookup);
  assert.equal(typeof release, 'function');
  h.client.disconnect(); await h.client.connect(token);
  release(json(outcome()));
  await rejected;
  assert.equal(h.client.pending.key, h.request.key); assert.equal(h.client.recoveryRequired, true);
  await assert.rejects(h.client.send(), /Recover/); assert.equal(h.calls.length, 1);
});

test('all four scope fields are committed even when an altered form is internally consistent', async () => {
  const saved = await prepared();
  for (const name of Object.keys(scope)) {
    const receipt = JSON.parse(saved.receipt);
    receipt.request.binding[name] = 'e'.repeat(32);
    receipt.request.body = mutationRequest(receipt.request.number, receipt.request.expected_version,
      receipt.request.action, receipt.request.fields, receipt.request.binding).body;
    const h = harness(); await h.client.connect(replacement);
    await assert.rejects(h.client.restoreReceipt(JSON.stringify(receipt)), /Recovery key/);
    assert.equal(h.client.pending, null); assert.equal(h.calls.length, 0);
  }
});

test('schema downgrade, partial scope and changed original keys refuse before network access', async () => {
  const saved = await prepared();
  const mutations = [
    value => { value.schema = 'frankengit-issue-retry-v1'; },
    value => { delete value.request.binding.incarnation; },
    value => { value.request.binding.extra = scope.principal; },
    value => { value.request.body += '&body=changed'; },
    value => { const key = value.request.key; value.request.key = key.slice(0, -1) + (key.endsWith('0') ? '1' : '0'); },
    value => {
      value.schema = 'frankengit-issue-retry-v1';
      value.request.binding = { tenant: scope.tenant, repository: scope.repository };
      value.request.body = mutationRequest(1, null, 'append-comment', fields).body;
    },
  ];
  for (const alter of mutations) {
    const receipt = JSON.parse(saved.receipt); alter(receipt);
    const h = harness(); await h.client.connect(token);
    await assert.rejects(h.client.restoreReceipt(JSON.stringify(receipt)));
    assert.equal(h.client.pending, null); assert.equal(h.calls.length, 0);
  }
});

test('legacy receipts and milestone clients retain their original scope and credential restrictions', async () => {
  const saved = await prepared(null);
  assert.equal(JSON.parse(saved.receipt).schema, 'frankengit-issue-retry-v1');
  assert.equal(saved.request.body, mutationRequest(1, null, 'append-comment', fields).body);
  const h = harness(); await h.client.connect(replacement);
  await assert.rejects(h.client.restoreReceipt(saved.receipt), /credential/);
  assert.equal(h.calls.length, 0);
  const milestone = new MilestoneClient({ href, cryptoImpl: webcrypto,
    fetchImpl: () => assert.fail('No metadata request may escape preparation') });
  await milestone.connect(token);
  await assert.rejects(milestone.stage(1, 0, 'open', { title: 'Milestone', body: '' }, scope));
  const scoped = await prepared();
  await assert.rejects(milestone.restoreReceipt(scoped.receipt));
  assert.equal(milestone.pending, null);
});
