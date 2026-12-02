// Actual replay controller and transport with native-shaped HTTP doubles.
// These checks establish request custody, not native admission or durability.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ReplayClient } from '../../crates/fgit-node/src/smart_http/server/browser/replay.mjs';
import { fixture, token, actor, crypto, href, deferred } from './replay-fixtures.mjs';

const ROTATED = '8'.repeat(64), OTHER = '6'.repeat(32);
const selection = () => ({ recoveryOnly: true, originalPrincipal: actor });
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
async function setup(algorithm = 'sha1', direction = 'cherry-pick') {
  const f = await fixture(algorithm);
  const make = (fetchImpl = f.fetchImpl, options = {}) => new ReplayClient({ href, cryptoImpl: crypto, fetchImpl, ...options });
  const prepare = async client => {
    await client.select('refs/heads/main', 'refs/heads/topic', algorithm);
    await client.prepare(direction, f.input()); await client.stageApply();
  };
  const original = make(); await original.connect(token); await prepare(original);
  const receipt = original.exportReceipt(); f.calls.length = 0;
  return { f, make, original, receipt, prepare };
}
async function restricted(client) {
  for (const action of [() => client.select('refs/heads/main', 'refs/heads/topic', 'sha1'),
    () => client.prepare('cherry-pick', {}), () => client.resolve([]),
    () => client.stageApply(), () => client.send()]) {
    await assert.rejects(action(), /Recovery-only/);
  }
  assert.throws(() => client.discardUnsent(), /Recovery-only/);
}
function assertLookups(calls, key) {
  for (const call of calls) {
    assert.equal(call.path, 'outcomes'); assert.equal(call.method, 'POST');
    assert.equal(call.body, undefined); assert.equal(call.headers['content-type'], undefined);
    assert.equal(call.headers.authorization, 'Bearer ' + ROTATED);
    assert.equal(call.headers['idempotency-key'], key);
  }
}
for (const algorithm of ['sha1', 'sha256']) for (const direction of ['cherry-pick', 'revert']) {
  test(algorithm + ' ' + direction + ': a rotated-token receipt can only recover its original principal and key', async () => {
    const s = await setup(algorithm, direction), client = s.make(), saved = JSON.parse(s.receipt);
    await client.connect(ROTATED, selection());
    assert.equal(client.recoveryOnly, true); assert.equal(client.recoveryPrincipal, actor);
    await restricted(client); await client.restoreReceipt(s.receipt);
    assert.equal(client.exportReceipt(), s.receipt); assert.equal(client.pending.observedPrincipal, null);
    assert.equal(s.f.calls.length, 0); await restricted(client);
    assert.equal((await client.recover()).terminal, false);
    assert.equal(client.pending.observedPrincipal, actor);
    s.f.config.outcome = 'undecided'; assert.equal((await client.recover()).tx, 'tx-original');
    const observed = JSON.parse(client.exportReceipt());
    for (const key of ['fingerprint', 'nonce', 'key', 'bundle_base64', 'fields', 'scope']) assert.deepEqual(observed[key], saved[key]);
    assert.equal(observed.observedPrincipal, actor); assert.equal(observed.observedTx, 'tx-original');
    s.f.config.outcome = 'committed'; assert.equal((await client.recover()).outcome, 'committed');
    assert.equal(client.pending, null); assert.equal(client.recoveryOnly, true); await restricted(client);
    assert.equal(s.f.calls.length, 3); assertLookups(s.f.calls, saved.key);
    await client.connect(ROTATED); assert.equal(client.recoveryOnly, false);
    await s.prepare(client); assert(client.pending);
  });
}

test('lost in-memory replay retains its exact request across revocation and replacement-token lookup', async () => {
  const s = await setup(), saved = JSON.parse(s.receipt);
  s.f.config.loseApply = true;
  await assert.rejects(s.original.send(), error => error.outcomeUnknown === true);
  const originalCall = s.f.calls[0];
  assert.equal(originalCall.path, 'source/apply'); assert.equal(s.original.pending.sent, true);
  await assert.rejects(s.original.connect(ROTATED), /another credential/);
  assert.equal(s.original.connected, false); assert.equal(s.original.pending.key, saved.key);
  await s.original.connect(ROTATED, selection()); await restricted(s.original);
  assert.equal(s.original.exportReceipt(), s.receipt);
  s.f.config.outcome = 'refused'; assert.equal((await s.original.recover()).outcome, 'refused');
  assert.equal(s.f.calls.length, 2); assertLookups(s.f.calls.slice(1), saved.key);
  assert.equal(s.original.recoveryOnly, true);
});

for (const state of ['key_not_observed', 'seal_not_observed', 'undecided', 'committed', 'refused']) {
  test(state + ' under a different principal cannot settle or mutate the saved replay', async () => {
    const s = await setup(); s.f.config.outcome = state;
    s.f.config.recover = value => { value.principal_id = OTHER; };
    const client = s.make(); await client.connect(ROTATED, selection()); await client.restoreReceipt(s.receipt);
    await assert.rejects(client.recover(), /principal/);
    assert.equal(client.exportReceipt(), s.receipt); await restricted(client);
    assert.equal(s.f.calls.length, 1);
  });
}

test('an authenticated original principal cannot be replaced by connection options or an imported receipt', async () => {
  const s = await setup(); s.f.config.outcome = 'undecided'; await s.original.recover();
  const observed = s.original.exportReceipt(), before = s.f.calls.length;
  await assert.rejects(s.original.connect(ROTATED, { recoveryOnly: true, originalPrincipal: OTHER }), /conflicts/);
  assert.equal(s.original.connected, false); assert.equal(s.original.exportReceipt(), observed);
  const client = s.make(); await client.connect(ROTATED, { recoveryOnly: true, originalPrincipal: OTHER });
  await assert.rejects(client.restoreReceipt(observed), /principal conflicts/);
  assert.equal(client.pending, null); assert.equal(s.f.calls.length, before);
});

test('replacement-token restore verifies the old fingerprint, exact fields, scope, bytes, nonce and key', async () => {
  const s = await setup(), original = JSON.parse(s.receipt);
  const changes = [r => { r.fingerprint = '0'.repeat(64); }, r => { r.fingerprint = null; },
    r => { r.fingerprint = 'F'.repeat(64); }, r => { r.fields.ref = 'refs/heads/other'; },
    r => { r.nonce = 'a'.repeat(32); }, r => { r.bundle_base64 = Buffer.from('different artifact').toString('base64'); },
    r => { r.key += 'x'; }, r => { r.route = '/different.git'; },
    r => { r.scope.incarnation = '4'.repeat(32); }, r => { r.observedPrincipal = OTHER; }];
  for (const change of changes) {
    const receipt = structuredClone(original); change(receipt);
    const client = s.make(); await client.connect(ROTATED, selection());
    await assert.rejects(client.restoreReceipt(JSON.stringify(receipt)));
    assert.equal(client.pending, null); await restricted(client);
  }
  assert.equal(s.f.calls.length, 0);
});

test('ordinary restore and resend remain bound to the original token, with a permitted exact retry', async () => {
  const s = await setup(), client = s.make();
  await client.connect(ROTATED); await assert.rejects(client.restoreReceipt(s.receipt), /credential/);
  assert.equal(client.pending, null); assert.equal(s.f.calls.length, 0);
  await client.connect(token); await client.restoreReceipt(s.receipt);
  s.f.config.loseApply = true; await assert.rejects(client.send(), error => error.outcomeUnknown === true);
  s.f.config.loseApply = false; assert.equal((await client.send()).outcome, 'committed');
  assert.equal(s.f.calls.length, 2);
  assert.deepEqual(s.f.calls[1].body, s.f.calls[0].body);
  assert.deepEqual(s.f.calls[1].headers, s.f.calls[0].headers);
});

test('invalid recovery options disconnect the prior token while preserving original responsibility', async () => {
  const s = await setup();
  for (const options of [{ recoveryOnly: true }, { recoveryOnly: null },
    { recoveryOnly: 'yes', originalPrincipal: actor }, { originalPrincipal: actor },
    { recoveryOnly: true, originalPrincipal: 'F'.repeat(32) },
    { recoveryOnly: true, originalPrincipal: actor, force: true }]) {
    await assert.rejects(s.original.connect(ROTATED, options));
    assert.equal(s.original.connected, false); assert.equal(s.original.exportReceipt(), s.receipt);
  }
  assert.equal(s.f.calls.length, 0);
});

test('connection intent is captured before hashing and a superseded connect cannot widen recovery', async () => {
  const s = await setup(), gate = deferred(); let first = true;
  const cryptoImpl = { getRandomValues: crypto.getRandomValues.bind(crypto), subtle: {
    digest: async (...args) => { if (first) { first = false; await gate.promise; } return crypto.subtle.digest(...args); },
  } };
  const client = s.make(s.f.fetchImpl, { cryptoImpl }), options = selection();
  const earlier = client.connect(ROTATED, options), failed = assert.rejects(earlier, /superseded|cancelled|changed/i);
  options.recoveryOnly = false; options.originalPrincipal = OTHER;
  assert.equal(client.recoveryOnly, true); assert.equal(client.recoveryPrincipal, actor);
  await restricted(client);
  await client.connect(token); gate.resolve(); await failed;
  assert.equal(client.connected, true); assert.equal(client.recoveryOnly, false);
  await client.restoreReceipt(s.receipt); assert.equal(s.f.calls.length, 0);
});

for (const status of [401, 403, 429, 503]) test('HTTP ' + status + ' leaves recovery unresolved and cannot enable a resend', async () => {
  const s = await setup(), client = s.make(() => Promise.resolve(json({}, status)));
  await client.connect(ROTATED, selection()); await client.restoreReceipt(s.receipt);
  await assert.rejects(client.recover(), error => error.status === status);
  assert.equal(client.exportReceipt(), s.receipt); await restricted(client);
  assert.equal(client.connected, status !== 401);
});

test('malformed and late disconnected lookup replies retain the original exact receipt', async () => {
  const s = await setup(), gate = deferred(), entered = deferred(); let delayed = false;
  const client = s.make(async (url, options) => {
    if (!delayed) return json({ principal_id: actor });
    const response = await s.f.fetchImpl(url, options); entered.resolve();
    await gate.promise; return response;
  });
  await client.connect(ROTATED, selection()); await client.restoreReceipt(s.receipt);
  await assert.rejects(client.recover()); assert.equal(client.exportReceipt(), s.receipt);
  delayed = true; s.f.config.outcome = 'committed';
  const pending = client.recover(), failed = assert.rejects(pending);
  await entered.promise; client.disconnect(); gate.resolve(); await failed;
  assert.equal(client.exportReceipt(), s.receipt); assert.equal(client.connected, false);
});

test('a settled recovery remains restricted to its original key until an explicit reconnect', async () => {
  const a = await setup(), b = await setup(), client = a.make();
  await client.connect(ROTATED, selection()); await client.restoreReceipt(a.receipt);
  a.f.config.outcome = 'committed'; await client.recover();
  await assert.rejects(client.restoreReceipt(b.receipt), /Reconnect explicitly/);
  assert.equal(client.pending, null); assert.equal(client.recoveryOnly, true);
  await client.connect(ROTATED, selection()); await client.restoreReceipt(b.receipt);
  assert.equal(client.pending.key, JSON.parse(b.receipt).key);
});
