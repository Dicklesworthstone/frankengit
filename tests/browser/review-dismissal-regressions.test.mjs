// Real shared browser client and WebCrypto with native-schema HTTP fixtures.
// These transport regressions do not establish native admission or CAS behavior.
import test from 'node:test';
import assert from 'node:assert/strict';
import { TOKEN, ADMIN, REVIEWER, OTHER, NUMBER, VERSION, harness, terminal, page, wire, deferred } from './review-dismissal-fixtures.mjs';

// Yield bytes, then withhold EOF. Resolve `reading` only after the client has
// consumed the first chunk and is waiting for another. Cleanup deliberately
// never settles: local cancellation must not wait for an uncooperative peer.
function unfinishedResponse(value, reading, completeJson = false) {
  const bytes = new TextEncoder().encode(wire(value));
  let sent = false, cancellations = 0;
  const body = new ReadableStream({
    pull(controller) {
      if (!sent) {
        sent = true;
        controller.enqueue(completeJson ? bytes : bytes.slice(0, Math.floor(bytes.length / 2)));
      } else reading.resolve();
    },
    cancel() { cancellations++; return new Promise(() => {}); },
  });
  return {
    response: new Response(body, { headers: { 'Content-Type': 'application/json' } }),
    cancellations: () => cancellations,
  };
}

for (const format of ['sha1', 'sha256']) {
  test(`${format}: disconnect during dismissal response bytes preserves the original request for an explicit restored retry`, { timeout: 5000 }, async () => {
    const reading = deferred(); let stalled;
    const source = harness({ format, respond: (call, client) => {
      if (!call.url.pathname.endsWith('/dismiss')) return null;
      stalled = unfinishedResponse(terminal(client.pending), reading);
      return stalled.response;
    } });
    await source.ready(); const original = await source.stage();
    const stopped = assert.rejects(source.client.send(), error => error.outcomeUnknown === true);
    await reading.promise;
    assert.equal(source.client.busy, true);
    source.client.disconnect();
    await stopped;
    assert.equal(stalled.cancellations(), 1);
    assert.equal(source.client.busy, false);
    assert.equal(source.client.connected, false);
    assert.equal(source.client.observed, null);
    assert.equal(source.client.reviewPage, null);
    assert.equal(source.client.pending.sent, true);
    assert.deepEqual(source.client.pending.intent, original.intent);
    assert.throws(() => source.client.discardUnsent(), /never-sent/);

    const receipt = source.client.exportReceipt(), restored = harness({ format });
    // A subsequent policy removes this administrator and the reviewer casts a
    // new vote. Recovery of the old request must not first read or rebind either.
    restored.state.policy.policy_epoch = String(BigInt(original.intent.source.epoch) + 1n);
    restored.state.policy.source_head = `alg:2:${'8'.repeat(64)}`;
    restored.state.policy.policy.administrators = [OTHER];
    restored.state.reviews[0].version = String(BigInt(VERSION) + 1n);
    restored.state.reviews[0].decision = 'request-changes';
    restored.state.reviews[0].subject.source_tip = 'f'.repeat(format === 'sha1' ? 40 : 64);
    await restored.client.connect(TOKEN, ADMIN);
    await restored.client.restoreReceipt(receipt);
    assert.equal(restored.calls.length, 0);
    assert.deepEqual(restored.client.pending.intent, original.intent);
    const result = await restored.client.send();
    assert.equal(result.outcome, 'committed');
    assert.equal(restored.calls.length, 1);
    const retry = restored.calls[0], first = source.calls.at(-1);
    assert.equal(retry.method, 'POST');
    assert.equal(retry.url.pathname, `/team/repo.git/api/v1/pulls/${NUMBER}/reviews/dismiss`);
    assert.equal(retry.body, first.body);
    assert.deepEqual(retry.headers, first.headers);
    assert.equal(restored.client.pending, null);
  });
}

test('disconnect after review-page bytes begin cannot repopulate a cleared administrator snapshot', { timeout: 5000 }, async () => {
  const reading = deferred(); let pause = false, stalled;
  const h = harness({ respond: (call, _client, state) => {
    if (!pause || !call.url.pathname.endsWith('/reviews')) return null;
    stalled = unfinishedResponse(page(state), reading);
    return stalled.response;
  } });
  await h.ready(); pause = true;
  const stopped = assert.rejects(h.client.loadReviews(NUMBER));
  await reading.promise;
  h.client.disconnect(); await stopped;
  assert.equal(stalled.cancellations(), 1);
  assert.equal(h.client.busy, false);
  assert.equal(h.client.connected, false);
  assert.equal(h.client.observed, null);
  assert.equal(h.client.reviewPage, null);
  assert.equal(h.client.pending, null);
  assert.equal(h.calls.every(call => call.method === 'GET'), true);
});

test('a complete-looking dismissal terminal remains uncertain until EOF and the body deadline retains its receipt', { timeout: 5000 }, async () => {
  const reading = deferred(); let stalled;
  const h = harness({ timeoutMs: 100, respond: (call, client) => {
    if (!call.url.pathname.endsWith('/dismiss')) return null;
    stalled = unfinishedResponse(terminal(client.pending), reading, true);
    return stalled.response;
  } });
  await h.ready(); const original = await h.stage();
  const stopped = assert.rejects(h.client.send(), error => error.outcomeUnknown === true);
  await reading.promise;
  assert.equal(h.client.busy, true);
  assert.deepEqual(h.client.pending.intent, original.intent);
  await stopped;
  assert.equal(stalled.cancellations(), 1);
  assert.equal(h.client.busy, false);
  assert.equal(h.client.connected, true);
  assert.deepEqual(h.client.pending.intent, original.intent);
  const saved = JSON.parse(h.client.exportReceipt());
  assert.equal(saved.intent.key, original.intent.key);
  assert.equal(saved.intent.body, original.intent.body);
  assert.equal(h.calls.length, 3);
  // Only an explicit outcome query settles the retained original transaction.
  assert.equal((await h.client.recover()).outcome, 'committed');
  assert.equal(h.calls.length, 4);
  assert.equal(h.calls[3].url.pathname, '/team/repo.git/api/v1/outcomes');
  assert.equal(h.calls[3].headers['Idempotency-Key'], original.intent.key);
  assert.equal(h.calls[3].body, undefined);
  assert.equal(h.client.pending, null);
});

test('a valid receipt from another policy administrator cannot transfer the original actor', async () => {
  const source = harness(); source.state.policy.policy.administrators = [ADMIN, OTHER];
  await source.client.connect(TOKEN, OTHER);
  await source.client.load(); await source.client.loadReviews(NUMBER);
  await source.client.stageDismissal(REVIEWER, VERSION, source.client.observed.epoch, 'Other administrator request');
  const receipt = source.client.exportReceipt();
  assert.equal(JSON.parse(receipt).intent.principal, OTHER);
  const target = harness();
  await target.client.connect(TOKEN, ADMIN);
  await assert.rejects(target.client.restoreReceipt(receipt), /another route, principal or credential/);
  assert.equal(target.client.pending, null);
  assert.equal(target.calls.length, 0);
  await target.client.connect(TOKEN, OTHER);
  await target.client.restoreReceipt(receipt);
  assert.equal(target.calls.length, 0);
  assert.equal(target.client.pending.intent.principal, OTHER);
  assert.equal((await target.client.recover()).principal, OTHER);
  assert.equal(target.calls.length, 1);
  assert.equal(target.calls[0].url.pathname, '/team/repo.git/api/v1/outcomes');
});
