// Client state-machine tests against native-schema peers, not a native authorization proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import { reviewDismissalJson } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-actions.mjs';
import { harness as protectionHarness, policy } from './protection-fixtures.mjs';
import { harness, TOKEN, ROTATED, ADMIN, REVIEWER, OTHER, MAX, NUMBER, VERSION, page, terminal,
  recovered, nativeResponse, deferred } from './review-dismissal-fixtures.mjs';

for (const format of ['sha1', 'sha256']) for (const sourceOnly of [true, false]) {
  test(`${format} ${sourceOnly ? 'source-only' : 'candidate'}: exact stale review, actor and epochs survive publication`, async () => {
    const h = harness({ format, sourceOnly }); await h.ready();
    const pending = await h.stage('Review superseded 🦀\n');
    assert.equal(h.calls.length, 2); assert.equal(pending.intent.principal, ADMIN);
    assert.equal(pending.intent.review.reviewer, REVIEWER); assert.equal(pending.intent.review.version, VERSION);
    const form = new URLSearchParams(pending.intent.body);
    assert.equal(form.get('review_version'), VERSION); assert.equal(form.get('pull_request_version'), '9007199254740998');
    assert.equal(form.get('policy_epoch'), '1'); assert.equal(form.get('expected_policy_epoch'), '9007199254740993');
    assert.equal(form.get('source_ref_hex'), h.state.reviews[0].subject.source_ref_hex);
    assert.equal(form.has('candidate_commit'), !sourceOnly); assert.equal(form.has('merge_base'), !sourceOnly);
    for (const field of ['actor', 'principal', 'expected_version', 'bundle', 'method', 'source_ref']) assert.equal(form.has(field), false);
    pending.intent.body = 'forged'; pending.intent.review.subject.policy_epoch = MAX;
    assert.notEqual(h.client.pending.intent.body, 'forged');
    const result = await h.client.send(); assert.equal(result.outcome, 'committed'); assert.equal(result.sequence, MAX);
    assert.equal(result.principal, ADMIN); assert.equal(result.reviewer, REVIEWER); assert.equal(result.deliveryAcknowledged, null);
    assert.equal(h.client.pending, null); assert.equal(h.client.observed, null); assert.equal(h.client.reviewPage, null);
    const sent = h.calls[2]; assert.equal(sent.url.pathname, `/team/repo.git/api/v1/pulls/${NUMBER}/reviews/dismiss`);
    assert.equal(sent.method, 'POST'); assert.equal(sent.headers['Content-Type'], 'application/x-www-form-urlencoded');
    assert.equal(sent.headers.Authorization, `Bearer ${TOKEN}`); assert.equal(sent.credentials, 'omit');
    assert.equal(sent.redirect, 'error'); assert.equal(sent.mode, 'same-origin'); assert.equal(sent.referrerPolicy, 'no-referrer');
    assert.ok(sent.headers['Idempotency-Key'].startsWith('fgdr1-')); assert.equal(sent.body, form.toString());
    await assert.rejects(h.client.stageDismissal(REVIEWER, VERSION, '9007199254740993', 'requires a new observation'), /Load/);
  });
}
test('MAX policy and old PR counters are valid; MAX review predecessor and noncanonical counters refuse', async () => {
  const h = harness(); h.state.policy.version = MAX; h.state.policy.policy_epoch = MAX;
  h.state.reviews[0].subject.pull_request_version = MAX; h.state.reviews[0].subject.policy_epoch = MAX;
  h.state.reviews[0].version = String(BigInt(MAX) - 1n); await h.ready();
  const pending = await h.client.stageDismissal(REVIEWER, String(BigInt(MAX) - 1n), MAX, 'at the final predecessor');
  assert.equal(new URLSearchParams(pending.intent.body).get('expected_policy_epoch'), MAX);
  assert.equal(new URLSearchParams(pending.intent.body).get('pull_request_version'), MAX);
  await h.client.send();
  const exhausted = harness(); exhausted.state.reviews[0].version = MAX; await exhausted.ready();
  await assert.rejects(exhausted.client.stageDismissal(REVIEWER, MAX, exhausted.client.observed.epoch, 'cannot advance'));
  for (const invalid of [0, 1, '0', '01', '1e3', '-1', '18446744073709551616']) {
    await assert.rejects(exhausted.client.loadReviews(invalid));
  }
  for (const invalid of ['{"version":18446744073709551616}', '{"version":-0}', '{"version":1e3}', '{"limit":9007199254740993}']) {
    assert.throws(() => reviewDismissalJson(new TextEncoder().encode(invalid)));
  }
  assert.equal(reviewDismissalJson(new TextEncoder().encode(`{"version":${MAX}}`)).version, MAX);
});
test('administrator membership and independently granted reads are required before selecting a review', async () => {
  const outsider = harness(); outsider.state.policy.policy.administrators = [OTHER];
  await outsider.client.connect(TOKEN, ADMIN); await outsider.client.load();
  await assert.rejects(outsider.client.loadReviews(NUMBER), /not an administrator/); assert.equal(outsider.calls.length, 1);
  const absent = harness(); Object.assign(absent.state.policy, { version: '0', installed: false, enabled: false, policy: null });
  await absent.client.connect(TOKEN, ADMIN); await absent.client.load();
  await assert.rejects(absent.client.loadReviews(NUMBER), /installed/); assert.equal(absent.calls.length, 1);
  for (const suffix of ['/protection', '/reviews']) {
    const denied = harness({ respond: call => call.url.pathname.endsWith(suffix) ? new Response('', { status: 403 }) : null });
    await assert.rejects(denied.ready(), error => error.status === 403); assert.equal(denied.client.reviewPage, null);
    assert.equal(denied.calls.some(call => call.method === 'POST'), false);
  }
});
test('review pages are pinned, ordered, bounded and cannot refresh the old subject', async () => {
  for (const change of [p => { p.snapshot_token = `alg:2:${'7'.repeat(64)}`; }, p => { p.policy_epoch = '1'; },
    p => { p.repository_incarnation = 'f'.repeat(32); }, p => { p.number = '1'; }, p => { p.limit = 1; },
    p => { p.reviews.reverse(); }, p => { p.reviews.push(p.reviews[0]); }, p => { p.next_after = OTHER; },
    p => { p.reviews[0].subject.source_ref = 'refs/heads/forged'; }, p => { p.reviews[0].freshness = 'current'; },
    p => { p.merge_authorized = true; }, p => { p.reviews[0].candidate.merge_base = null; }]) {
    const h = harness({ respond: (call, client, state) => {
      if (!call.url.pathname.endsWith('/reviews')) return null;
      const reply = page(state); change(reply); return nativeResponse(reply);
    } });
    await assert.rejects(h.ready()); assert.equal(h.client.reviewPage, null); assert.equal(h.calls.length, 2);
  }
  const h = harness(); await h.client.connect(TOKEN, ADMIN); const source = await h.client.load();
  const first = await h.client.loadReviews(NUMBER, { limit: 1 }); assert.equal(first.nextAfter, REVIEWER);
  const second = await h.client.loadReviews(NUMBER, { after: first.nextAfter, limit: 1 });
  assert.equal(second.nextAfter, null); assert.equal(second.reviews[0].reviewer, OTHER);
  for (const call of h.calls.slice(1)) assert.equal(call.url.searchParams.get('expected_head'), source.head);
  await assert.rejects(h.client.loadReviews(NUMBER, { after: REVIEWER, limit: 1 }), /original pinned/);
  await assert.rejects(h.client.stageDismissal(REVIEWER, VERSION, source.epoch, 'outside this page'), /shown on this page/);
});
test('already withdrawn/dismissed reviews cannot become another administrative dismissal', async () => {
  for (const decision of ['withdraw', 'dismiss']) {
    const h = harness(); Object.assign(h.state.reviews[0], { decision, freshness: decision === 'withdraw' ? 'withdrawn' : 'dismissed' });
    if (decision === 'dismiss') Object.assign(h.state.reviews[0], { actor: ADMIN, dismissal_policy_epoch: '2' });
    await h.ready(); await assert.rejects(h.stage(), /already retracted/); assert.equal(h.calls.length, 2);
  }
});
test('lost replies retain the exact body and key across newer policy, review and PR snapshots', async () => {
  let attempted = false;
  const h = harness({ respond: call => {
    if (call.url.pathname.endsWith('/dismiss') && !attempted) { attempted = true; throw new Error('lost response'); }
    return null;
  } });
  await h.ready(); const saved = await h.stage(); await assert.rejects(h.client.send(), error => error.outcomeUnknown);
  h.state.policy.policy_epoch = '9007199254740994'; h.state.policy.source_head = `alg:2:${'9'.repeat(64)}`;
  h.state.reviews[0].version = '9007199254741001'; h.state.reviews[0].subject.source_tip = 'f'.repeat(40);
  await assert.rejects(h.client.load(), /original dismissal/);
  await assert.rejects(h.client.loadReviews(NUMBER), /original dismissal/);
  await assert.rejects(h.stage('different reason'), /original dismissal/);
  assert.throws(() => h.client.discardUnsent(), /never-sent/);
  assert.equal(h.calls.length, 3); assert.deepEqual(h.client.pending.intent, saved.intent);
  await h.client.send(); assert.equal(h.calls[3].body, h.calls[2].body);
  assert.equal(h.calls[3].headers['Idempotency-Key'], h.calls[2].headers['Idempotency-Key']);
});
test('cross-mode operations and receipts are rejected; rotated credentials recover without resend', async () => {
  const a = harness(); await a.ready(); await a.stage(); const saved = a.client.exportReceipt();
  assert.equal(saved.includes(TOKEN), false); assert.throws(() => a.client.discardUnsent(), /never-exported/);
  await assert.rejects(a.client.stage(policy()), /cannot replace/);
  const ordinary = protectionHarness(); await ordinary.ready();
  await assert.rejects(ordinary.client.restoreReceipt(saved)); await assert.rejects(ordinary.client.loadReviews(NUMBER));
  await assert.rejects(ordinary.client.stageDismissal(REVIEWER, VERSION, '1', 'no ordinary route'));
  await ordinary.client.stage(policy()); const replacement = ordinary.client.exportReceipt();
  const b = harness(); await b.client.connect(ROTATED, ADMIN, { recoveryOnly: true });
  await assert.rejects(b.client.restoreReceipt(replacement)); assert.equal(b.client.pending, null); assert.equal(b.calls.length, 0);
  await b.client.restoreReceipt(saved); assert.equal(b.calls.length, 0);
  await assert.rejects(b.client.send(), /recovery-only/); await assert.rejects(b.client.load(), /recovery-only/);
  await assert.rejects(b.client.loadReviews(NUMBER), /recovery-only/); await assert.rejects(b.client.stageDismissal(REVIEWER, VERSION, '1', 'no'), /recovery-only/);
  const result = await b.client.recover(); assert.equal(result.outcome, 'committed'); assert.equal(b.calls.length, 1);
  assert.equal(b.calls[0].url.pathname, '/team/repo.git/api/v1/outcomes'); assert.equal(b.calls[0].body, undefined);
  assert.equal(b.calls[0].headers.Authorization, `Bearer ${ROTATED}`);
  assert.equal(b.calls[0].headers['Idempotency-Key'], JSON.parse(saved).intent.key);
});
test('import refuses forged coordinates, actor, resource fields or bytes without doing network work', async () => {
  const source = harness(); await source.ready(); await source.stage(); const saved = JSON.parse(source.client.exportReceipt());
  for (const edit of [i => { i.principal = OTHER; }, i => { i.fingerprint = 'f'.repeat(64); },
    i => { i.origin = 'https://foreign.example'; }, i => { i.route = '/other.git'; },
    i => { i.source.scope.incarnation = 'f'.repeat(32); }, i => { i.source.policy.administrators = [OTHER]; },
    i => { i.source.override = true; }, i => { i.expectedPolicyEpoch = '1'; }, i => { i.number = '1'; },
    i => { i.review.reviewer = OTHER; }, i => { i.review.subject.policy_epoch = '2'; },
    i => { i.review.subject.pull_request_version = 2; }, i => { i.review.version = MAX; },
    i => { i.review.candidate = null; }, i => { delete i.review.candidate.merge_base; },
    i => { i.reason = 'changed'; }, i => { i.reason = '\0'; }, i => { i.actor = OTHER; },
    i => { i.bundle = 'untrusted'; }, i => { i.body += '&force=true'; }, i => { i.key += '-changed'; }]) {
    const changed = structuredClone(saved); edit(changed.intent);
    const target = harness(); await target.client.connect(TOKEN, ADMIN);
    await assert.rejects(target.client.restoreReceipt(JSON.stringify(changed)));
    assert.equal(target.client.pending, null); assert.equal(target.calls.length, 0);
  }
  const restored = harness(); await restored.client.connect(TOKEN, ADMIN); await restored.client.restoreReceipt(JSON.stringify(saved));
  assert.equal(restored.calls.length, 0); assert.deepEqual(restored.client.pending.intent, saved.intent);
  await restored.client.send(); assert.equal(restored.calls[0].body, saved.intent.body);
});
test('every immediate terminal is checked against the complete immutable dismissal before clearing pending', async () => {
  for (const edit of [r => { r.type = 'candidate_review_publication'; }, r => { r.action = 'withdraw'; },
    r => { r.principal_id = OTHER; }, r => { r.reviewer = ADMIN; }, r => { r.dismissal_policy_epoch = '1'; },
    r => { r.review_expected_version = '1'; }, r => { r.subject.pull_request_version = '1'; },
    r => { r.subject.policy_epoch = '2'; }, r => { r.subject.source_tip = 'f'.repeat(40); },
    r => { r.candidate_commit = null; }, r => { r.merge_base = 'f'.repeat(40); }, r => { r.reason = 'changed'; },
    r => { r.required_reviewers = []; }, r => { r.decision_sequence = '0'; }, r => { r.repository_incarnation = 'f'.repeat(32); },
    r => { r.delivery_acknowledged = true; }, r => { r.refusal_code = 'EvidenceStale'; }]) {
    const h = harness({ respond: (call, client) => {
      if (!call.url.pathname.endsWith('/dismiss')) return null;
      const reply = terminal(client.pending); edit(reply); return nativeResponse(reply);
    } });
    await h.ready(); const original = await h.stage();
    await assert.rejects(h.client.send(), error => error.outcomeUnknown);
    assert.deepEqual(h.client.pending.intent, original.intent); assert.equal(h.calls.length, 3);
  }
  const refused = harness({ respond: (call, client) => call.url.pathname.endsWith('/dismiss') ? nativeResponse(terminal(client.pending, 'refused'), 409) : null });
  await refused.ready(); await refused.stage(); assert.equal((await refused.client.send()).outcome, 'refused'); assert.equal(refused.client.pending, null);
});
test('unknown outcomes keep the original key and prior transaction identity cannot regress', async () => {
  let state = 'key_not_observed', corrupt = false;
  const h = harness({ respond: (call, client) => {
    if (!call.url.pathname.endsWith('/outcomes')) return null;
    const reply = recovered(client.pending, state); if (corrupt) reply.transaction.seal_id = 'different-seal'; return nativeResponse(reply);
  } });
  await h.ready(); const original = await h.stage(); assert.equal((await h.client.recover()).terminal, false);
  state = 'undecided'; assert.equal((await h.client.recover()).terminal, false);
  corrupt = true; await assert.rejects(h.client.recover(), /seal regressed/);
  assert.deepEqual(h.client.pending.intent, original.intent); corrupt = false; state = 'committed';
  assert.equal((await h.client.recover()).outcome, 'committed');
  assert.equal(h.calls.slice(2).every(call => call.body === undefined && call.headers['Idempotency-Key'] === original.intent.key), true);
});
test('revocation and disconnect preserve pending responsibility while clearing review evidence', async () => {
  let denied = true;
  const h = harness({ respond: call => denied && call.url.pathname.endsWith('/dismiss') ? new Response('', { status: 401 }) : null });
  await h.ready(); const original = await h.stage(); await assert.rejects(h.client.send(), error => error.outcomeUnknown && error.status === 401);
  assert.equal(h.client.connected, false); assert.equal(h.client.observed, null); assert.equal(h.client.reviewPage, null);
  assert.deepEqual(h.client.pending.intent, original.intent);
  await assert.rejects(h.client.connect(TOKEN, OTHER), /another principal/);
  await assert.rejects(h.client.connect(ROTATED, ADMIN), /Original protection credential/);
  denied = false; await h.client.connect(TOKEN, ADMIN); await h.client.send();
  assert.equal(h.calls.at(-1).headers['Idempotency-Key'], original.intent.key);
});
test('16KiB escaped and multibyte reasons round-trip; over-limit and blank reasons never dispatch', async () => {
  for (const reason of ['\t'.repeat(16383) + 'x', '🦀'.repeat(4096), '\ufeff']) {
    const h = harness(); await h.ready(); await h.stage(reason); await h.client.send();
    assert.equal(new URLSearchParams(h.calls[2].body).get('reason'), reason);
  }
  const h = harness(); await h.ready();
  for (const reason of [' ', '\u0085', '\0', 'x'.repeat(16385), '🦀'.repeat(4097)]) await assert.rejects(h.stage(reason));
  assert.equal(h.calls.length, 2); assert.equal(h.client.pending, null);
});
test('late reads after disconnect cannot restore an administrator view', async () => {
  const delayed = deferred(); let waiting = false;
  const h = harness({ respond: call => waiting && call.url.pathname.endsWith('/reviews') ? delayed.promise : null });
  await h.ready(); waiting = true; const pending = h.client.loadReviews(NUMBER); h.client.disconnect();
  delayed.resolve(nativeResponse(page(h.state))); await assert.rejects(pending);
  assert.equal(h.client.reviewPage, null); assert.equal(h.client.observed, null); assert.equal(h.client.connected, false);
});
