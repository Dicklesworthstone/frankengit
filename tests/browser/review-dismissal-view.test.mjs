// Actual client, real WebCrypto and inert DOM/HTTP peers; not a browser or Rust-node campaign.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mountReviewDismissal } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-dismissal-view.mjs';
import { TOKEN, ROTATED, ADMIN, REVIEWER, OTHER, NUMBER, VERSION, MAX, HREF, snapshot, review, page, terminal,
  recovered, response, nativeResponse, deferred, webcrypto } from './review-dismissal-fixtures.mjs';

class Node {
  constructor(tag = 'div') {
    this.tagName = tag; this.children = []; this.listeners = new Map(); this.attributes = new Map(); this.id = '';
    this.value = ''; this.checked = false; this.disabled = false; this.files = []; this.text = '';
  }
  set textContent(value) { this.text = String(value); this.children = []; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
  set innerHTML(_) { throw new Error('Unsafe HTML sink'); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.text = ''; this.children = children; }
  setAttribute(name, value) { assert.equal(/^on/i.test(name), false); this.attributes.set(name, String(value)); }
  addEventListener(name, handler) { const list = this.listeners.get(name) ?? []; list.push(handler); this.listeners.set(name, list); }
  async emit(name, event = {}) {
    event.preventDefault ??= () => { event.defaultPrevented = true; };
    await Promise.all((this.listeners.get(name) ?? []).map(handler => handler(event))); return event;
  }
  all(tag = null) { return this.children.flatMap(child => [...(tag === null || child.tagName === tag ? [child] : []), ...child.all(tag)]); }
}
class Doc {
  constructor() {
    this.main = new Node('main'); this.main.id = 'pr-collaboration';
    this.ordinaryToken = new Node('input'); this.ordinaryToken.id = 'token'; this.ordinaryToken.value = 'ordinary-review-credential'; this.main.append(this.ordinaryToken);
    this.defaultView = new Node('window'); this.defaultView.location = { href: HREF };
    Object.defineProperty(this.defaultView, 'localStorage', { get() { throw new Error('Secret persistence'); } });
  }
  createElement(tag) { return new Node(tag); }
  getElementById(id) { return [this.main, ...this.main.all()].find(node => node.id === id) ?? null; }
}
function ui({ format = 'sha1', sourceOnly = false, respond = () => null } = {}) {
  const doc = new Doc(), calls = [], downloads = [];
  const state = { policy: snapshot(format), reviews: [review(format, { sourceOnly }), review(format, { reviewer: OTHER })] };
  let view;
  view = mountReviewDismissal(doc, { href: HREF, cryptoImpl: webcrypto, downloadImpl: (name, text) => downloads.push({ name, text }),
    fetchImpl: async (url, request) => {
      const call = { url, ...request }; calls.push(call);
      const answer = await respond(call, view.client, state); if (answer !== null && answer !== undefined) return answer;
      if (url.pathname.endsWith('/protection')) return response(state.policy);
      if (url.pathname.endsWith('/reviews')) return nativeResponse(page(state, url.pathname.split('/').at(-2),
        url.searchParams.get('after'), Number(url.searchParams.get('limit'))));
      if (url.pathname.endsWith('/outcomes')) return nativeResponse(recovered(view.client.pending));
      return nativeResponse(terminal(view.client.pending));
    } });
  const node = name => { const value = doc.getElementById(`dismissal-${name}`); assert.ok(value, name); return value; };
  const fire = (name, event = 'click') => node(name).emit(event);
  const connect = async (credential = TOKEN, person = ADMIN, recovering = false) => {
    node('token').value = credential; node('principal').value = person; node('recovery-only').checked = recovering;
    await fire('connection', 'submit');
  };
  const ready = async () => { await connect(); await fire('load'); node('number').value = NUMBER; await fire('selection', 'submit'); };
  const choose = async (index = 0) => node('reviews').all('button')[index].emit('click');
  const stage = async (reason = 'Administrative supersession') => { await choose(); node('reason').value = reason; await fire('reason', 'input'); await fire('draft', 'submit'); };
  const send = async () => { node('confirm').checked = true; await fire('confirm', 'change'); await fire('send'); };
  const importFile = text => {
    const bytes = new TextEncoder().encode(text); node('file').files = [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }];
    return fire('import', 'submit');
  };
  return { doc, calls, downloads, state, client: view.client, node, fire, connect, ready, choose, stage, send, importFile, disconnect: view.disconnect };
}

test('administrator dismissal mounts inertly and never borrows the ordinary review token', async () => {
  const h = ui(); assert.equal(h.calls.length, 0); assert.equal(h.node('load').disabled, true);
  assert.equal(h.node('token').type, 'password'); assert.equal(h.node('token').autocomplete, 'off');
  assert.match(h.doc.main.textContent, /protection-read, reviews-read and protection-write/);
  await h.connect(); assert.equal(h.calls.length, 0); assert.equal(h.node('token').value, '');
  assert.equal(h.doc.ordinaryToken.value, 'ordinary-review-credential');
  assert.equal(h.doc.getElementById('dismissal-epoch'), null);
  await h.fire('load'); assert.equal(h.calls.length, 1); assert.equal(h.calls[0].method, 'GET');
  assert.equal(h.calls[0].headers.Authorization, `Bearer ${TOKEN}`);
  assert.equal(h.node('status').attributes.get('role'), 'status'); assert.equal(h.doc.main.textContent.includes(TOKEN), false);
});
for (const format of ['sha1', 'sha256']) for (const sourceOnly of [true, false]) {
  test(`${format} ${sourceOnly ? 'source-only' : 'candidate'}: choose, reason, exact preview and separate send confirmation`, async () => {
    const h = ui({ format, sourceOnly }); await h.ready();
    assert.equal(h.calls[1].url.searchParams.get('expected_head'), h.state.policy.source_head);
    assert.equal(h.node('prepare').disabled, true); await h.stage('<script>literal reason</script>\u202e');
    assert.ok(h.client.pending); assert.equal(h.calls.length, 2); assert.equal(h.node('send').disabled, true);
    const original = h.client.pending.intent;
    assert.equal(original.expectedPolicyEpoch, h.state.policy.policy_epoch);
    assert.equal(original.review.version, VERSION); assert.equal(original.review.subject.policy_epoch, '1');
    assert.ok(h.node('pending').textContent.includes(`Current authorization policy epoch: ${h.state.policy.policy_epoch}`));
    assert.ok(h.node('pending').textContent.includes(`Reviewer: ${REVIEWER}`));
    assert.match(h.node('pending').textContent, /byte-only reference/);
    assert.match(h.node('pending').textContent, /<script>literal reason<\/script>\\u\{202e\}/);
    assert.equal(h.node('reason').disabled, true); assert.equal(h.node('load').disabled, true);
    await h.fire('send'); assert.equal(h.calls.length, 2);
    h.node('reason').value = 'edited after preparation'; h.node('number').value = '17';
    await h.send(); assert.equal(h.calls.length, 3); assert.equal(h.calls[2].body, original.body);
    assert.equal(h.calls[2].headers['Idempotency-Key'], original.key);
    assert.equal(h.client.pending, null); assert.equal(h.node('snapshot').textContent, '');
    assert.match(h.node('status').textContent, /Canonical committed/); assert.ok(h.node('status').textContent.includes(MAX));
  });
}
test('retracted reviews and exhausted streams are visible but cannot be selected', async () => {
  const h = ui();
  Object.assign(h.state.reviews[0], { decision: 'withdraw', freshness: 'withdrawn' });
  Object.assign(h.state.reviews[1], { decision: 'dismiss', freshness: 'dismissed', actor: ADMIN, dismissal_policy_epoch: '2' });
  const exhausted = review('sha1', { reviewer: 'd'.repeat(32) }); exhausted.version = MAX; h.state.reviews.push(exhausted);
  await h.ready();
  assert.equal(h.node('reviews').all('button').every(button => button.disabled), true);
  await h.choose(); assert.equal(h.node('selected').textContent, ''); assert.equal(h.node('prepare').disabled, true);
  assert.ok(h.node('reviews').textContent.includes(`Already dismissed by ${ADMIN}`));
  assert.equal(h.client.pending, null); assert.equal(h.calls.length, 2);
});
test('review paging clears the previous choice and retains the policy head and original PR number', async () => {
  const h = ui();
  h.state.reviews = Array.from({ length: 21 }, (_, i) => review('sha1', { reviewer: (i + 1).toString(16).padStart(32, '0') }));
  await h.ready(); await h.choose(); const oldButton = h.node('reviews').all('button')[0];
  assert.ok(h.node('selected').textContent); h.node('number').value = '17'; await h.fire('next');
  assert.equal(h.node('selected').textContent, ''); assert.equal(h.node('reason').value, '');
  assert.equal(h.calls[2].url.pathname, `/team/repo.git/api/v1/pulls/${NUMBER}/reviews`);
  assert.equal(h.calls[2].url.searchParams.get('expected_head'), h.state.policy.source_head);
  await oldButton.emit('click'); assert.equal(h.node('selected').textContent, '');
  await h.choose(); assert.ok(h.node('selected').textContent.includes(h.state.reviews[20].reviewer));
  assert.equal(h.node('next').disabled, true);
});
test('ambiguous submission freezes selection and preview while explicit retry keeps the original request', async () => {
  let lost = true;
  const h = ui({ respond: call => {
    if (call.url.pathname.endsWith('/dismiss') && lost) { lost = false; throw new Error('lost terminal'); }
    return null;
  } });
  await h.ready(); await h.stage(); const saved = h.client.pending.intent; await h.send();
  assert.match(h.node('status').textContent, /Outcome remains unknown/); assert.equal(h.node('confirm').checked, false);
  for (const name of ['load', 'number', 'reviews-load', 'next', 'reason', 'prepare', 'discard']) assert.equal(h.node(name).disabled, true, name);
  h.state.policy.policy_epoch = '2'; h.state.reviews[0].version = '1';
  await h.fire('load'); await h.fire('selection', 'submit'); await h.choose(1);
  assert.deepEqual(h.client.pending.intent, saved); assert.equal(h.calls.length, 3);
  await h.send(); assert.equal(h.calls[3].body, h.calls[2].body);
  assert.equal(h.calls[3].headers['Idempotency-Key'], h.calls[2].headers['Idempotency-Key']);
});
test('downloaded receipt restores into rotated-credential recovery mode without sending or reading policy', async () => {
  const a = ui(); await a.ready(); await a.stage(); await a.fire('export');
  assert.equal(a.downloads[0].name, 'frankengit-review-dismissal-recovery.json');
  assert.equal(a.downloads[0].text.includes(TOKEN), false); assert.equal(a.node('discard').disabled, true);
  const b = ui(); await b.connect(ROTATED, ADMIN, true); await b.importFile(a.downloads[0].text);
  assert.ok(b.client.pending); assert.equal(b.calls.length, 0); assert.equal(b.node('send').disabled, true);
  assert.equal(b.node('load').disabled, true); await b.send(); assert.equal(b.calls.length, 0);
  await b.fire('recover'); assert.equal(b.calls.length, 1); assert.equal(b.calls[0].url.pathname, '/team/repo.git/api/v1/outcomes');
  assert.equal(b.calls[0].body, undefined); assert.equal(b.calls[0].headers.Authorization, `Bearer ${ROTATED}`);
  assert.match(b.node('status').textContent, /Canonical committed/);
});
test('disconnect and pagehide clear private inputs but preserve the original receipt responsibility', async () => {
  const h = ui(); await h.ready(); await h.stage(); const original = h.client.pending.intent;
  const unload = await h.doc.defaultView.emit('beforeunload'); assert.equal(unload.defaultPrevented, true);
  h.node('token').value = 'unsubmitted secret'; await h.doc.defaultView.emit('pagehide');
  assert.equal(h.client.connected, false); assert.equal(h.node('reason').value, ''); assert.equal(h.node('token').value, '');
  assert.equal(h.node('principal').value, ''); assert.equal(h.node('reviews').textContent, ''); assert.equal(h.node('snapshot').textContent, '');
  assert.deepEqual(h.client.pending.intent, original); assert.equal(h.node('export').disabled, false);
  await h.fire('export'); assert.equal(JSON.parse(h.downloads[0].text).intent.key, original.key);
  assert.equal(h.doc.ordinaryToken.value, 'ordinary-review-credential');
});
test('nonadministrator membership and revoked credentials leave no actionable review selection', async () => {
  const outsider = ui(); outsider.state.policy.policy.administrators = [OTHER]; await outsider.connect(); await outsider.fire('load');
  assert.equal(outsider.node('reviews-load').disabled, true); outsider.node('number').value = NUMBER;
  await outsider.fire('selection', 'submit'); assert.equal(outsider.calls.length, 1); assert.equal(outsider.client.pending, null);
  const revoked = ui({ respond: call => call.url.pathname.endsWith('/dismiss') ? new Response('', { status: 401 }) : null });
  await revoked.ready(); await revoked.stage(); await revoked.send(); assert.equal(revoked.client.connected, false);
  assert.equal(revoked.node('reviews').textContent, ''); assert.equal(revoked.node('selected').textContent, '');
  assert.ok(revoked.client.pending); assert.match(revoked.node('status').textContent, /Outcome remains unknown/);
});
test('file bounds precede reading, and a disconnect during import cannot restore a stale action', async () => {
  const source = ui(); await source.ready(); await source.stage(); await source.fire('export');
  const target = ui(); await target.connect(); let read = false;
  target.node('file').files = [{ size: 2 * 1024 * 1024 + 1, async arrayBuffer() { read = true; throw new Error('should not read'); } }];
  await target.fire('import', 'submit'); assert.equal(read, false); assert.equal(target.client.pending, null);
  const delayed = deferred(), bytes = new TextEncoder().encode(source.downloads[0].text);
  target.node('file').files = [{ size: bytes.length, arrayBuffer: () => delayed.promise }];
  const importing = target.fire('import', 'submit'); target.disconnect(); delayed.resolve(bytes.buffer); await importing;
  assert.equal(target.client.pending, null); assert.equal(target.calls.length, 0); assert.equal(target.node('selected').textContent, '');
});
