// DOM/Response doubles and real WebCrypto test view lifecycle, not native authority.
import nodeTest from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Element } from './search-dom-fixture.mjs';
import { NotificationClient, DiscussionNotificationClient, PullRequestNotificationClient } from '../../crates/fgit-node/src/smart_http/server/browser/notifications.mjs';
import { mountNotificationInbox } from '../../crates/fgit-node/src/smart_http/server/browser/notifications-view.mjs';

for (const kind of ['issue', 'discussion', 'pull_request']) {
  const test = (name, ...args) => nodeTest(kind + ': ' + name, ...args);
  const Client = ({ issue: NotificationClient, discussion: DiscussionNotificationClient, pull_request: PullRequestNotificationClient })[kind];
  const versionField = ({ issue: 'issue_version', discussion: 'discussion_version', pull_request: 'activity_version' })[kind];
  const pageName = ({ issue: 'notifications', discussion: 'discussion-notifications', pull_request: 'pull-notifications' })[kind];
  const responseType = suffix => (kind === 'issue' ? 'notification' : kind + '_notification') + '_' + suffix;
  const href = 'https://forge.example/repo.git/ui/' + pageName + '/';
  const token = 'c'.repeat(64), head = `alg:2:${'b'.repeat(64)}`;
  const ids = { schema_version: 1, tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32),
    principal_id: '3'.repeat(32), repository_incarnation: '4'.repeat(32), ...(kind === 'issue' ? {} : { target_kind: kind }) };
  const row = { number: 7, [versionField]: 4, title: 'Private issue 雪 <script>inert</script>', state: 'open',
    preference_version: 2, mode: 'automatic', read_through: 1, latest_other_version: 3,
    unread: true, reasons: ['author', 'participant'] };
  const page = { ...ids, type: responseType('page'), snapshot_token: head,
    source_positions: { authority_head_generation: 9, forge_position_root: `alg:2:${'5'.repeat(64)}`,
      outbox_root: `alg:2:${'6'.repeat(64)}`, complete: true },
    after: 0, limit: 20, unread_only: false, include_muted: false, next_after: null, threads: [row] };
  const terminal = { ...ids, type: responseType('publication'), number: 7, expected_version: 2,
    action: 'read', tx_id: 'notification-tx', outcome: 'committed', decision_sequence: 10,
    repository_commit_id: 'notification-rcr', refusal_record_id: null, refusal_code: null, delivery_acknowledged: null };
  const json = (value, status = 200) => new Response(JSON.stringify(value), { status,
    headers: { 'Content-Type': 'application/json' } });
  const settle = async () => { for (let i = 0; i < 4; i += 1) await new Promise(setImmediate); };
  class ViewElement extends Element {
    querySelectorAll(selector) { assert.equal(selector, 'button'); return this.descendants().filter(child => child.tagName === 'BUTTON'); }
    fire(name, event = { preventDefault() {} }) { return Promise.all((this.listeners.get(name) ?? []).map(fn => fn(event))); }
  }
  function harness(respond = () => json(page), cryptoImpl = webcrypto) {
    const html = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/' + pageName + '.html', import.meta.url), 'utf8');
    const elements = new Map();
    const document = { getElementById: id => elements.get(id), createElement: tag => new ViewElement(tag, document) };
    document.defaultView = new ViewElement('window', document);
    for (const match of html.matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>/g)) {
      const element = document.createElement(match[1]); element.id = match[2]; element.checked = false;
      element.files = []; element.hidden = /\bhidden\b/.test(match[0]); elements.set(element.id, element);
    }
    const calls = [], client = new Client({ href, cryptoImpl, fetchImpl: (url, init) => {
      const call = { url: String(url), ...init }; calls.push(call); return respond(call, calls.length);
    } });
    // Observe real operations because the existing submit listeners return void.
    // No client result, hash, binding, permission or terminal is fabricated here.
    const observe = name => {
      const original = client[name].bind(client);
      client[name] = (...args) => { observed[name] = original(...args); return observed[name]; };
    };
    const observed = {};
    observe('connect'); observe('read');
    const mounted = mountNotificationInbox({ document, href, client });
    const get = id => document.getElementById(id);
    return { ...mounted, calls, get, lifecycle: document.defaultView, observed,
      async connect() {
        get('inbox-token').value = token; const submitted = get('inbox-connect').fire('submit');
        await observed.connect; await observed.read.catch(() => {}); await submitted; await settle();
      },
      async refresh() {
        const submitted = get('inbox-filters').fire('submit');
        await observed.read.catch(() => {}); await submitted; await settle();
      },
    };
  }
  async function prepare(client) { await client.stage(7, 2, 'read', { read_through: 4 }); }
  async function savedReceipt() {
    const client = new Client({ href, cryptoImpl: webcrypto, fetchImpl: async () => json(page) });
    await client.connect(token); await client.read(); await prepare(client);
    const receipt = client.exportReceipt(); client.disconnect(); return receipt;
  }
  const file = bytes => ({ size: bytes.byteLength,
    async arrayBuffer() { return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength); },
    async text() { return new TextDecoder().decode(bytes); } });

  test('inbox renders literal private titles and an observed recipient without executing markup', async () => {
    const h = harness(); await h.connect();
    assert.equal(h.get('inbox-token').value, '');
    assert.ok(h.get('inbox-content').textContent.includes(row.title));
    assert.ok(h.get('inbox-snapshot').textContent.includes(ids.principal_id));
    h.client.disconnect();
  });

  const inboxPage = (index, count = 20) => ({ ...page, unread_only: true, include_muted: true,
    after: index * 60, next_after: count === 20 ? (index + 1) * 60 : null,
    threads: Array.from({ length: count }, (_, i) => ({ ...row, number: index * 60 + (i + 1) * 3 })) });
  const controls = h => h.get('inbox-paging').children.map(button => button.textContent);
  const navigate = (h, text) => {
    const button = h.get('inbox-paging').children.find(b => b.textContent === text);
    assert.ok(button, 'Missing ' + text);
    return button.fire('click');
  };
  async function connectFiltered(h) {
    h.get('inbox-unread').checked = h.get('inbox-muted').checked = true;
    await h.connect();
  }

  test('a partial response or rounded position cannot finish the list or consume its cursor', async () => {
    const last = inboxPage(1, 1);
    const replies = [
      json(inboxPage(0)), json(last, 206),
      json({ ...last, after: JSON.rawJSON('60.000000000000001') }),
      json({ ...last, source_positions: { ...last.source_positions, authority_head_generation: JSON.rawJSON('9e0') } }),
      json(last),
    ];
    const h = harness(() => replies.shift()); await connectFiltered(h);
    const displayed = h.controller.page, original = h.get('inbox-content').textContent;
    for (const refusal of [/HTTP 206/, /integer/, /integer/]) {
      await navigate(h, 'Next page');
      assert.match(h.get('inbox-status').textContent, refusal);
      assert.equal(h.controller.page, displayed);
      assert.equal(h.get('inbox-content').textContent, original);
      assert.deepEqual(controls(h), ['Next page']);
    }
    await navigate(h, 'Next page');
    assert.match(h.get('inbox-content').textContent, /#63 /);
    assert.deepEqual(controls(h), ['Previous page']);
    assert.equal(h.calls.length, 5);
    assert.ok(h.calls.slice(1).every(call => call.url === h.calls[1].url));
    h.client.disconnect();
  });

  test('exact reads require matching presence, HTTP status and integer versions', async () => {
    const missing = { ...ids, type: responseType('thread'), snapshot_token: head, source_positions: page.source_positions,
      found: false, thread: null };
    const found = { ...missing, found: true, thread: row };
    const replies = [json(missing), json(found, 404), json(missing, 404),
      json({ ...found, thread: { ...row, [versionField]: JSON.rawJSON('4.0000000000000001') } }), json(found)];
    const client = new Client({ href, cryptoImpl: webcrypto, fetchImpl: async () => replies.shift() });
    await client.connect(token);
    await assert.rejects(client.read(7), /presence/i);
    await assert.rejects(client.read(7), /presence/i);
    assert.equal(client.binding, null);
    assert.equal((await client.read(7)).reply.found, false);
    await assert.rejects(client.read(7), /integer/);
    assert.deepEqual((await client.read(7)).reply.thread, row);
    client.disconnect();
  });

  test('editing a returned page cannot change the binding for another read or a prepared preference', async () => {
    const h = harness(); await h.connect();
    const original = h.client.binding;
    h.controller.page.binding.principal = '5'.repeat(32);
    assert.deepEqual(h.client.binding, original);
    await prepare(h.client);
    assert.deepEqual(h.client.pending.binding, original);
    h.client.discardUnsent();
    assert.deepEqual((await h.client.read()).binding, original);
    h.client.disconnect();
  });

  test('a rounded publication version leaves the exact preference request unresolved', async () => {
    const replies = [json(page), json({ ...terminal, expected_version: JSON.rawJSON('2.0000000000000001') }), json(terminal)];
    const h = harness(() => replies.shift()); await h.connect(); await prepare(h.client);
    const { key, body } = h.client.pending;
    await assert.rejects(h.client.send(), { outcomeUnknown: true });
    assert.equal(h.client.pending.key, key);
    assert.equal(h.client.pending.body, body);
    assert.equal((await h.client.send()).outcome, 'committed');
    assert.equal(h.calls[2].headers['Idempotency-Key'], key);
    assert.equal(h.calls[2].body, body);
    assert.equal(h.client.pending, null);
    h.client.disconnect();
  });

  test('receipt restore compares the original integer token before reconstructing the request', async () => {
    const receipt = await savedReceipt(), changed = JSON.parse(receipt);
    changed.request.expected_version = JSON.rawJSON('2.0000000000000001');
    const h = harness(); await h.connect();
    await assert.rejects(h.client.restoreReceipt(JSON.stringify(changed)), { code: 'inbox_invalid_integer' });
    assert.equal(h.client.pending, null);
    await h.client.restoreReceipt(receipt);
    assert.equal(h.client.pending.key, changed.request.key);
    assert.equal(h.calls.length, 1);
    h.client.disconnect();
  });

  test('native Unicode titles and the last exact integer survive the read unchanged', async () => {
    const exact = { ...row, number: Number.MAX_SAFE_INTEGER, [versionField]: Number.MAX_SAFE_INTEGER,
      title: '\ufeff\u2002' };
    const replies = [json({ ...page, threads: [{ ...exact, title: '\u2002' }] }),
      json({ ...page, threads: [{ ...exact, number: JSON.rawJSON('9007199254740992') }] }),
      json({ ...page, threads: [exact] })];
    const client = new Client({ href, cryptoImpl: webcrypto, fetchImpl: async () => replies.shift() });
    await client.connect(token);
    await assert.rejects(client.read(), /title/);
    await assert.rejects(client.read(), /integer/);
    assert.deepEqual((await client.read()).reply.threads, [exact]);
    client.disconnect();
  });

  test('previous and next request the exact sparse cursor, snapshot and applied filters after a lookup', async () => {
    const newer = 'alg:2:' + 'a'.repeat(64);
    const lookup = { ...ids, type: responseType('thread'), snapshot_token: newer, found: true, thread: row,
      source_positions: { ...page.source_positions, authority_head_generation: 10 } };
    const replies = [inboxPage(0), inboxPage(1), inboxPage(2, 1), inboxPage(1), lookup,
      inboxPage(1), inboxPage(0), inboxPage(1), inboxPage(2, 1), { ...page, snapshot_token: newer }];
    const h = harness(() => json(replies.shift())); await connectFiltered(h);
    h.get('inbox-unread').checked = h.get('inbox-muted').checked = false;
    await navigate(h, 'Next page'); await navigate(h, 'Next page');
    assert.deepEqual(controls(h), ['Previous page']);
    assert.match(h.get('inbox-content').textContent, /#123 /);
    await navigate(h, 'Previous page');
    assert.deepEqual(controls(h), ['Previous page', 'Next page']);
    assert.equal(h.get('inbox-snapshot').owner.focused, h.get('inbox-snapshot'));
    assert.match(h.get('inbox-snapshot').textContent, /Unread only · Including muted/);
    assert.match(h.get('inbox-content').textContent, /#63 /);
    h.get('inbox-number').value = '7';
    await h.get('inbox-show').fire('submit'); await h.observed.read; await settle();
    assert.deepEqual(controls(h), ['Back to inbox']);
    assert.ok(h.get('inbox-snapshot').textContent.includes(newer));
    await navigate(h, 'Back to inbox');
    assert.match(h.get('inbox-snapshot').textContent, /Page 2/);
    assert.ok(h.get('inbox-snapshot').textContent.includes(head));
    await navigate(h, 'Previous page');
    assert.deepEqual(controls(h), ['Next page']);
    await navigate(h, 'Next page'); await navigate(h, 'Next page');
    const list = h.calls.filter(call => !new URL(call.url).pathname.endsWith('/7'));
    assert.deepEqual(list.map(call => new URL(call.url).searchParams.get('after')), ['0', '60', '120', '60', '60', '0', '60', '120']);
    for (const call of list.slice(1)) {
      const query = new URL(call.url).searchParams;
      assert.equal(query.get('unread_only'), 'true'); assert.equal(query.get('include_muted'), 'true');
      assert.equal(query.get('expected_head'), head);
    }
    await h.refresh();
    assert.deepEqual(controls(h), []);
    assert.doesNotMatch(h.get('inbox-snapshot').textContent, /Unread only|Including muted/);
    assert.equal(new URL(h.calls.at(-1).url).searchParams.has('expected_head'), false);
    assert.equal(replies.length, 0);
    assert.ok(h.calls.every(c => c.method === 'GET'));
    h.client.disconnect();
  });

  test('revisits refuse changed rows, missing continuation and drift before replacing the current page', async () => {
    const original = inboxPage(0), last = inboxPage(1, 1);
    const changes = [
      p => { p.threads[0].number = 2; },
      p => { p.threads[0].title = 'Substituted'; },
      p => { p.threads[0][versionField]++; },
      p => { p.threads[0].preference_version++; },
      p => { p.threads[0].read_through = 2; },
      p => { p.next_after = null; },
      p => { p.source_positions.outbox_root += '-changed'; },
      p => { p.threads = []; p.next_after = null; },
    ];
    const changed = changes.map(change => { const result = structuredClone(original); change(result); return result; });
    const replies = [original, last, ...changed, { ...original, extra: 'ignored' },
      { ...last, threads: [{ ...last.threads[0], number: 99 }] }, last];
    const h = harness(() => json(replies.shift())); await connectFiltered(h); await navigate(h, 'Next page');
    const displayed = h.controller.page;
    for (const _ of changes) {
      await navigate(h, 'Previous page');
      assert.match(h.get('inbox-status').textContent, /Reload explicitly/);
      assert.equal(h.controller.page, displayed);
      assert.match(h.get('inbox-content').textContent, /#63 /);
      assert.deepEqual(controls(h), ['Previous page']);
    }
    await navigate(h, 'Previous page');
    assert.match(h.get('inbox-content').textContent, /#3 /);
    await navigate(h, 'Next page');
    assert.match(h.get('inbox-status').textContent, /Reload explicitly/);
    assert.doesNotMatch(h.get('inbox-content').textContent, /#99 /);
    assert.deepEqual(controls(h), ['Next page']);
    await navigate(h, 'Next page');
    assert.match(h.get('inbox-content').textContent, /#63 /);
    assert.equal(replies.length, 0);
    h.client.disconnect();
  });

  test('a cancelled return cannot consume the previous cursor and a 401 clears the whole history', async () => {
    const pending = Promise.withResolvers();
    const replies = [json(inboxPage(0)), json(inboxPage(1, 1)), pending.promise, json({}, 401)];
    const h = harness(() => replies.shift()); await connectFiltered(h); await navigate(h, 'Next page');
    const back = navigate(h, 'Previous page');
    await h.get('inbox-cancel').fire('click');
    pending.resolve(json(inboxPage(0))); await back;
    assert.equal(h.get('inbox-status').textContent, 'Read cancelled.');
    assert.match(h.get('inbox-content').textContent, /#63 /);
    await navigate(h, 'Previous page');
    assert.equal(h.calls[2].url, h.calls[3].url);
    assert.equal(h.controller.page, null); assert.deepEqual(controls(h), []);
    await assert.rejects(h.controller.back(), /No earlier inbox page/);
    assert.equal(h.calls.length, 4);
  });

  for (const [change, patch] of [
    ['generation', { authority_head_generation: 10 }],
    ['forge root', { forge_position_root: page.source_positions.outbox_root }],
    ['outbox root', { outbox_root: page.source_positions.forge_position_root }],
    ['empty tail', null],
  ]) test(`Next page keeps the displayed page on ${change} and retries the same cursor`, async () => {
    const first = { ...page, next_after: 20, threads: Array.from({ length: 20 }, (_, i) => ({ ...row, number: i + 1 })) };
    const last = { ...page, after: 20, threads: [{ ...row, number: 25, title: 'Verified continuation' }] };
    const replies = [first, { ...last, source_positions: { ...page.source_positions, ...patch },
      threads: patch ? [{ ...row, number: 21, title: 'Changed source' }] : [] }, last,
      { ...page, snapshot_token: 'alg:2:' + 'a'.repeat(64), source_positions: { ...page.source_positions, ...patch }, threads: [] }];
    const h = harness(() => json(replies.shift())); await h.connect();
    const content = h.get('inbox-content'), paging = h.get('inbox-paging'), more = paging.children[0];
    const original = content.textContent;
    await more.fire('click');
    assert.match(h.get('inbox-status').textContent, /Reload explicitly/);
    assert.equal(content.textContent, original);
    assert.equal(paging.children[0], more);
    await more.fire('click');
    assert.equal(h.calls[1].url, h.calls[2].url);
    assert.equal(new URL(h.calls[2].url).searchParams.get('expected_head'), head);
    assert.match(content.textContent, /Verified continuation/);
    assert.deepEqual(controls(h), ['Previous page']);
    await h.refresh();
    assert.equal(paging.children.length, 0);
    assert.match(content.textContent, /^No .* match this inbox view/);
    assert.equal(new URL(h.calls[3].url).searchParams.has('expected_head'), false);
    h.client.disconnect();
  });

  test('cancelling a pending continuation preserves the cursor and the cancellation message', async () => {
    const slow = Promise.withResolvers();
    const first = { ...page, next_after: 20, threads: Array.from({ length: 20 }, (_, i) => ({ ...row, number: i + 1 })) };
    const h = harness((_, n) => n === 1 ? json(first) : n === 2 ? slow.promise
      : json({ ...page, after: 20, threads: [{ ...row, number: 23 }] }));
    await h.connect();
    const more = h.get('inbox-paging').children[0], pending = more.fire('click');
    await h.get('inbox-cancel').fire('click');
    assert.equal(h.calls[1].signal.aborted, true);
    slow.reject(new Error('Late response')); await pending;
    assert.equal(h.get('inbox-status').textContent, 'Read cancelled.');
    assert.equal(h.get('inbox-paging').children[0], more);
    await more.fire('click');
    assert.equal(h.calls[2].url, h.calls[1].url);
    assert.match(h.get('inbox-content').textContent, /#23 /);
    h.client.disconnect();
  });

  for (const boundary of ['disconnect', 'pagehide']) test(`${boundary} clears recipient presentation and preserves exact unresolved custody`, async () => {
    const h = harness(); await h.connect(); await prepare(h.client);
    const original = h.client.pending; h.get('inbox-number').value = 'Private lookup';
    if (boundary === 'disconnect') await h.get('inbox-disconnect').fire('click');
    else h.lifecycle.emit('pagehide');
    assert.equal(h.client.connected, false);
    assert.equal(h.controller.page, null);
    assert.equal(h.get('inbox-content').textContent, '');
    assert.equal(h.get('inbox-snapshot').textContent, '');
    assert.equal(h.get('inbox-number').value, '');
    assert.deepEqual(h.client.pending, original);
    assert.equal(h.get('inbox-retry').disabled, true);
    assert.equal(h.get('inbox-save').disabled, false, 'token-free custody remains exportable');
  });

  test('read authentication expiry removes the cached recipient page and visible issue data', async () => {
    const h = harness((_call, count) => count === 1 ? json(page) : json({}, 401)); await h.connect();
    await h.refresh();
    assert.equal(h.client.connected, false);
    assert.equal(h.controller.page, null);
    assert.equal(h.get('inbox-content').textContent, '');
    assert.equal(h.get('inbox-snapshot').textContent, '');
  });

  test('authentication expiry during mutation keeps exact possibly-sent recovery while clearing the inbox', async () => {
    const h = harness(call => call.method === 'POST' ? json({}, 401) : json(page)); await h.connect();
    const read = h.get('inbox-content').querySelectorAll('button').find(button => button.textContent === 'Mark read');
    await read.fire('click');
    assert.equal(h.client.connected, false);
    assert.equal(h.client.pending.sent, true);
    assert.equal(h.client.pending.action, 'read');
    assert.equal(h.controller.page, null);
    assert.equal(h.get('inbox-content').textContent, '');
    assert.equal(h.get('inbox-discard').disabled, true);
    assert.equal(h.client.exportReceipt().includes(token), false);
  });

  test('known preference commitment survives an authentication failure in the automatic refresh', async () => {
    let reads = 0;
    const h = harness(call => call.method === 'POST' ? json(terminal) : ++reads === 1 ? json(page) : json({}, 401));
    await h.connect();
    await h.get('inbox-content').querySelectorAll('button').find(button => button.textContent === 'Mark read').fire('click');
    assert.equal(h.client.pending, null);
    assert.equal(h.client.connected, false);
    assert.equal(h.controller.page, null);
    assert.equal(h.get('inbox-content').textContent, '');
    assert.match(h.get('inbox-status').textContent, /^Preference saved\. Inbox refresh failed:/);
  });

  test('navigation warns only while the original preference request remains unresolved', async () => {
    const h = harness(); await h.connect();
    assert.equal(h.lifecycle.emit('beforeunload').defaultPrevented, false);
    await prepare(h.client); const original = h.client.pending, count = h.calls.length;
    const event = h.lifecycle.emit('beforeunload');
    assert.equal(event.defaultPrevented, true); assert.equal(event.returnValue, '');
    assert.deepEqual(h.client.pending, original); assert.equal(h.calls.length, count);
    h.client.discardUnsent(); assert.equal(h.lifecycle.emit('beforeunload').defaultPrevented, false);
    h.client.disconnect();
  });

  test('a receipt file selected in the previous session cannot restore into a reconnected inbox', async () => {
    const receipt = await savedReceipt(), gate = Promise.withResolvers();
    const h = harness(); await h.connect();
    const bytes = new TextEncoder().encode(receipt);
    h.get('inbox-restore').files = [{ size: bytes.length, text: () => gate.promise,
      arrayBuffer: () => gate.promise.then(() => bytes.buffer) }];
    const old = h.get('inbox-restore').fire('change');
    await h.get('inbox-disconnect').fire('click'); await h.connect(); gate.resolve(receipt); await old;
    assert.equal(h.client.connected, true); assert.equal(h.client.pending, null);
    assert.equal(h.calls.length, 2, 'import never submits a mutation'); h.client.disconnect();
  });

  test('valid UTF-8 receipt import preserves its exact key/body and never sends', async () => {
    const receipt = await savedReceipt(), expected = JSON.parse(receipt).request, h = harness(); await h.connect();
    h.get('inbox-restore').files = [file(new TextEncoder().encode(receipt))];
    await h.get('inbox-restore').fire('change');
    assert.equal(h.client.pending.key, expected.key); assert.equal(h.client.pending.body, expected.body);
    assert.equal(h.client.pending.sent, true); assert.equal(h.client.pending.exported, true);
    assert.equal(h.calls.length, 1); assert.equal(h.get('inbox-discard').disabled, true); h.client.disconnect();
  });

  test('malformed or oversized file imports leave the connected inbox without a new request', async () => {
    const h = harness(); await h.connect();
    for (const bytes of [new Uint8Array([0xff]), new Uint8Array(1024 * 1024)]) {
      h.get('inbox-restore').files = [file(bytes)]; await h.get('inbox-restore').fire('change');
      assert.equal(h.client.pending, null); assert.equal(h.client.connected, true);
    }
    assert.equal(h.calls.length, 1); h.client.disconnect();
  });

  test('a read permission refusal retains the connected credential for independent outcome recovery', async () => {
    const h = harness((_call, count) => count === 1 ? json(page) : json({}, 403)); await h.connect();
    await prepare(h.client); const original = h.client.pending; await h.refresh();
    assert.equal(h.client.connected, true); assert.deepEqual(h.client.pending, original);
    h.client.disconnect();
  });

  test('a stale read error cannot disconnect a new credential digest while reconnect is pending', async () => {
    const old = Promise.withResolvers(), digestReady = Promise.withResolvers(), releaseDigest = Promise.withResolvers();
    let pause = false;
    const cryptoImpl = { getRandomValues: bytes => webcrypto.getRandomValues(bytes), subtle: { digest: async (...args) => {
      const result = await webcrypto.subtle.digest(...args);
      if (pause) { digestReady.resolve(); await releaseDigest.promise; }
      return result;
    } } };
    const h = harness((_call, count) => count === 2 ? old.promise : json(page), cryptoImpl); await h.connect();
    const stale = h.refresh(); pause = true; h.get('inbox-token').value = token;
    const submit = h.get('inbox-connect').fire('submit'); await digestReady.promise;
    old.reject(new Error('old read failed')); await stale; releaseDigest.resolve();
    await h.observed.connect; await h.observed.read; await submit; await settle();
    assert.equal(h.client.connected, true); assert.ok(h.get('inbox-content').textContent.includes(row.title));
    h.client.disconnect();
  });

}
