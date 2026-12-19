// Actual viewer and visibility modules, with a controlled fg response and persisted KV bytes.
// This qualifies the edge disclosure boundary, not a Cloudflare deployment or hosted sign-in.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { gzipSync } from 'node:zlib';

const web = new URL('../../web/', import.meta.url);
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (context.parentURL?.startsWith(web.href) && /^\.\.?\//.test(specifier) && !/\.[a-z0-9]+$/i.test(specifier)) {
      const candidate = new URL(`${specifier}.ts`, context.parentURL);
      if (existsSync(candidate)) return nextResolve(candidate.href, context);
    }
    return nextResolve(specifier, context);
  },
});
const { viewer } = await import('../../web/src/viewer/route.ts');
const { configuredRepository, readPublicRepositoryVisibility, repositoryUnavailable } = await import('../../web/src/visibility.ts');
const { chromeKey, filesKey, idsKey, navigationSource, pageKey, payloadIdentity, payloadKey, rawKey, repositoryScope, sha256 } = await import('../../web/src/viewer/keys.ts');
const { CSS_PATH, selectionHref } = await import('../../web/src/viewer/shell.ts');

const ID = '1234567890abcdef1234567890abcdef';
const ROUTE = `/${ID}.git`;
const ORIGIN = 'https://forge.example.test';
const TOKEN = 'visibility-probe-only';
const OID = 'a'.repeat(40);
const BLOB = 'b'.repeat(40);
const BINDING = { origin: ORIGIN, route: ROUTE, repositoryId: ID };
const SCOPE = repositoryScope('demo', ID);
const bytes = (text, gzip = true) => Uint8Array.from(gzip ? gzipSync(text) : Buffer.from(text)).buffer;
const result = async response => ({ status: response.status, headers: [...response.headers], body: await response.text() });

async function fixture(t) {
  const state = { visibility: 'public', account_state: 'active', controlled: true, status: 200, probes: 0, reads: 0 };
  const chrome = {
    repository: BINDING, slug: 'demo', owner: 'sample-owner', name: 'Sample Repository', description: 'public fixture',
    branch: 'main', tip: OID, generatedAt: '2026-12-13T00:00:00Z',
    counts: { commits: 1, branches: 1, tags: 0, files: 1, issuesOpen: 0, issuesClosed: 0, pullsOpen: 0, pullsClosed: 0 },
  };
  const values = new Map([
    [await pageKey(SCOPE, ''), { value: bytes('<h1>Persisted source content</h1>'), metadata: { t: 'Code', b: 'code' } }],
    [await pageKey(SCOPE, `commit/${OID}`), { value: bytes('<h1>Persisted commit content</h1>'), metadata: { t: 'Commit', b: 'commits' } }],
    [rawKey(SCOPE, BLOB), { value: bytes('Persisted raw content', false), metadata: { b: 0 } }],
    [filesKey(SCOPE), { value: bytes('["private-after-revocation.txt"]'), metadata: null }],
  ]);
  const pages = {
    async get(key) {
      state.reads++;
      if (key === chromeKey('demo')) {
        state.onFrameRead?.();
        return chrome;
      }
      if (key === idsKey(SCOPE, 'aa')) return [OID];
      return null;
    },
    async getWithMetadata(key) {
      state.reads++;
      state.onContentRead?.();
      return values.get(key) ?? { value: null, metadata: null };
    },
  };
  const env = { PAGES: pages, FORGE_ORIGIN: ORIGIN, FORGE_TOKEN: TOKEN, FORGE_REPOSITORIES: { demo: { route: ROUTE, repositoryId: ID } } };
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    state.probes++;
    assert.equal(String(input), `${ORIGIN}${ROUTE}/api/v1/visibility`);
    assert.equal(new Headers(init.headers).get('authorization'), `Bearer ${TOKEN}`);
    assert.equal(init.redirect, 'manual');
    assert.equal(init.cache, 'no-store');
    if (state.failure) throw new Error('unavailable');
    return Response.json(state.body ?? {
      type: 'repository_visibility', schema_version: 1, repository_id: ID, route: ROUTE,
      visibility: state.visibility, version: 3, controlled: state.controlled, account_state: state.account_state, deletion_date: null,
    }, { status: state.status });
  });
  const request = async (path = '/forge/demo/', init) => {
    const req = new Request(`https://frankengit.com${path}`, init);
    return viewer(req, env, new URL(req.url));
  };
  return { state, env, chrome, values, request };
}

test('every generated repository response rechecks visibility and forbids browser caching', async t => {
  const f = await fixture(t);
  const paths = [
    ['/forge/demo/', 200], [`/forge/demo/commit/${OID}`, 200], [`/forge/demo/raw/${BLOB}/note.txt`, 200],
    ['/forge/demo/_files.json', 200], ['/forge/demo/commit/aaaa', 302], ['/forge/demo/branches', 308],
    ['/forge/demo', 308], ['/forge/demo/no-such-page', 404], ['/forge/demo/tree/other/missing/', 404],
  ];
  for (const [path, status] of paths) {
    const probes = f.state.probes;
    const response = await f.request(path);
    assert.equal(response.status, status, path);
    assert.equal(response.headers.get('cache-control'), 'no-store', path);
    assert.equal(f.state.probes - probes, 2, `live permits bracket KV reads: ${path}`);
  }
  assert.equal((await f.request('/forge/demo/', { method: 'POST' })).status, 405);
  const head = await f.request('/forge/demo/', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
});

test('single raw byte ranges respect the selected source, exact bytes and both visibility checks', async t => {
  const { state, values, chrome, request } = await fixture(t);
  const source = await navigationSource(SCOPE, chrome);
  const path = `/forge/demo/raw/${BLOB}/note.txt?fg_source=${source}`;
  const raw = Buffer.from('a雪\r\nb\0z');
  values.set(rawKey(SCOPE, BLOB), { value: Uint8Array.from(raw).buffer, metadata: { b: 1 } });
  const read = range => request(path, { headers: { range } });
  for (const [range, start, end] of [['bytes=1-3', 1, 3], ['bytes=2-2', 2, 2], ['bytes=5-', 5, 8],
    ['bytes=-2', 7, 8], ['bytes=7-999', 7, 8], ['bytes=-99', 0, 8]]) {
    const probes = state.probes;
    const res = await read(range);
    assert.equal(res.status, 206, range);
    assert.equal(res.headers.get('content-range'), `bytes ${start}-${end}/9`);
    assert.equal(res.headers.get('x-frankengit-source'), source);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.match(res.headers.get('content-security-policy'), /sandbox/);
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), raw.subarray(start, end + 1));
    assert.equal(state.probes - probes, 2);
  }
  for (const range of ['bytes=9-', 'bytes=-0', 'bytes=99999999999999999999-']) {
    const res = await read(range);
    assert.equal(res.status, 416);
    assert.equal(res.headers.get('content-range'), 'bytes */9');
    assert.equal(await res.text(), '');
  }
  for (const range of ['bytes=5-3', 'bytes=0-1,4-5', 'items=1-2', 'bytes=-']) {
    const res = await read(range);
    assert.equal(res.status, 200);
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), raw);
  }
  assert.equal((await request(path, { headers: { range: 'bytes=1-3', 'if-range': '"other"' } })).status, 200);
  const head = await request(path, { method: 'HEAD', headers: { range: 'bytes=1-3' } });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
  chrome.snapshot = 'moved';
  const reads = state.reads;
  assert.equal((await read('bytes=0-1')).status, 409);
  assert.equal(state.reads - reads, 1);
  delete chrome.snapshot;
  const denied = await result(await request('/forge/absent/'));
  state.onContentRead = () => { state.visibility = 'private'; };
  assert.deepEqual(await result(await read('bytes=0-1')), denied);
});

test('file searches and page continuations require the displayed source and current visibility', async t => {
  const { chrome, request, state, values } = await fixture(t);
  chrome.snapshot = 'first-snapshot';
  values.set(await pageKey(SCOPE, 'blob/main-file'), { value: bytes('Selected file'), metadata: { t: 'File', b: 'code' } });
  const current = async () => (await (await request()).text()).match(/data-source="([a-f0-9]{64})"/)?.[1];
  const source = await current();
  assert.ok(source);
  assert.notEqual(source, await navigationSource(repositoryScope('demo', 'f'.repeat(32)), chrome));
  chrome.generatedAt = '2026-12-14T00:00:00Z';
  assert.equal(await current(), source);
  const files = '/forge/demo/_files.json?fg_source=';
  const selected = '/forge/demo/blob/main/main-file?fg_source=' + source;
  const list = await request(files + source);
  assert.equal(list.headers.get('x-frankengit-source'), source);
  assert.deepEqual(await list.json(), ['private-after-revocation.txt']);
  assert.match(await (await request(selected)).text(), /Selected file/);

  for (const pin of ['', 'bad', source + '&fg_source=' + source, source + '&fg_source=bad']) {
    assert.equal((await request(files + pin)).status, 409);
  }
  for (const [key, value] of [['branch', 'trunk'], ['tip', BLOB], ['snapshot', 'second-snapshot']]) {
    const previous = chrome[key];
    chrome[key] = value;
    const { probes, reads } = state;
    const stale = await request(files + source);
    assert.equal(stale.status, 409, key);
    assert.equal(stale.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await stale.json(), { error: 'source_changed' });
    assert.equal(state.reads - reads, 1, 'do not read a payload from the wrong frame');
    assert.equal(state.probes - probes, 2);
    const next = await current();
    assert.notEqual(next, source);
    assert.equal((await request(files + next)).status, 200);
    chrome[key] = previous;
  }
  chrome.snapshot = 'new-discussions-only';
  const head = await request(selected, { method: 'HEAD' });
  assert.equal(head.status, 409);
  assert.equal(await head.text(), '');
  assert.doesNotMatch(await (await request(selected)).text(), /Selected file/);
  for (const list of ['commits/', 'issues/', 'issues/?state=closed', 'pulls/?state=closed']) {
    const restart = '/forge/demo/' + list;
    const response = await request(restart + (list.includes('?') ? '&' : '?') + 'page=2&fg_source=' + source);
    assert.equal(response.status, 409);
    assert.ok((await response.text()).includes(`href="${restart}">Start at page one</a>`), list);
  }
  const denied = await result(await request('/forge/absent/'));
  state.onFrameRead = () => { state.visibility = 'private'; };
  assert.deepEqual(await result(await request(selected)), denied, 'revocation overrides a source conflict');
  const reads = state.reads;
  assert.equal(state.visibility, 'private');
  assert.deepEqual(await result(await request(files + source)), denied);
  assert.equal(state.reads, reads);
});

test('history and discussion continuations reject ambiguous coordinates before reading a list', async t => {
  const { chrome, request, values, state } = await fixture(t);
  const entries = {};
  chrome.pageIndex = { version: 1, entries };
  const pin = await navigationSource(SCOPE, chrome);
  for (const tab of ['commits', 'issues', 'pulls']) {
    const path = `/forge/demo/${tab}/?fg_source=${pin}`;
    for (const filter of tab === 'commits' ? [''] : ['open', 'closed']) {
      const name = filter ? `${tab}/${filter}/1` : `${tab}/1`;
      const id = await sha256(await pageKey(SCOPE, name));
      const value = bytes(`<p>Selected ${name}</p>`), metadata = { t: 'List', b: tab };
      entries[id] = await sha256(payloadIdentity(await sha256(value), metadata));
      values.set(payloadKey(SCOPE, id, entries[id]), { value, metadata });
      const valid = path + '&page=1' + (filter ? '&state=' + filter : '');
      const response = await request(valid);
      assert.equal(response.status, 200);
      assert.ok((await response.text()).includes(`Selected ${name}`));
    }
    const invalid = ['page=1&page=2', 'page=1&page=1', 'page=1&%70age=2'];
    if (tab !== 'commits') invalid.push('state=other', 'state=', 'state=open&state=closed', 'state=closed&state=closed');
    for (const query of invalid) {
      const { reads, probes } = state;
      const response = await request(path + '&' + query);
      assert.equal(response.status, 404, tab + '?' + query);
      assert.doesNotMatch(await response.text(), /<p>Selected /);
      assert.equal(state.reads, reads + 1, 'only the frame was read');
      assert.equal(state.probes, probes + 2);
    }
    const reads = state.reads;
    const stale = await request(`/forge/demo/${tab}/?fg_source=expired&page=1&page=2&state=closed&state=open`);
    assert.equal(stale.status, 409);
    assert.ok((await stale.text()).includes(`href="/forge/demo/${tab}/">Start at page one</a>`));
    assert.equal(state.reads, reads + 1);
  }
});

test('directory continuations select distinct indexed pages and bind links to the serving frame', async t => {
  const { chrome, request, values, state } = await fixture(t);
  const entries = {};
  const routes = [['', ''], ['tree/main/d%3Fpage%3D2/', 'tree/d?page=2'], ['tree-hex/main/ff/', 'tree-hex/ff']];
  for (const [suffix, name] of routes) {
    const path = '/forge/demo/' + suffix;
    for (const n of [1, 2]) {
      const id = await sha256(await pageKey(SCOPE, n === 1 ? name : 'directory/2/' + name));
      const fragment = `<a ${selectionHref(n === 1 ? path + '?page=2' : path)}>Listing ${name} ${n}</a>`;
      const value = bytes(fragment), metadata = { t: 'Files', b: 'code' };
      entries[id] = await sha256(payloadIdentity(await sha256(value), metadata));
      values.set(payloadKey(SCOPE, id, entries[id]), { value, metadata });
    }
  }
  // Pre-index frames have no continuation keys. Never alias page two to one.
  assert.equal((await request('/forge/demo/?page=2')).status, 404);
  chrome.pageIndex = { version: 1, entries };
  for (const [suffix, name] of routes) {
    const path = '/forge/demo/' + suffix;
    chrome.snapshot = 'before';
    let pin = await navigationSource(SCOPE, chrome);
    for (const n of ['', '?page=1']) {
      const first = await request(path + n);
      assert.equal(first.status, 200);
      assert.ok((await first.text()).includes(`href="${path}?page=2&amp;fg_source=${pin}">Listing ${name} 1</a>`));
    }
    const second = path + '?page=2&fg_source=' + pin;
    const next = await request(second);
    assert.equal(next.status, 200);
    assert.ok((await next.text()).includes(`href="${path}?fg_source=${pin}">Listing ${name} 2</a>`));
    for (const q of ['page=0', 'page=', 'page=01', 'page=3', 'page=2&page=1', 'page=1&page=2', 'page=1000000']) {
      assert.equal((await request(path + '?' + q)).status, 404, path + q);
    }
    chrome.snapshot = 'after';
    const reads = state.reads;
    const stale = await request(second);
    assert.equal(stale.status, 409);
    assert.equal(state.reads, reads + 1);
    assert.ok((await stale.text()).includes(`href="${path}"`));
    pin = await navigationSource(SCOPE, chrome);
    assert.ok((await (await request(path + '?page=2')).text()).includes(`href="${path}?fg_source=${pin}">Listing ${name} 2</a>`));
  }
  // An old physical payload can outlive a directory that shrank to one page.
  const old = await navigationSource(SCOPE, chrome);
  chrome.snapshot = 'smaller';
  delete entries[await sha256(await pageKey(SCOPE, 'directory/2/tree-hex/ff'))];
  const shrunk = '/forge/demo/tree-hex/main/ff/?page=2';
  assert.equal((await request(shrunk + '&fg_source=' + old)).status, 409);
  assert.equal((await request(shrunk)).status, 404);
  const denied = await result(await request('/forge/absent/'));
  state.onContentRead = () => { state.visibility = 'private'; };
  assert.deepEqual(await result(await request('/forge/demo/?page=2')), denied);
});

test('one stored selection follows its serving frame while direct links and other repositories stay unchanged', async t => {
  const { chrome, request, values } = await fixture(t);
  const path = "/forge/demo/blob/main/O'Brien%20%23%3F";
  const direct = '<a href="/forge/demo/issues/3">Bookmark</a>';
  const foreign = '<a href="/forge/other/issues/1" data-fg-select>Other</a>';
  const quoted = '&lt;a href=&quot;/forge/demo/issues/3&quot; data-fg-select&gt;';
  const fragment = `<a ${selectionHref(path)}>File</a>${direct}${foreign}${quoted}`;
  values.set(await pageKey(SCOPE, ''), { value: bytes(fragment), metadata: { t: 'Code', b: 'code' } });
  for (const snapshot of ['initial', 'changed-discussion']) {
    chrome.snapshot = snapshot;
    const pin = await navigationSource(SCOPE, chrome);
    const body = await (await request()).text();
    assert.ok(body.includes(`href="/forge/demo/blob/main/O&#39;Brien%20%23%3F?fg_source=${pin}">File</a>`));
    assert.ok(body.includes(direct + foreign + quoted));
  }
});

test('document selections bind before the fragment and preserve escaped path bytes on reuse', async t => {
  const { chrome, request, values } = await fixture(t);
  const path = "/forge/demo/blob/main/O'Brien%23.md";
  const fragment = `<a ${selectionHref(path + "#part?x&y'#end")}>Chapter</a>`;
  values.set(await pageKey(SCOPE, ''), { value: bytes(fragment), metadata: { t: 'Code', b: 'code' } });
  let old;
  for (const snapshot of ['initial', 'changed-discussion']) {
    chrome.snapshot = snapshot;
    const pin = await navigationSource(SCOPE, chrome);
    const body = await (await request()).text();
    assert.ok(body.includes(`href="/forge/demo/blob/main/O&#39;Brien%23.md?fg_source=${pin}#part?x&amp;y&#39;#end">Chapter</a>`));
    if (old) assert.equal((await request(old)).status, 409);
    old = path + '?fg_source=' + pin;
  }
});

test('short commit redirects preserve a validated source through the second request', async t => {
  const { request, chrome, state } = await fixture(t);
  const path = '/forge/demo/commit/';
  const source = await navigationSource(SCOPE, chrome);
  const pin = '?fg_source=' + source;
  const short = path + 'aaaa' + pin;
  for (const method of ['GET', 'HEAD']) {
    const redirect = await request(short + '&unused=1', { method });
    assert.equal(redirect.status, 302);
    assert.equal(redirect.headers.get('location'), 'https://frankengit.com' + path + OID + pin);
    assert.equal((await request(path + OID + pin, { method })).status, 200);
  }
  chrome.snapshot = 'later';
  const { probes, reads } = state;
  for (const url of [short, short + '&fg_source=' + source, path + OID + pin]) {
    const conflict = await request(url);
    assert.equal(conflict.status, 409);
    assert.equal(conflict.headers.get('location'), null);
    assert.doesNotMatch(await conflict.text(), /Persisted commit content/);
  }
  assert.equal(state.probes - probes, 6);
  assert.equal(state.reads - reads, 3);
  assert.equal((await request(path + 'aaaa')).headers.get('location'), 'https://frankengit.com' + path + OID);
});

test('stale selections offer an explicit local retry, with no stale payload or forwarded query', async t => {
  const { chrome, request, state } = await fixture(t);
  const pin = '?fg_source=' + await navigationSource(SCOPE, chrome);
  chrome.snapshot = 'different';
  for (const [path, label] of [
    ['issues/1', 'View issue #1'], ['pulls/1', 'View pull request #1'], ['tree/main/docs/', 'View latest directory'],
    ['blob/main/a%23%26%22', 'View latest file'], ['commit/' + OID, 'View this commit'],
  ]) {
    const retry = '/forge/demo/' + path;
    const { probes, reads } = state;
    const conflict = await request(retry + pin + '&next=outside');
    assert.equal(conflict.status, 409);
    const html = await conflict.text();
    assert.ok(html.includes(`href="${retry}">${label}</a>`), path);
    assert.doesNotMatch(html, /next=outside/);
    assert.equal(state.reads - reads, 1);
    assert.equal(state.probes - probes, 2);
  }
  for (const path of ['issues/00', 'blob/old/file', 'pulls/1/extra', 'blob/main/a%2fb', 'commit/aaaa']) {
    const html = await (await request('/forge/demo/' + path + pin)).text();
    assert.doesNotMatch(html, /class="btn primary" href=/, path);
  }
  state.onFrameRead = () => { state.visibility = 'private'; };
  assert.deepEqual(await result(await request('/forge/demo/issues/1' + pin)), await result(await request('/forge/absent/')));
});

test('public to private revocation blocks every old URL with KV intact, matching an absent repository', async t => {
  const f = await fixture(t);
  assert.match(await (await f.request()).text(), /Persisted source content/);
  const stored = f.values.size;
  f.state.visibility = 'private';
  const reads = f.state.reads;
  const absent = await result(await f.request('/forge/absent/'));
  for (const path of ['/forge/demo/', `/forge/demo/commit/${OID}`, `/forge/demo/raw/${BLOB}/note.txt`, '/forge/demo/_files.json', '/forge/demo/commit/aaaa', '/forge/demo/branches', '/forge/demo']) {
    assert.deepEqual(await result(await f.request(path)), absent, path);
  }
  assert.equal(f.state.reads, reads, 'private repository must not even read its generated frame');
  assert.equal(f.values.size, stored, 'revocation requires no KV cleanup');
  assert.equal(absent.status, 404);
  assert.equal(absent.body, 'Not found\n');
  f.state.visibility = 'public';
  assert.match(await (await f.request()).text(), /Persisted source content/, 'permitted twin still uses the same generated page');
});

test('owner lifecycle, missing authority, bad replies, and outages deny before KV reads', async t => {
  const f = await fixture(t);
  const denied = await result(repositoryUnavailable(new Request('https://frankengit.com/forge/absent/')));
  for (const patch of [
    { account_state: 'closing' }, { account_state: 'deleted' }, { account_state: null }, { controlled: false },
    { status: 404 }, { status: 401 }, { status: 500 }, { failure: true }, { body: {} },
  ]) {
    Object.assign(f.state, { account_state: 'active', controlled: true, status: 200, failure: false, body: undefined }, patch);
    assert.deepEqual(await result(await f.request()), denied, JSON.stringify(patch));
  }
  assert.equal(f.state.reads, 0);
  Object.assign(f.state, { account_state: 'read_only', controlled: true, status: 200, failure: false, body: undefined });
  assert.equal((await f.request()).status, 200, 'read-only owner retains public reads');
});

test('a privacy change during the KV read refuses already loaded content', async t => {
  const f = await fixture(t);
  f.state.onContentRead = () => { f.state.visibility = 'private'; };
  const response = await f.request();
  assert.equal(response.status, 404);
  assert.equal(await response.text(), 'Not found\n');
  assert.equal(f.state.probes, 2);
  assert.equal(f.state.reads, 2);
});

test('old or mismatched page provenance never becomes authority when a slug is rebound', async t => {
  const f = await fixture(t);
  for (const repository of [undefined, { ...BINDING, repositoryId: 'f'.repeat(32) }, { ...BINDING, route: '/old.git' }]) {
    f.chrome.repository = repository;
    const before = f.state.reads;
    const response = await f.request();
    assert.equal(response.status, 404);
    assert.equal(await response.text(), 'Not found\n');
    assert.equal(f.state.reads - before, 1, 'never read mismatched content');
  }
  f.chrome.repository = { ...BINDING, origin: 'http://127.0.0.1:8092' };
  const loopback = await f.request();
  assert.equal(loopback.status, 200, 'same canonical repository reached through loopback and a TLS proxy');
  assert.match(await loopback.text(), /Persisted source content/);
});

test('only shared viewer assets retain immutable cache headers', async t => {
  const f = await fixture(t);
  f.state.visibility = 'private';
  const response = await f.request(CSS_PATH);
  assert.equal(response.status, 200);
  assert.match(response.headers.get('cache-control'), /immutable/);
  assert.equal(f.state.probes, 0);
  assert.equal(f.state.reads, 0);
});

test('legacy unscoped payloads never acquire authority through a new repository frame', async t => {
  const f = await fixture(t);
  f.values.clear();
  f.values.set(await pageKey('demo', ''), { value: bytes('Legacy private page'), metadata: { t: 'Legacy', b: 'code' } });
  f.values.set(await pageKey('demo', `commit/${OID}`), { value: bytes('Legacy private commit'), metadata: { t: 'Legacy', b: 'commits' } });
  f.values.set(rawKey('demo', BLOB), { value: bytes('Legacy private raw', false), metadata: null });
  f.values.set(filesKey('demo'), { value: bytes('["Legacy private filename"]'), metadata: null });
  for (const path of ['/forge/demo/', `/forge/demo/commit/${OID}`, `/forge/demo/raw/${BLOB}/note.txt`, '/forge/demo/_files.json']) {
    const response = await f.request(path);
    assert.equal(response.status, 404, path);
    assert.doesNotMatch(await response.text(), /Legacy private/);
  }
});

test('rebound slug cannot serve the previous repository payload through its new public frame', async t => {
  const f = await fixture(t);
  const nextId = 'f'.repeat(32);
  f.env.FORGE_REPOSITORIES.demo.repositoryId = nextId;
  f.chrome.repository = { ...BINDING, repositoryId: nextId };
  f.state.body = {
    type: 'repository_visibility', schema_version: 1, repository_id: nextId, route: ROUTE,
    visibility: 'public', version: 4, controlled: true, account_state: 'active', deletion_date: null,
  };
  for (const path of ['/forge/demo/', `/forge/demo/commit/${OID}`, `/forge/demo/raw/${BLOB}/note.txt`, '/forge/demo/_files.json', '/forge/demo/commit/aaaa']) {
    const response = await f.request(path);
    assert.equal(response.status, 404, path);
    assert.doesNotMatch(await response.text(), /Persisted (source|commit|raw) content|private-after-revocation/);
  }
  f.values.set(await pageKey(repositoryScope('demo', nextId), ''), { value: bytes('New repository public page'), metadata: { t: 'Code', b: 'code' } });
  const allowed = await f.request();
  assert.equal(allowed.status, 200);
  assert.match(await allowed.text(), /New repository public page/);
});

test('trusted mapping rejects normalization and incomplete entries without legacy fallback', () => {
  const legacy = { FORGE_ORIGIN: ORIGIN, FORGE_ROUTE: ROUTE, FORGE_TOKEN: TOKEN };
  assert.deepEqual(configuredRepository(legacy, 'frankengit'), { ...BINDING, token: TOKEN });
  assert.equal(configuredRepository({ ...legacy, FORGE_REPOSITORIES: '{}' }, 'frankengit'), null);
  assert.equal(configuredRepository({ ...legacy, FORGE_REPOSITORIES: '{bad json' }, 'frankengit'), null);
  assert.equal(configuredRepository({ ...legacy, FORGE_REPOSITORIES: { frankengit: {} } }, 'frankengit'), null);
  assert.equal(configuredRepository({ ...legacy, FORGE_TOKEN: undefined }, 'frankengit').token, '');
  for (const route of ['/a/../repo.git', '/a/%2f/repo.git', '//repo.git', '/repo.git/', '/repo.git?x=1', '/a\\repo.git']) {
    assert.equal(configuredRepository({ ...legacy, FORGE_ROUTE: route, FORGE_REPOSITORY_ID: ID }, 'frankengit'), null, route);
  }
  for (const origin of ['ftp://example.test', 'https://user:pass@example.test', `${ORIGIN}/prefix`, `${ORIGIN}?x=1`]) {
    assert.equal(configuredRepository({ ...legacy, FORGE_ORIGIN: origin }, 'frankengit'), null, origin);
  }
});

test('visibility parser requires exact identity and complete canonical lifecycle fields', async () => {
  const valid = { type: 'repository_visibility', schema_version: 1, repository_id: ID, route: ROUTE, visibility: 'public', version: 0, controlled: true, account_state: 'active', deletion_date: null };
  const read = body => readPublicRepositoryVisibility(BINDING, TOKEN, { fetch: async () => Response.json(body) });
  assert.deepEqual(await read(valid), valid);
  for (const patch of [
    { type: 'public_repository_catalog' }, { schema_version: 2 }, { repository_id: 'f'.repeat(32) }, { route: '/other.git' },
    { visibility: 'private' }, { controlled: false }, { account_state: null }, { account_state: 'closing' },
    { deletion_date: 123 }, { deletion_date: undefined }, { version: -1 }, { version: '1' },
  ]) assert.equal(await read({ ...valid, ...patch }), null, JSON.stringify(patch));
  assert.equal(await readPublicRepositoryVisibility(BINDING, TOKEN, { fetch: async () => new Response('x'.repeat(8193)) }), null);
  assert.equal(await readPublicRepositoryVisibility(BINDING, TOKEN, { fetch: async () => Response.redirect('https://different.example.test') }), null);
  assert.equal(await readPublicRepositoryVisibility(BINDING, '', { fetch: async () => { throw new Error('must not fetch'); } }), null);
});

test('a stalled visibility response body is cancelled at the deadline', async () => {
  let cancelled = false;
  const response = new Response(new ReadableStream({ cancel() { cancelled = true; } }));
  const start = Date.now();
  assert.equal(await readPublicRepositoryVisibility(BINDING, TOKEN, { fetch: async () => response, timeoutMs: 20 }), null);
  assert.equal(cancelled, true);
  assert.ok(Date.now() - start < 2000);
});
