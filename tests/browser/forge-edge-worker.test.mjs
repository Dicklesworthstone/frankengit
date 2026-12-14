// Real Worker-module contract tests with a controlled origin. These exercise
// edge credential custody and disclosure; they do not qualify native fg auth,
// Cloudflare deployment, or the unfinished hosted sign-in journey.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { registerHooks } from 'node:module';

// The browser lane already runs Node with native TypeScript support. Resolve
// only the extensionless imports of the web project, whose Bun entrypoint
// otherwise does not need a Node loader. Production source is unchanged.
const web = new URL('../../web/', import.meta.url);
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (context.parentURL?.startsWith(web.href) && /^\.\.?\//.test(specifier)
      && !/\.[a-z0-9]+$/i.test(specifier)) {
      const candidate = new URL(`${specifier}.ts`, context.parentURL);
      if (existsSync(candidate)) return nextResolve(candidate.href, context);
    }
    return nextResolve(specifier, context);
  },
});
const { default: worker } = await import('../../web/worker.js');

const SITE = 'https://frankengit.com';
const ID = '1234567890abcdef1234567890abcdef';
const ROUTE = `/${ID}.git`;
const ORIGIN = 'https://forge.example.test';
const SHARED = 'edge-read-only-secret';
const SESSION = `fg_ses_${'1'.repeat(64)}`;
const PAT = `fg_pat_${'2'.repeat(64)}`;
const COOKIE = '__Host-frankengit-session';
const OID = 'a'.repeat(40);
const pkt = body => (Buffer.byteLength(body) + 4).toString(16).padStart(4, '0') + body;
const advertisement = pkt('# service=git-upload-pack\n') + '0000'
  + pkt(`${OID} refs/heads/main\0multi_ack side-band-64k\n`)
  + pkt(`${'b'.repeat(40)} refs/tags/v1\n`) + '0000';

function request(path = '/forge/frankengit.git/api/v1/source/tree', init = {}) {
  return new Request(`${SITE}${path}`, init);
}

function fixture(t, options = {}) {
  const calls = [];
  const state = {
    visibility: 'public', account_state: 'active', controlled: true,
    visibilityStatus: 200, contentStatus: null,
    contentCache: 'public, max-age=31536000, immutable',
    ...options,
  };
  const env = {
    FORGE_ORIGIN: ORIGIN, FORGE_ROUTE: ROUTE, FORGE_TOKEN: SHARED,
    ASSETS: {
      async fetch(req) {
        return new Response(`static ${new URL(req.url).pathname}`, {
          headers: { 'content-type': 'text/plain', 'cache-control': 'public, max-age=3600' },
        });
      },
    },
  };
  const permitted = new Set([`Bearer ${PAT}`, `Bearer ${SESSION}`, `Basic ${btoa(`alice:${PAT}`)}`]);
  t.mock.method(globalThis, 'fetch', async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    assert.equal(url.origin, ORIGIN, 'edge sends no credential to an unconfigured origin');
    const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
    const method = init.method ?? (input instanceof Request ? input.method : 'GET');
    const call = { url, headers, method, body: init.body, redirect: init.redirect, cache: init.cache };
    calls.push(call);
    if (url.pathname === `${ROUTE}/api/v1/visibility`) {
      state.beforeVisibility?.();
      if (state.visibilityError) throw new Error('origin unavailable');
      const body = state.visibilityBody ?? {
        type: 'repository_visibility', schema_version: 1, repository_id: ID,
        route: ROUTE, visibility: state.visibility, version: 4, controlled: state.controlled,
        account_state: state.account_state, deletion_date: null,
      };
      const result = Response.json(body, { status: state.visibilityStatus });
      state.afterVisibility?.();
      return result;
    }
    const authorization = headers.get('authorization');
    const canRead = headers.has('authorization') ? permitted.has(authorization)
      : state.visibility === 'public' && ['active', 'read_only'].includes(state.account_state);
    const status = state.contentStatus ?? (canRead ? 200 : 401);
    if (status >= 400) {
      return new Response('origin refusal contains a private repository name', {
        status, headers: { 'cache-control': state.contentCache, 'x-private-metadata': 'secret' },
      });
    }
    if (url.pathname === `${ROUTE}/info/refs`) {
      return new Response(advertisement, {
        headers: { 'content-type': 'application/x-git-upload-pack-advertisement', 'cache-control': state.contentCache },
      });
    }
    return new Response('repository bytes', {
      headers: { 'content-type': 'application/octet-stream', 'cache-control': state.contentCache },
    });
  });
  return {
    env, state, calls,
    probeCalls: () => calls.filter(c => c.url.pathname.endsWith('/api/v1/visibility')),
    payloadCalls: () => calls.filter(c => !c.url.pathname.endsWith('/api/v1/visibility')),
    send: (path, init) => worker.fetch(request(path, init), env),
  };
}

async function responseShape(response) {
  return { status: response.status, headers: [...response.headers], body: await response.text() };
}

function privateCache(response) {
  assert.match(response.headers.get('cache-control') ?? '', /(?:^|[,\s])no-store(?:$|[,\s])/);
  assert.doesNotMatch(response.headers.get('cache-control') ?? '', /public|immutable|max-age/);
}

test('anonymous public reads never receive the operator token and cannot be cached past a privacy change', async t => {
  const f = fixture(t);
  const response = await f.send();
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'repository bytes');
  privateCache(response);
  assert(f.probeCalls().length > 0, 'a current canonical visibility read precedes public serving');
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), null);
  assert.equal(f.payloadCalls()[0].cache, 'no-store', 'the origin gate is not replaced by a cached public payload');
  assert(f.probeCalls().every(c => c.headers.get('authorization') === `Bearer ${SHARED}`));
});

for (const authorization of [`Bearer ${PAT}`, `Basic ${btoa(`alice:${PAT}`)}`]) {
  test(`explicit ${authorization.split(' ')[0]} credential reaches private payload unchanged`, async t => {
    const f = fixture(t, { visibility: 'private' });
    const response = await f.send(undefined, {
      headers: { authorization, cookie: `${COOKIE}=${SESSION}; unrelated=secret` },
    });
    assert.equal(response.status, 200);
    assert.equal(await response.text(), 'repository bytes');
    privateCache(response);
    assert.equal(f.payloadCalls().length, 1);
    assert.equal(f.payloadCalls()[0].headers.get('authorization'), authorization);
    assert.equal(f.payloadCalls()[0].headers.get('cookie'), null, 'cookie jar never reaches fg');
    assert(!f.calls.some(c => c.headers.get('authorization') === `Bearer ${SHARED}`), 'signed-in requests never substitute the operator identity');
  });
}

test('the host-only session cookie forwards the exact account session as Bearer', async t => {
  const f = fixture(t, { visibility: 'private' });
  const response = await f.send(undefined, { headers: { cookie: `theme=dark; ${COOKIE}=${SESSION}; language=en` } });
  assert.equal(response.status, 200);
  privateCache(response);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), `Bearer ${SESSION}`);
  assert.equal(f.payloadCalls()[0].headers.get('cookie'), null);
  assert(!f.calls.some(c => c.headers.get('authorization') === `Bearer ${SHARED}`));
});

test('authenticated repository access does not require an anonymous probe credential', async t => {
  const f = fixture(t, { visibility: 'private' });
  f.env.FORGE_TOKEN = '';
  const response = await f.send(undefined, { headers: { authorization: `Bearer ${PAT}` } });
  assert.equal(response.status, 200);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), `Bearer ${PAT}`);
  assert.equal(f.probeCalls().length, 0);
});

for (const cookie of [
  COOKIE, `${COOKIE}=`, `${COOKIE}=fg_ses_short`, `${COOKIE}=fg_ses_${'A'.repeat(64)}`,
  `${COOKIE}=${encodeURIComponent(SESSION + ';')}`,
  `${COOKIE}=${SESSION}; ${COOKIE}=${SESSION}`,
  `${COOKIE}=${SESSION}; ${COOKIE}=fg_ses_invalid`,
]) {
  test(`malformed or repeated session cookie fails closed (${cookie.slice(0, 55)})`, async t => {
    const f = fixture(t);
    const response = await f.send(undefined, { headers: { cookie } });
    assert.equal(response.status, 401);
    privateCache(response);
    assert.equal(f.payloadCalls().length, 0, 'an invalid named session is not an anonymous public request');
    assert(!f.calls.some(c => c.headers.get('authorization') === `Bearer ${SHARED}`));
  });
}

test('an explicitly invalid Authorization is neither replaced by a cookie nor downgraded to anonymous', async t => {
  const f = fixture(t);
  const response = await f.send(undefined, {
    headers: { authorization: 'Bearer revoked', cookie: `${COOKIE}=${SESSION}` },
  });
  assert.equal(response.status, 401);
  privateCache(response);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), 'Bearer revoked');
  assert.equal(f.probeCalls().length, 0);
  assert.equal(await response.text(), 'Repository unavailable.\n');
});

test('an explicit empty Authorization cannot fall back to an otherwise valid session cookie', async t => {
  const f = fixture(t);
  const response = await f.send(undefined, {
    headers: { authorization: '', cookie: `${COOKIE}=${SESSION}` },
  });
  assert.equal(response.status, 401);
  privateCache(response);
  assert.equal(f.probeCalls().length, 0);
  assert(f.payloadCalls().length <= 1);
  if (f.payloadCalls().length) assert.equal(f.payloadCalls()[0].headers.get('authorization'), '');
});

test('an explicit valid credential wins even when the browser cookie is malformed', async t => {
  const f = fixture(t, { visibility: 'private' });
  const response = await f.send(undefined, {
    headers: { authorization: `Bearer ${PAT}`, cookie: `${COOKIE}=expired` },
  });
  assert.equal(response.status, 200);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), `Bearer ${PAT}`);
});

test('anonymous private and absent repositories have identical refusal bytes and headers', async t => {
  const f = fixture(t, { visibility: 'private' });
  const privateResponse = await f.send();
  const missingResponse = await f.send('/forge/missing.git/api/v1/source/tree');
  privateCache(privateResponse); privateCache(missingResponse);
  const privateShape = await responseShape(privateResponse);
  assert.equal(privateShape.status, 401);
  assert.equal(privateShape.body, 'Repository unavailable.\n');
  assert.deepEqual(privateShape, await responseShape(missingResponse));
  assert.equal(f.payloadCalls().length, 0);
});

for (const [suffix, init] of [
  ['', { headers: { accept: 'text/html' } }],
  ['/', { headers: { accept: 'text/html' } }],
  ['/ui/source/', { method: 'HEAD' }],
  ['/api/v1/source/apply', { method: 'POST', body: 'untrusted' }],
  ['/api/v1/source/tree?unexpected=1', { method: 'OPTIONS' }],
]) {
  test(`private route syntax and method do not reveal configuration (${init.method ?? 'GET'} ${suffix || '/'})`, async t => {
    const f = fixture(t, { visibility: 'private' });
    const privateResponse = await f.send(`/forge/frankengit.git${suffix}`, init);
    const missingResponse = await f.send(`/forge/missing.git${suffix}`, init);
    assert.equal(privateResponse.status, 401);
    privateCache(privateResponse); privateCache(missingResponse);
    assert.deepEqual(await responseShape(privateResponse), await responseShape(missingResponse));
    assert.equal(f.payloadCalls().length, 0);
  });
}

for (const change of [
  { account_state: 'closing' }, { account_state: 'deleted' }, { account_state: 'unknown' },
  { controlled: false, visibility: 'uncontrolled' }, { visibilityStatus: 401 },
  { visibilityError: true },
  { visibilityBody: { type: 'repository_visibility', schema_version: 1, controlled: true, visibility: 'public' } },
]) {
  test(`public fallback refuses unavailable or non-public authority (${JSON.stringify(change)})`, async t => {
    const f = fixture(t, change);
    const response = await f.send();
    assert.equal(response.status, 401);
    privateCache(response);
    assert.equal(f.payloadCalls().length, 0);
    assert.equal(await response.text(), 'Repository unavailable.\n');
  });
}

test('a repository made private after the visibility probe receives no privileged payload request', async t => {
  const f = fixture(t);
  f.state.afterVisibility = () => { f.state.visibility = 'private'; };
  const response = await f.send();
  assert.equal(response.status, 401);
  assert.equal(await response.text(), 'Repository unavailable.\n');
  privateCache(response);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), null);
});

test('a successful anonymous payload is discarded when the second visibility probe reports private', async t => {
  const f = fixture(t);
  let probes = 0;
  f.state.beforeVisibility = () => {
    if (++probes === 2) f.state.visibility = 'private';
  };
  const response = await f.send();
  assert.equal(response.status, 401);
  assert.equal(await response.text(), 'Repository unavailable.\n');
  privateCache(response);
  assert.equal(probes, 2);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), null);
  assert.deepEqual(f.calls.map(call => call.url.pathname), [
    `${ROUTE}/api/v1/visibility`, `${ROUTE}/api/v1/source/tree`, `${ROUTE}/api/v1/visibility`,
  ]);
});

test('the public status reads current public refs without borrowing either visitor or operator credentials', async t => {
  const f = fixture(t);
  const response = await f.send('/forge/_status', { headers: { authorization: `Bearer ${PAT}`, cookie: `${COOKIE}=${SESSION}` } });
  const body = await response.json();
  assert.equal(body.up, true);
  assert.equal(body.branches, 1); assert.equal(body.tags, 1); assert.equal(body.main, OID);
  privateCache(response);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), null);
});

for (const change of [{ visibility: 'private' }, { account_state: 'closing' }, { account_state: 'deleted' }, { visibilityError: true }]) {
  test(`status never exposes branch counts or tips for refused visibility (${JSON.stringify(change)})`, async t => {
    const f = fixture(t, change);
    const response = await f.send('/forge/_status');
    const body = await response.json();
    assert.equal(body.up, false);
    for (const field of ['branches', 'tags', 'main', 'repository_id', 'route', 'visibility', 'account_state']) assert.equal(Object.hasOwn(body, field), false, field);
    privateCache(response);
    assert.equal(f.payloadCalls().length, 0);
  });
}

test('status discards refused refs if visibility changes before its anonymous advertisement', async t => {
  const f = fixture(t);
  f.state.afterVisibility = () => { f.state.visibility = 'private'; };
  const response = await f.send('/forge/_status');
  const body = await response.json();
  assert.equal(body.up, false);
  assert.equal(Object.hasOwn(body, 'branches'), false);
  assert.equal(Object.hasOwn(body, 'main'), false);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), null);
});

test('status discards a valid advertisement when the second visibility probe reports a closing owner', async t => {
  const f = fixture(t);
  let probes = 0;
  f.state.beforeVisibility = () => {
    if (++probes === 2) f.state.account_state = 'closing';
  };
  const response = await f.send('/forge/_status');
  const body = await response.json();
  assert.equal(body.up, false);
  for (const field of ['branches', 'tags', 'main']) assert.equal(Object.hasOwn(body, field), false);
  privateCache(response);
  assert.equal(probes, 2);
  assert.equal(f.payloadCalls().length, 1);
  assert.equal(f.payloadCalls()[0].headers.get('authorization'), null);
  assert.deepEqual(f.calls.map(call => call.url.pathname), [
    `${ROUTE}/api/v1/visibility`, `${ROUTE}/info/refs`, `${ROUTE}/api/v1/visibility`,
  ]);
});

test('cookie-authenticated cross-site mutations refuse before contacting a repository', async t => {
  const f = fixture(t);
  const response = await f.send('/forge/frankengit.git/api/v1/source/apply', {
    method: 'POST', body: 'sensitive mutation',
    headers: { cookie: `${COOKIE}=${SESSION}`, origin: 'https://attacker.example', 'sec-fetch-site': 'cross-site' },
  });
  assert.equal(response.status, 403);
  privateCache(response);
  assert.equal(f.payloadCalls().length, 0);
});

test('a conflicting supplied Origin is never rewritten by a same-origin Fetch Metadata header', async t => {
  const f = fixture(t);
  const response = await f.send('/forge/frankengit.git/api/v1/source/apply', {
    method: 'POST', body: 'sensitive mutation',
    headers: { cookie: `${COOKIE}=${SESSION}`, origin: 'https://attacker.example', 'sec-fetch-site': 'same-origin' },
  });
  assert.equal(response.status, 403);
  assert.equal(f.payloadCalls().length, 0);
});

test('same-origin cookie mutations retain their exact body and account identity', async t => {
  const f = fixture(t);
  const body = 'intent=publish&message=exact%20bytes';
  const response = await f.send('/forge/frankengit.git/api/v1/source/apply', {
    method: 'POST', body,
    headers: { cookie: `${COOKIE}=${SESSION}`, origin: SITE, 'sec-fetch-site': 'same-origin', 'content-type': 'application/x-www-form-urlencoded', 'idempotency-key': 'retained-change-0001' },
  });
  assert.equal(response.status, 200);
  privateCache(response);
  const call = f.payloadCalls()[0];
  assert.equal(call.method, 'POST');
  assert.equal(call.headers.get('authorization'), `Bearer ${SESSION}`);
  assert.equal(call.headers.get('origin'), SITE);
  assert.equal(call.headers.get('idempotency-key'), 'retained-change-0001');
  assert.equal(await new Response(call.body).text(), body);
  assert.equal(call.redirect, 'manual');
});

test('non-repository static assets retain their existing public caching policy', async t => {
  const f = fixture(t);
  const response = await f.send('/about/');
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'static /about/');
  assert.equal(response.headers.get('cache-control'), 'public, max-age=3600');
  assert.equal(f.calls.length, 0);
});
