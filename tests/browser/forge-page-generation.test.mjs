// The generator's actual admission/store and native source client, with controlled fg replies.
// Local files exercise publication; these tests do not claim a live Cloudflare KV deployment.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
const { generationRepository, publicPageStore } = await import('../../web/src/viewer/publication.ts');
const { advertisedRefs, wholeTree, ForgeHttpError } = await import('../../web/src/viewer/forge.ts');

const ID = '1234567890abcdef1234567890abcdef';
const ROUTE = `/${ID}.git`;
const ORIGIN = 'https://forge.example.test';
const TOKEN = 'private-probe-credential';
const BINDING = { origin: ORIGIN, route: ROUTE, repositoryId: ID };
const OID = 'a'.repeat(40);
const BLOB = 'b'.repeat(40);
const pkt = text => (Buffer.byteLength(text) + 4).toString(16).padStart(4, '0') + text;
const advertisement = pkt('# service=git-upload-pack\n') + '0000' + pkt(`${OID} refs/heads/main\0symref=HEAD:refs/heads/main\n`) + '0000';

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'frankengit-public-pages-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stateDir = join(root, 'state');
  const output = join(root, 'output');
  const state = { visibility: 'public', account_state: 'active', status: 200, probes: 0, sourceStatus: 404 };
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (input, init = {}) => {
    const url = new URL(String(input));
    const headers = new Headers(init.headers);
    const call = { url, headers, method: init.method ?? 'GET' };
    calls.push(call);
    assert.equal(url.origin, ORIGIN);
    if (url.pathname === `${ROUTE}/api/v1/visibility`) {
      state.probes++;
      if (state.revokeAt === state.probes) state.visibility = 'private';
      assert.equal(headers.get('authorization'), `Bearer ${TOKEN}`);
      return Response.json({
        type: 'repository_visibility', schema_version: 1, repository_id: ID, route: ROUTE,
        visibility: state.visibility, version: 1, controlled: true, account_state: state.account_state, deletion_date: null,
      }, { status: state.status });
    }
    assert.equal(headers.has('authorization'), false, 'data reads cannot borrow the visibility probe credential');
    assert.equal(init.redirect, 'manual');
    if (state.visibility !== 'public') return Response.json({ error: 'unauthenticated' }, { status: 401 });
    if (url.pathname === `${ROUTE}/info/refs`) return new Response(advertisement, { headers: { 'content-type': 'application/x-git-upload-pack-advertisement' } });
    if (state.sourceStatus === 200) return Response.json({
      type: 'source_whole_tree', schema_version: 1, tenant_id: '1'.repeat(32), repository_id: ID,
      repository_incarnation: '2'.repeat(32), source_head: 'fixture-head', object_format: 'sha1',
      ref: 'refs/heads/main', ref_hex: Buffer.from('refs/heads/main').toString('hex'),
      read_only: true, transaction_created: false, published: false, commit: OID, root_tree: 'c'.repeat(40),
      snapshot_token: 'source-fixture', source_ref_tip: OID,
      entries: [{ path_hex: Buffer.from('note.txt').toString('hex'), mode: '100644', kind: 'file', object_id: BLOB, size: 11 }],
      next_after_path_hex: null,
    });
    return Response.json({ error: 'source_unavailable' }, { status: state.sourceStatus });
  });
  const store = () => publicPageStore(BINDING, TOKEN, stateDir, { kind: 'dir', dir: output }, 5);
  return { root, stateDir, output, state, calls, store };
}

test('private, closing, deleted, and unverified generation creates no state or output directory', async t => {
  const f = fixture(t);
  for (const patch of [
    { visibility: 'private' }, { account_state: 'closing' }, { account_state: 'deleted' }, { account_state: null }, { status: 404 }, { status: 401 },
  ]) {
    Object.assign(f.state, { visibility: 'public', account_state: 'active', status: 200 }, patch);
    await assert.rejects(f.store(), /Refusing generated pages/);
    assert.equal(existsSync(f.stateDir), false, JSON.stringify(patch));
    assert.equal(existsSync(f.output), false, JSON.stringify(patch));
  }
  assert.equal(f.calls.every(call => call.url.pathname.endsWith('/api/v1/visibility')), true);
});

test('public generation writes its allowed twin between fresh publication permits', async t => {
  const f = fixture(t);
  const store = await f.store();
  const key = 'page:demo:home';
  await store.put({ key, value: new TextEncoder().encode('Allowed public source'), metadata: { title: 'Home' } });
  assert.deepEqual(readdirSync(f.output), [], 'buffered pages are not written before a batch permit');
  await store.close();
  assert.equal(f.state.probes, 3);
  const name = createHash('sha256').update(key).digest('hex');
  assert.equal(readFileSync(join(f.output, name), 'utf8'), 'Allowed public source');
  assert.deepEqual(JSON.parse(readFileSync(join(f.output, `${name}.json`), 'utf8')), { key, metadata: { title: 'Home' } });
  assert.deepEqual(store.written, [key]);
});

test('revocation before a publication batch leaves buffered content and manifest unpublished', async t => {
  const f = fixture(t);
  const store = await f.store();
  await store.put({ key: 'page:demo:secret', value: new TextEncoder().encode('Never publish this content') });
  f.state.visibility = 'private';
  await assert.rejects(store.close(), /Refusing generated pages/);
  assert.deepEqual(readdirSync(f.output), []);
  assert.deepEqual(readdirSync(f.stateDir), []);
  assert.deepEqual(store.written, []);
  assert.equal(f.state.probes, 2);
});

test('a later batch gets a new permit and cannot publish after an owner starts closing', async t => {
  const f = fixture(t);
  const store = await f.store();
  await store.put({ key: 'page:demo:first', value: new TextEncoder().encode('Initially public') });
  await store.flush();
  const previous = readdirSync(f.output).sort();
  f.state.account_state = 'closing';
  await store.put({ key: 'page:demo:later', value: new TextEncoder().encode('Never publish later') });
  await assert.rejects(store.flush(), /Refusing generated pages/);
  assert.deepEqual(readdirSync(f.output).sort(), previous);
  assert.deepEqual(store.written, ['page:demo:first']);
  assert.equal(f.state.probes, 4);
});

test('a visibility change during a batch prevents its manifest from marking publication complete', async t => {
  const f = fixture(t);
  const store = await f.store();
  await store.put({ key: 'page:demo:inflight', value: new TextEncoder().encode('Initially public') });
  f.state.revokeAt = 3;
  await assert.rejects(store.flush(), /Refusing generated pages/);
  assert.equal(readdirSync(f.output).length, 2, 'a storage write may already have completed; live serving remains gated');
  assert.deepEqual(readdirSync(f.stateDir), []);
  assert.deepEqual(store.written, []);
});

test('the source client reads public refs and POST source without a token, then refuses a privacy change', async t => {
  const f = fixture(t);
  const forge = { url: ORIGIN + ROUTE, token: '' };
  await f.store();
  const refs = await advertisedRefs(forge);
  assert.equal(refs.refs.get('refs/heads/main'), OID);
  f.state.sourceStatus = 200;
  const tree = await wholeTree(forge, { ref: 'refs/heads/main', format: 'sha1', expectedRefTip: OID });
  assert.deepEqual(tree.entries, [{ mode: '100644', type: 'blob', oid: BLOB, size: 11, path: 'note.txt' }]);
  f.state.visibility = 'private';
  await assert.rejects(advertisedRefs(forge), /forge ref advertisement: 401/);
  await assert.rejects(wholeTree(forge, { ref: 'refs/heads/main', format: 'sha1', expectedRefTip: OID }), error => error instanceof ForgeHttpError && error.status === 401);
  assert.deepEqual(readdirSync(f.output), []);
});

test('a missing native source endpoint is a typed refusal with no generated output', async t => {
  const f = fixture(t);
  await f.store();
  await assert.rejects(
    wholeTree({ url: ORIGIN + ROUTE, token: '' }, { ref: 'refs/heads/main', format: 'sha1', expectedRefTip: OID }),
    error => error instanceof ForgeHttpError && error.status === 404 && error.path === '/api/v1/source/whole-tree',
  );
  assert.deepEqual(readdirSync(f.output), []);
  assert.equal(f.calls.filter(call => !call.url.pathname.endsWith('/api/v1/visibility')).length, 1);
});

test('generation route identity comes from operator configuration and rejects URL decorations', () => {
  assert.deepEqual(generationRepository(ORIGIN + ROUTE), BINDING);
  assert.deepEqual(generationRepository(`${ORIGIN}/alias.git`, ID), { ...BINDING, route: '/alias.git' });
  for (const url of [`${ORIGIN}/alias.git`, `${ORIGIN}${ROUTE}?x=1`, `${ORIGIN}${ROUTE}#fragment`, `https://user:pass@forge.example.test${ROUTE}`, `${ORIGIN}/%2e%2e/${ID}.git`, `file:///tmp/${ID}.git`]) {
    assert.throws(() => generationRepository(url), undefined, url);
  }
});
