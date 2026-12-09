import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { setImmediate as turn } from 'node:timers/promises';
import { MAX_LFS_DOWNLOAD_BYTES, parseLfsPointer, downloadLfsPayload }
  from '../../crates/fgit-node/src/smart_http/server/browser/source-lfs.mjs';

const ascii = text => new TextEncoder().encode(text);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const payload = Uint8Array.of(0, 1, 255, 0, 10, 13);
const version = 'version https://git-lfs.github.com/spec/v1';
const pointerText = (oid, size) => `${version}\noid sha256:${oid}\nsize ${size}\n`;
const pointer = parseLfsPointer(ascii(pointerText(sha256(payload), payload.length)));
const token = 'e1'.repeat(32);
const href = 'https://forge.example/team/repository/ui/';
function headers(p = pointer) {
  return new Headers({
    'Content-Type': 'application/octet-stream', 'Content-Length': p.size,
    'Cache-Control': 'private, no-store', 'ETag': `"sha256-${p.oid}-${p.size}"`,
  });
}
function download(response, options = {}) {
  return downloadLfsPayload({ href, pointer, token, cryptoImpl: webcrypto,
    fetchImpl: async () => response, ...options });
}

test('recognizes exactly the native three-line pointer including its unsigned 64-bit byte count', () => {
  const id = sha256(payload);
  for (const size of ['0', '6', '18446744073709551615']) {
    const value = parseLfsPointer(ascii(pointerText(id, size)));
    assert.deepEqual(value, { oid: id, size });
    assert.ok(Object.isFrozen(value));
  }
  const valid = pointerText(id, '6');
  for (const text of [
    valid.trimEnd(), valid + '\n', valid + 'extra\n', valid.replaceAll('\n', '\r\n'),
    '\ufeff' + valid, ' ' + valid, valid.replace(/oid /, 'ext-1-custom x\noid '),
    valid.replace('github.com', 'example.com'), valid.replace('/v1', '/v2'),
    valid.replace(id, id.toUpperCase()), valid.replace(id, id.slice(2)),
    valid.replace('sha256:', 'sha1:'), valid.replace('size ', 'size  '),
    ...['-1', '06', '1e2', '+6', '18446744073709551616'].map(size => pointerText(id, size)),
  ]) assert.equal(parseLfsPointer(ascii(text)), null);
  assert.equal(parseLfsPointer(new Uint8Array(1025)), null);
  assert.equal(parseLfsPointer(new Uint8Array([0xfe, 0xff])), null);
  assert.equal(parseLfsPointer(valid), null);
});

test('binds an unframed SHA-256 to actual binary bytes and to the exact repository route', async () => {
  const signal = AbortSignal.timeout(1000);
  for (const page of [href, 'http://127.0.0.1:9141/repo.git/ui/', 'https://site.example/org/repo.git/ui/']) {
    let calls = 0;
    const got = await download(null, { href: page, signal, fetchImpl: async (url, init) => {
      calls++;
      assert.equal(url.href, `${page.slice(0, -'ui/'.length)}info/lfs/objects/${pointer.oid}/6`);
      assert.equal(url.search, ''); assert.ok(!url.href.includes(token));
      assert.equal(init.signal, signal); assert.equal(init.method, 'GET');
      assert.deepEqual(init.headers, { Authorization: `Bearer ${token}`, Accept: 'application/octet-stream' });
      assert.deepEqual([init.mode, init.redirect, init.credentials, init.cache, init.referrerPolicy],
        ['same-origin', 'error', 'omit', 'no-store', 'no-referrer']);
      return new Response(new ReadableStream({ start(controller) {
        controller.enqueue(payload.slice(0, 2)); controller.enqueue(payload.slice(2)); controller.close();
      } }), { headers: headers() });
    } });
    assert.equal(calls, 1); assert.deepEqual(got, payload);
  }
});

test('verifies empty representations and a zero-byte download limit', async () => {
  const bytes = new Uint8Array(0), empty = parseLfsPointer(ascii(pointerText(sha256(bytes), '0')));
  for (const body of [null, bytes]) {
    assert.deepEqual(await download(new Response(body, { headers: headers(empty) }),
      { pointer: empty, maxBytes: 0 }), bytes);
  }
});

test('rejects malformed selectors, excessive allocation and unsafe routes before sending any credential', async () => {
  let calls = 0;
  const never = async () => { calls++; throw Error('unexpected network request'); };
  for (const override of [
    { token: 'oops' }, { token: token + '\n' }, { maxBytes: 5 }, { maxBytes: MAX_LFS_DOWNLOAD_BYTES + 1 },
    { maxBytes: -1 }, { maxBytes: NaN }, { pointer: { ...pointer, size: '18446744073709551615' } },
    { pointer: { ...pointer, oid: pointer.oid + '/another' } }, { pointer: { ...pointer, size: '/secret' } },
    { pointer: { ...pointer, size: 6 } }, { cryptoImpl: {} },
    ...['http://host.invalid/repo.git/ui/', 'https://host.invalid/ui/', 'https://x:p@host.invalid/repo/ui/',
      'https://host.invalid/-org/repo/ui/', 'https://host.invalid/%2e%2e/repo/ui/',
      'https://host.invalid/elsewhere/../repo/ui/', 'https://host.invalid/org//repo/ui/',
      'https://host.invalid/org%2frepo/ui/', 'https://host.invalid/org/repo/ui/search/',
      'https://host.invalid/repo/ui/?', 'https://host.invalid/repo/ui/#'].map(href => ({ href })),
  ]) await assert.rejects(download(null, { ...override, fetchImpl: never }));
  assert.equal(calls, 0);
});

test('refuses incomplete, transformed, redirected or weakly identified responses before reading their bodies', async () => {
  const badHeaders = [
    ['Content-Type', 'text/html'], ['Content-Length', '7'], ['Content-Length', '06'],
    ['Content-Encoding', 'gzip'], ['Content-Range', 'bytes 0-5/6'],
    ['ETag', `W/"sha256-${pointer.oid}-6"`], ['Cache-Control', 'public'],
    ['Content-Length', null], ['ETag', null],
  ];
  const cases = [
    ...badHeaders.map(([name, value]) => ({ name, value })),
    { status: 206 }, { status: 401 }, { status: 403 }, { status: 404 }, { status: 503 },
    { redirected: true }, { url: 'https://another.example/info/lfs/objects/x/6' },
  ];
  for (const sample of cases) {
    let reads = 0, cancelled = 0;
    const body = new ReadableStream({ pull() { reads++; }, cancel() { cancelled++; } }, { highWaterMark: 0 });
    const h = headers();
    if (sample.name) {
      if (sample.value === null) h.delete(sample.name);
      else h.set(sample.name, sample.value);
    }
    const response = new Response(body, { status: sample.status ?? 200, headers: h });
    if (sample.redirected) Object.defineProperty(response, 'redirected', { value: true });
    if (sample.url) Object.defineProperty(response, 'url', { value: sample.url });
    await assert.rejects(download(response), error => !error.message.includes(token));
    assert.equal(reads, 0); assert.equal(cancelled, 1); assert.equal(body.locked, false);
  }
});

test('refuses same-length corruption, short, oversized and endlessly empty bodies', async () => {
  const corrupt = payload.slice(); corrupt[1] ^= 1;
  for (const [body, pattern] of [[corrupt, /SHA-256/], [null, /Truncated/],
    [payload.slice(1), /Truncated/], [new Uint8Array(7), /excess/],
    [new ReadableStream({ pull(c) { c.enqueue(new Uint8Array()); } }), /no progress/]]) {
    await assert.rejects(download(new Response(body, { headers: headers() })), pattern);
  }
});

test('cancellation while waiting for a chunk releases the reader even if underlying cleanup stalls', async () => {
  const controller = new AbortController();
  let cancelled = false;
  const body = new ReadableStream({ cancel() { cancelled = true; return new Promise(() => {}); } });
  const receiving = download(new Response(body, { headers: headers() }), { signal: controller.signal });
  await turn(); assert.equal(body.locked, true);
  controller.abort(new Error('source selection changed'));
  await assert.rejects(receiving, /selection changed/);
  assert.equal(body.locked, false); assert.equal(cancelled, true);
});

test('cancellation before fetch or during SHA-256 cannot release a stale download', async () => {
  const controller = new AbortController();
  const response = new Response(payload, { headers: headers() });
  let finish;
  const cryptoImpl = { subtle: { digest() { return new Promise(resolve => { finish = resolve; }); } } };
  const receiving = download(response, { signal: controller.signal, cryptoImpl });
  await turn(); assert.equal(typeof finish, 'function');
  controller.abort(new Error('download cancelled'));
  finish(Buffer.from(pointer.oid, 'hex'));
  await assert.rejects(receiving, /download cancelled/);
  let calls = 0;
  await assert.rejects(download(null, { signal: controller.signal, fetchImpl: () => { calls++; } }), /download cancelled/);
  assert.equal(calls, 0);
});
