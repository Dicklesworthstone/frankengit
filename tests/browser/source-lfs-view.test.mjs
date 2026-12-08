// Exercise the mounted source page through a real loopback HTTP connection.
// The server below speaks the native response formats. It is not an fg node.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mount } from '../../crates/fgit-node/src/smart_http/server/browser/browser.mjs';
import { fixture, dom, waitFor, webcrypto } from './source-browser-fixtures.mjs';

const sourceToken = 'a'.repeat(64), lfsToken = 'b'.repeat(64);
const payload = Buffer.from([0, 255, 50, 71, 0, 13, 10]);
const oid = createHash('sha256').update(payload).digest('hex');
const pointer = Buffer.from(`version https://git-lfs.github.com/spec/v1\noid sha256:${oid}\nsize ${payload.length}\n`);
async function serve(t, { format = 'sha1', bytes = pointer, kind = 'file', serveObject, changeBlob = x => x } = {}) {
  const file = fixture(format, bytes, kind, Buffer.from('asset.bin'));
  const route = '/tenant/project';
  const seen = [], unexpected = [];
  const server = createServer(async (req, res) => {
    seen.push({ path: req.url, method: req.method, credential: req.headers.authorization });
    const json = body => {
      const encoded = JSON.stringify(body);
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(encoded) }).end(encoded);
    };
    if (req.url === route + '/api/v1/source/tree' || req.url === route + '/api/v1/source/blob') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const fields = new URLSearchParams(body);
      if (req.method !== 'POST' || req.headers.authorization !== 'Bearer ' + sourceToken) return res.writeHead(401).end();
      if (req.url.endsWith('/tree')) return json(file.tree());
      if (fields.get('path_hex') !== file.path || fields.get('expected_head') !== file.common.snapshot_token ||
          fields.get('expected_commit') !== file.common.source_commit) return res.writeHead(409).end();
      return json(changeBlob(file.blob()));
    }
    if (req.url === `${route}/info/lfs/objects/${oid}/${payload.length}` && req.method === 'GET') {
      if (req.headers.authorization !== 'Bearer ' + lfsToken) return res.writeHead(403).end();
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Length', payload.length);
      res.setHeader('ETag', `"sha256-${oid}-${payload.length}"`);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Accept-Ranges', 'bytes');
      if (serveObject) return serveObject(res);
      return res.end(payload);
    }
    unexpected.push(req.url);
    res.writeHead(404).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    assert.deepEqual(unexpected, []);
  });
  const location = new URL(`http://127.0.0.1:${server.address().port}${route}/ui/`);
  const d = dom(), client = mount(d.document, location, fetch, { cryptoImpl: webcrypto, urlApi: d.urlApi });
  t.after(() => client.disconnect());
  d.get('token').value = sourceToken; d.get('format').value = format;
  d.get('connection').emit('submit');
  const findButton = name => d.buttons('content').find(button => button.textContent === name);
  await waitFor(() => findButton('asset.bin'));
  findButton('asset.bin').click();
  await waitFor(() => seen.length >= 2 && d.get('cancel-read').disabled);
  const form = () => d.get('content').all().find(n => n.tagName === 'FORM');
  const input = () => form()?.all().find(n => n.tagName === 'INPUT');
  const submit = credential => {
    assert.ok(form()); const field = input(); field.value = credential;
    form().emit('submit'); assert.equal(field.value, '');
  };
  return { ...d, client, seen, form, input, submit, findButton };
}

for (const format of ['sha1', 'sha256']) {
  test(format + ' source pointer selects and downloads only its independently authorized binary payload', async t => {
    const page = await serve(t, { format, kind: format === 'sha1' ? 'file' : 'executable' });
    const form = page.form();
    assert.ok(form);
    assert.equal(page.input().type, 'password');
    assert.equal(page.seen.length, 2);
    assert.equal(page.urls.size, 0);
    page.submit('');
    assert.equal(page.seen.length, 2);
    page.submit(lfsToken);
    await waitFor(() => page.findButton('Save verified LFS payload'));
    assert.equal(page.urls.size, 0);
    assert.deepEqual(page.seen.map(r => r.credential), [sourceToken, sourceToken, lfsToken].map(v => 'Bearer ' + v));
    const save = page.findButton('Save verified LFS payload');
    save.click();
    assert.equal(page.document.downloads[0].filename, `lfs-${oid}.bin`);
    const saved = page.urls.get(page.document.downloads[0].href);
    assert.equal(saved.type, 'application/octet-stream');
    assert.deepEqual(Buffer.from(await saved.arrayBuffer()), payload);
    page.client.disconnect();
    form.emit('submit'); save.click();
    assert.equal(page.seen.length, 3);
    assert.equal(page.urls.size, 0); assert.equal(page.document.downloads.length, 1);
  });
}

test('an LFS credential refusal allows re-entry without losing the verified pointer or leaking the source token', async t => {
  const page = await serve(t);
  page.submit('d'.repeat(64));
  await waitFor(() => page.seen.length === 3 && page.form());
  assert.equal(page.input().value, '');
  assert.equal(page.urls.size, 0);
  page.submit(lfsToken);
  await waitFor(() => page.findButton('Save verified LFS payload'));
  assert.deepEqual(page.seen.slice(2).map(r => r.credential), ['Bearer ' + 'd'.repeat(64), 'Bearer ' + lfsToken]);
});

test('a complete response with altered payload bytes never becomes a download', async t => {
  const page = await serve(t, { serveObject: res => res.end(Buffer.alloc(payload.length, 1)) });
  page.submit(lfsToken);
  await waitFor(() => page.seen.length === 3 && page.form());
  assert.equal(page.findButton('Save verified LFS payload'), undefined);
  assert.equal(page.urls.size, 0); assert.equal(page.document.downloads.length, 0);
});

test('canceling a partial transfer discards bytes and stale controls', async t => {
  let written;
  const prefix = new Promise(r => { written = r; });
  const page = await serve(t, { serveObject: res => { res.write(payload.subarray(0, 2)); written(); } });
  const oldForm = page.form(); page.submit(lfsToken); await prefix;
  page.client.cancel(); oldForm.emit('submit');
  await new Promise(setImmediate);
  assert.equal(page.findButton('Save verified LFS payload'), undefined);
  assert.equal(page.urls.size, 0); assert.equal(page.seen.length, 3);
});

test('unsubmitted credentials are cleared when leaving the file', async t => {
  const page = await serve(t); const input = page.input(), form = page.form();
  input.value = lfsToken;
  page.document.defaultView.emit('pagehide');
  assert.equal(input.value, ''); form.emit('submit'); assert.equal(page.seen.length, 2);
});

for (const [name, opts] of [
  ['symlink', { kind: 'symlink' }],
  ['extension-bearing pointer', { bytes: Buffer.from(pointer.toString().replace('oid sha256:', 'ext-1-data x\noid sha256:')) }],
  ['ordinary text', { bytes: Buffer.from('hello\n') }],
  ['excessive payload', { bytes: Buffer.from(pointer.toString().replace('size 7', 'size 67108865')) }],
  ['wrong Git blob bytes', { changeBlob: b => ({ ...b, content_hex: '00' + b.content_hex.slice(2) }) }],
]) {
  test(name + ' cannot request an LFS payload', async t => {
    const page = await serve(t, opts);
    assert.equal(page.form(), undefined);
    if (name === 'wrong Git blob bytes') assert.match(page.get('status').textContent, /identity verification failed/);
    else assert.ok(page.findButton('Verify complete file for download'));
    if (name === 'excessive payload') assert.match(page.get('content').textContent, /64 MiB/);
    assert.equal(page.seen.length, 2); assert.equal(page.urls.size, 0);
  });
}
