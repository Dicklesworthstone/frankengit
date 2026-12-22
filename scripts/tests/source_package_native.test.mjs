// Real fg is opt-in. The schema peer is used only for preflight/provider controls;
// generated saved context selects actual native objects, not a search oracle.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, chmod, lstat, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { spawn } from 'node:child_process';
import { createServer, request } from 'node:http';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { captureSourcePackage, inspectSourcePackage } from '../operator/source_package.mjs';
import { captureContextProof, inspectContextProof } from '../operator/source_context_proof.mjs';
import { validate } from '../operator/source_context.mjs';
import { createSession, inspectSession, runSessionStep } from '../operator/source_context_session.mjs';
import { runNativeProcess } from '../lib/native-process-owner.mjs';
import { fixture, peer, TOKEN, sha256 } from './source_package_fixture.mjs';
import { listenForFetch } from '../../tests/fetch-peer.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const FG = process.env.FG_NATIVE_BIN;
const pin = `alg:1:${'a'.repeat(64)}`;
function pinnedFixture(format) {
  const f = fixture(format); f.envelope.snapshot_token = pin; f.context.retrieval.snapshot_token = pin; return f;
}
test('native capture requires an independent head before any source request', async t => {
  const p = await peer(t, pinnedFixture());
  const selected = { ...p.selected, expected_head: null };
  await assert.rejects(captureSourcePackage(p.context, p.contextHash, selected, p.expected, TOKEN,
    { nativeFg: process.execPath }), /independent.*head/i);
  assert.equal(p.requests.length, 0);
});
test('native capture refuses unsupported URL and proof-call budget before network', async t => {
  const p = await peer(t, pinnedFixture());
  const context = Buffer.from(JSON.stringify(p.f.context));
  await assert.rejects(captureSourcePackage(context, sha256(context),
    { ...p.selected, endpoint: 'https://example.invalid/repo' }, p.expected, TOKEN,
    { nativeFg: process.execPath }), /numeric.loopback/i);
  await assert.rejects(captureSourcePackage(p.context, p.contextHash, p.selected, p.expected, TOKEN,
    { nativeFg: process.execPath, limits: { package: { maxBlobRequests: 9 } } }), /proof.*budget/i);
  assert.equal(p.requests.length, 0);
});
test('successful wrong provider cannot substitute an empty-file native receipt', async t => {
  const p = await peer(t, pinnedFixture());
  const directory = await mkdtemp(join(tmpdir(), 'fg-package-empty-provider-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const provider = join(directory, 'provider.mjs');
  // Own the executable fixture: system binaries can belong to an unrelated
  // image user and must still fail the production executable-custody check.
  await writeFile(provider, `#!${process.execPath}\n`, { mode: 0o700 });
  await assert.rejects(captureSourcePackage(p.context, p.contextHash, p.selected, p.expected, TOKEN,
    { nativeFg: provider }), error => error.code === 'native_source_proof_invalid_report');
  assert.ok(p.requests.length > 0, 'existing content verification still runs');
});
test('unknown scratch from an explicit stand-in is retained and reported', async t => {
  const p = await peer(t, pinnedFixture());
  const directory = await mkdtemp(join(tmpdir(), 'fg-package-provider-')), provider = join(directory, 'provider.mjs');
  await writeFile(provider, `#!${process.execPath}\nimport {writeFileSync} from 'node:fs';\nimport {dirname,join} from 'node:path';\nconst output=process.argv[process.argv.indexOf('--output')+1];\nwriteFileSync(join(dirname(output),'unknown'),'retain this evidence',{mode:0o600});\n`, { mode: 0o700 });
  let retained;
  await assert.rejects(captureSourcePackage(p.context, p.contextHash, p.selected, p.expected, TOKEN,
    { nativeFg: provider }), asyncError => {
      assert.equal(asyncError.code, 'native_source_proof_invalid_report');
      assert.ok(asyncError.nativeScratch); retained = asyncError.nativeScratch; t.diagnostic(`retained unknown scratch: ${asyncError.nativeScratch}`);
      return true;
    });
  assert.equal(await readFile(join(retained, 'unknown'), 'utf8'), 'retain this evidence');
  assert.equal((await lstat(join(retained, 'token'))).mode & 0o777, 0o600);
});

async function run(dir, label, executable, args, expected = 0) {
  const r = await runNativeProcess(executable, args, { timeoutMs: 60000, stdoutLimit: 16 * 1024 * 1024,
    stderrLimit: 1024 * 1024 });
  await writeFile(join(dir, `${label}.stdout`), r.stdout, { flag: 'wx', mode: 0o600 });
  await writeFile(join(dir, `${label}.stderr`), r.stderr, { flag: 'wx', mode: 0o600 });
  assert.equal(r.signal, null); assert.equal(r.code, expected, r.stderr.toString()); return r;
}
async function native(t, format, { rawRef = false, indexed = false, boundary = 65536, moveHead = false } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'fg-native-package-test-')); await chmod(dir, 0o700);
  t.diagnostic(`retained native artifacts: ${dir}`);
  const omitted = indexed ? Buffer.alloc(8 * 1024 * 1024 + 1, 120) : null;
  // Keep the original terms at their exact offsets. Start a separate word
  // one byte before the chosen page boundary, splitting the first scalar.
  const first = 'İSTANBUL\nΟΣ 東京 ' + 'İ'.repeat(64) + '\n';
  const prefix = indexed ? first + ' '.repeat(boundary - 1 - Buffer.byteLength(first)) + 'İ東京\n' : '';
  const f = fixture(format, { omitted, prefix });
  const source = join(dir, 'source'), storage = join(dir, 'node');
  await mkdir(join(source, 'refs/heads'), { recursive: true, mode: 0o700 });
  await writeFile(join(source, 'HEAD'), 'ref: refs/heads/main\n');
  await writeFile(join(source, 'config'), `[core]\nbare = true\nrepositoryformatversion = ${format === 'sha1' ? '0\n' : '1\n[extensions]\nobjectformat = sha256\n'}`);
  async function loose(kind, body) {
    const framed = Buffer.concat([Buffer.from(`${kind} ${body.length}\0`), body]);
    const id = createHash(format).update(framed).digest('hex'), parent = join(source, 'objects', id.slice(0, 2));
    await mkdir(parent, { recursive: true, mode: 0o700 });
    await writeFile(join(parent, id.slice(2)), deflateSync(framed)); return id;
  }
  for (const row of f.rows) assert.equal(await loose('blob', row.bytes), row.id);
  const large = omitted && await loose('blob', omitted);
  await loose('blob', Buffer.from('/private')); await loose('tree', Buffer.alloc(0));
  for (const tree of f.trees.values()) assert.equal(await loose('tree', tree.bytes), tree.id);
  assert.equal(await loose('commit', f.commit), f.commitId);
  await writeFile(join(source, 'refs/heads/main'), `${f.commitId}\n`);
  const rawReference = Buffer.concat([Buffer.from('refs/heads/'), Buffer.from([0xff])]);
  if (rawRef) await writeFile(Buffer.concat([Buffer.from(`${source}/`), rawReference]), `${f.commitId}\n`);
  const ids = [f.envelope.tenant_id, f.envelope.repository_id], principal = '4'.repeat(32);
  await run(dir, 'init', FG, ['init', storage, ...ids, format, '--root-layout', 'ref-merkle-v2']);
  await run(dir, 'import', FG, ['import', storage, ...ids, principal, 'source-package-fixture', source]);
  const observe = async label => JSON.parse((await run(dir, label, FG, ['show', storage, ...ids, '--trusted-local',
    '--ref', 'refs/heads/main', '--object-format', format, '--path', 'empty', '--max-bytes', '1'])).stdout);
  let show = await observe('pin');
  const contexts = [];
  if (indexed) {
    const profile = 'unicode-word-postings-v1';
    const build = JSON.parse((await run(dir, 'build', FG, ['index', storage, ...ids, format,
      'refs/heads/main', 'build', 'genesis', '--token-profile', profile])).stdout);
    for (const current of [false, true]) {
      // The index omits src/large, so the CLI must report a partial answer (3)
      // even though both matching files fit in this context.
      const { stdout } = await run(dir, current ? 'current' : 'strict', FG, ['search', '--context', storage, ...ids,
        '--trusted-local', '--object-format', format, 'ref=refs/heads/main', 'token_profile=' + profile,
        'term_hex=' + Buffer.from('İSTANBUL').toString('hex'), ...(current ? ['index_source=current-native-v1'] : [])], 3);
      const saved = JSON.parse(stdout);
      assert.equal(saved.complete, false);
      assert.equal(saved.retrieval.complete, false);
      assert.equal(saved.returned_files, 2);
      assert.equal(saved.schema_version, 2);
      assert.equal(saved.token_profile, profile);
      assert.equal(saved.retrieval.snapshot_token, show.snapshot_token);
      assert.equal(saved.retrieval.index_source, current ? 'current-native-v1' : undefined);
      for (const row of [saved.retrieval.content, saved.retrieval.path]) {
        assert.equal(row.index_token, build.index_token);
        assert.equal(row.schema_version, 4);
        assert.equal(row.coverage_complete, false);
        assert.deepEqual(row.omissions, [{ path_hex: Buffer.from('src/large').toString('hex'),
          blob: large, source_bytes: omitted.length, reason: 'file_bytes', limit: omitted.length - 1 }]);
      }
      assert.equal(saved.retrieval.content.hits.length, 2);
      for (const hit of saved.retrieval.content.hits) assert.deepEqual(hit.spans,
        [{ query_index: 0, byte_offset: 0, byte_length: 9 }]);
      contexts.push(stdout);
    }
  }
  if (moveHead) {
    const original = show.snapshot_token;
    await run(dir, 'issue', FG, ['issue', 'open', storage, ...ids, '1', '--trusted-local', '--principal', principal,
      '--idempotency-key', 'combined-metadata', '--object-format', format, '--expected-version', '0',
      '--title', 'Metadata only', '--body', '']);
    show = await observe('after-issue');
    assert.notEqual(show.snapshot_token, original);
  }
  for (const name of Object.keys(f.envelope)) if (Object.hasOwn(show, name)) f.envelope[name] = show[name];
  if (rawRef) Object.assign(f.envelope, { ref: null, ref_hex: rawReference.toString('hex') });
  f.context.retrieval = { ...f.context.retrieval, ...f.envelope, type: 'source_search_initial', profile: 'source-initial-retrieval-v1' };
  const tokenFile = join(dir, 'read-token'), credentials = join(dir, 'credentials'), stop = join(dir, 'stop');
  await writeFile(tokenFile, `${TOKEN}\n`, { mode: 0o600 });
  const header = (await run(dir, 'credentials-header', FG,
    ['serve-http', storage, ...ids, '127.0.0.1:0', '--trusted-local', '--print-credentials-header'])).stdout;
  await writeFile(credentials, Buffer.concat([header, Buffer.from(`${sha256(TOKEN)} ${principal} read\n`)]), { mode: 0o600 });
  const child = spawn(FG, ['serve-http', storage, ...ids, '127.0.0.1:0', '--trusted-local',
    '--credentials-file', credentials, '--allow-source', '--continuous', '--stop-file', stop,
    '--max-in-flight', '2', '--session-timeout-secs', '60'], { stdio: ['ignore', 'pipe', 'pipe'] });
  const out = [], err = []; let ready, text = '', size = 0;
  child.stdout.on('data', b => { out.push(b); text += b; size += b.length;
    for (const line of text.split('\n').slice(0, -1)) { try { const x = JSON.parse(line); if (x.type === 'smart_http_listening') ready = x; } catch {} }
    if (size > 1024 * 1024) child.kill('SIGTERM'); });
  child.stderr.on('data', b => { err.push(b); size += b.length; if (size > 1024 * 1024) child.kill('SIGTERM'); });
  const closed = once(child, 'close');
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) await writeFile(stop, '', { flag: 'wx' });
    const watchdog = setTimeout(() => child.kill('SIGKILL'), 10000);
    try { const [code, signal] = await closed; assert.equal(code, 0); assert.equal(signal, null); }
    finally { clearTimeout(watchdog); await writeFile(join(dir, 'server.stdout'), Buffer.concat(out)); await writeFile(join(dir, 'server.stderr'), Buffer.concat(err)); }
    const drained = Buffer.concat(out).toString().trim().split('\n').map(JSON.parse).filter(x => x.type === 'smart_http_drained');
    assert.equal(drained.length, 1); assert.equal(drained[0].accepted, drained[0].completed_transports + drained[0].refused_transports);
  });
  const until = performance.now() + 30000;
  while (!ready && performance.now() < until) {
    assert.equal(child.exitCode, null, Buffer.concat(err).toString());
    await new Promise(r => setTimeout(r, 10));
  }
  assert.ok(ready?.source_enabled, Buffer.concat(err).toString());
  // Local fg show supplies the independent head; the owned native listener's
  // readiness record supplies its actual incarnation (show omits that field).
  f.envelope.repository_incarnation = ready.repository_incarnation;
  f.context.retrieval.repository_incarnation = ready.repository_incarnation;
  const selected = { endpoint: ready.url, tenant_id: f.envelope.tenant_id, repository_id: f.envelope.repository_id,
    repository_incarnation: f.envelope.repository_incarnation, object_format: format,
    ref: rawRef ? `hex:${rawReference.toString('hex')}` : f.envelope.ref,
    expected_commit: f.commitId, expected_head: show.snapshot_token };
  const context = Buffer.from(JSON.stringify(f.context));
  return { dir, f, context, contexts, selected, contextHash: sha256(context), tokenFile, storage, ids };
}
async function proxy(t, endpoint, mode) {
  const sockets = new Set(), seen = []; let resolveHeld;
  const held = new Promise(r => { resolveHeld = r; });
  const server = createServer((req, res) => {
    const proof = req.url.includes('/source/verified-blob'); seen.push({ proof, url: req.url });
    if (proof && mode === 'hold') { resolveHeld(); req.socket.once('close', () => res.destroy()); return; }
    const target = new URL(endpoint); target.pathname = req.url.split('?')[0]; target.search = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
    const upstream = request(target, { method: req.method, headers: { ...req.headers, host: target.host,
      'user-agent': 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)' } }, incoming => {
      const chunks = []; let length = 0;
      incoming.on('data', b => { length += b.length; if (length > 34 * 1024 * 1024) upstream.destroy(); else chunks.push(b); });
      incoming.on('end', () => { const body = Buffer.concat(chunks); if (proof && mode === 'tamper' && incoming.statusCode === 200 &&
          target.searchParams.get('path_hex') === Buffer.from('src/a.txt').toString('hex')) body[body.length - 1] ^= 1;
        res.writeHead(incoming.statusCode, incoming.headers); res.end(body); });
      incoming.on('error', () => res.destroy());
    });
    upstream.on('error', () => res.destroy()); res.on('close', () => upstream.destroy()); req.pipe(upstream);
  });
  server.on('connection', s => { sockets.add(s); s.once('close', () => sockets.delete(s)); });
  await listenForFetch(server);
  t.after(async () => { for (const socket of sockets) socket.destroy(); await new Promise(r => server.close(r)); });
  return { endpoint: `http://127.0.0.1:${server.address().port}${new URL(endpoint).pathname}`, seen, held };
}
for (const format of ['sha1', 'sha256']) test(`${format}: real native proofs gate package publication and offline interchange`,
  { skip: !FG, timeout: 180000 }, async t => {
    const p = await native(t, format), files = {};
    const acquired = await captureSourcePackage(p.context, p.contextHash, p.selected, p.f.expected, TOKEN,
      { nativeFg: FG, limits: { timeoutMs: 60000 } });
    assert.equal(acquired.receipt.native_read.verified_at_capture, true);
    for (const [name, bytes] of Object.entries({ selection: JSON.stringify(p.selected), context: p.context,
      expect: JSON.stringify(p.f.expected), token: `${TOKEN}\n`, limits: JSON.stringify({ timeoutMs: 60000 }) })) {
      files[name] = join(p.dir, `${name}.json`); await writeFile(files[name], bytes, { mode: 0o600 });
    }
    const output = join(p.dir, 'package.json'), common = ['--selection', files.selection, '--context', files.context,
      '--context-sha256', p.contextHash, '--expect', files.expect, '--limits', files.limits];
    const r = await run(p.dir, 'capture', process.execPath, [join(ROOT, 'scripts/fg_source_package.mjs'),
      'capture', ...common, '--token-file', files.token, '--output', output, '--native-fg', FG]);
    const receipt = JSON.parse(r.stdout), bytes = await readFile(output);
    assert.equal(receipt.native_read.verified_at_capture, true); assert.equal(receipt.native_read.head, p.selected.expected_head);
    assert.equal(receipt.native_read.files, 4); assert.equal(receipt.native_read.binary_sha256, sha256(await readFile(FG)));
    assert.equal(receipt.verified.authorityVerified, false, 'portable format must not claim retained authority proofs');
    assert.equal(receipt.read_metrics.blobRequests, 6); assert.equal(receipt.read_metrics.nativeProofRequests, 4);
    assert.equal(receipt.package_sha256, sha256(bytes)); assert.equal((await lstat(output)).mode & 0o777, 0o600);
    assert.deepEqual(bytes, acquired.bytes, 'module and command retain the same portable format');
    assert.equal(r.stdout.includes(TOKEN), false);
    const replay = await run(p.dir, 'inspect', process.execPath, [join(ROOT, 'scripts/fg_source_package.mjs'),
      'inspect', ...common, '--package', output, '--package-sha256', receipt.package_sha256]);
    assert.equal(JSON.parse(replay.stdout).native_read, undefined, 'offline replay does not re-attest a capture event');
    await run(p.dir, 'old-verifier', process.execPath, [join(ROOT, 'scripts/fg_verify_source_package.mjs'),
      '--package', output, '--expect', files.expect]);
    const again = await run(p.dir, 'existing-output', process.execPath, [join(ROOT, 'scripts/fg_source_package.mjs'),
      'capture', ...common, '--token-file', files.token, '--output', output, '--native-fg', FG], 2);
    assert.equal(JSON.parse(again.stderr).phase, 'private_inputs'); assert.deepEqual(await readFile(output), bytes);
    const bad = await proxy(t, p.selected.endpoint, 'tamper');
    const tamperedSelection = join(p.dir, 'tampered-selection.json'), refusedOutput = join(p.dir, 'tampered-package.json');
    await writeFile(tamperedSelection, JSON.stringify({ ...p.selected, endpoint: bad.endpoint }), { mode: 0o600 });
    const negative = await run(p.dir, 'tampered-proof', process.execPath, [join(ROOT, 'scripts/fg_source_package.mjs'),
      'capture', ...common.map(value => value === files.selection ? tamperedSelection : value),
      '--token-file', files.token, '--output', refusedOutput, '--native-fg', FG], 2);
    assert.equal(negative.stdout.length, 0); assert.equal(JSON.parse(negative.stderr).native_code, 'verification_refused');
    await assert.rejects(lstat(refusedOutput), error => error.code === 'ENOENT');
    assert.ok(bad.seen.some(x => x.proof));
    const held = await proxy(t, p.selected.endpoint, 'hold'), stop = new AbortController();
    const pending = captureSourcePackage(p.context, p.contextHash, { ...p.selected, endpoint: held.endpoint },
      p.f.expected, TOKEN, { nativeFg: FG, signal: stop.signal, limits: { timeoutMs: 60000 } });
    await held.held; stop.abort();
    await assert.rejects(pending, error => error.code === 'native_process_cancelled' || error.name === 'AbortError');
    const stale = Buffer.from(JSON.stringify({ ...p.f.context, retrieval: { ...p.f.context.retrieval, snapshot_token: pin } }));
    await assert.rejects(captureSourcePackage(stale, sha256(stale), { ...p.selected, expected_head: pin },
      p.f.expected, TOKEN, { nativeFg: FG, limits: { timeoutMs: 60000 } }));
    await assert.rejects(captureSourcePackage(p.context, p.contextHash, p.selected, p.f.expected, '0'.repeat(64),
      { nativeFg: FG, limits: { timeoutMs: 60000 } }));
    const final = JSON.parse((await run(p.dir, 'final-pin', FG, ['show', p.storage, ...p.ids, '--trusted-local',
      '--ref', 'refs/heads/main', '--object-format', format, '--path', 'empty', '--max-bytes', '1'])).stdout);
    assert.equal(final.snapshot_token, p.selected.expected_head, 'read-only package acquisition leaves authority unchanged');
    assert.equal((await readdir(p.dir)).some(n => n.includes('.writing-')), false);
  });

for (const format of ['sha1', 'sha256']) test(format + ': real native proofs capture non-UTF-8 branch bytes',
  { skip: !FG, timeout: 180000 }, async t => {
    const p = await native(t, format, { rawRef: true });
    assert.equal(p.f.context.retrieval.ref, null);
    assert.equal(p.selected.ref, 'hex:' + p.f.context.retrieval.ref_hex);
    const acquired = await captureSourcePackage(p.context, p.contextHash, p.selected, p.f.expected, TOKEN,
      { nativeFg: FG, limits: { timeoutMs: 60000 } });
    assert.equal(acquired.receipt.native_read.verified_at_capture, true);
    assert.equal(acquired.receipt.native_read.files, p.f.rows.length);
    assert.equal(acquired.metrics.nativeProofRequests, p.f.rows.length);
    const replay = await inspectSourcePackage(acquired.bytes, sha256(acquired.bytes),
      p.context, p.contextHash, p.selected, p.f.expected);
    assert.equal(replay.verified.commit, p.f.commitId);
    assert.equal(replay.context_excerpt_bytes_verified, true);
    assert.equal(replay.native_read, undefined);
    assert.equal(replay.verified.authorityVerified, false);
  });

for (const format of ['sha1', 'sha256']) test(format + ': remote packet skips the first Unicode match and proves only the selected bytes',
  { skip: !FG, timeout: 180000 }, async t => {
    const p = await native(t, format, { indexed: true });
    const { endpoint, ref, expected_commit, expected_head, ...scope } = p.selected;
    const cli = join(ROOT, 'scripts/fg_source_context.mjs');
    // The two paths share a blob. src/a.txt costs five path features and
    // src/run costs four. A one-file prefix would omit the only feasible hit.
    const [prefix, winner] = p.f.expected.files.slice(1, 3);
    assert.equal(prefix.blob, winner.blob);
    assert.equal(winner.pathHex, Buffer.from('src/run').toString('hex'));
    for (const current of [false, true]) {
      const label = current ? 'packet-current' : 'packet-strict';
      const queryFile = join(p.dir, label + '.json'), bundle = join(p.dir, label);
      const request = { schema: 'frankengit-source-context-query-v1', scope, reference: ref, expected_commit, expected_head,
        token_profile: 'unicode-word-postings-v1', terms: ['İSTANBUL'], selection: 'context-celf-v1',
        ...(current ? { index_source: 'current-native-v1' } : {}),
        limits: { context_max_files: 1, celf_token_budget: 4, context_radius_bytes: 0 } };
      await writeFile(queryFile, JSON.stringify(request), { flag: 'wx', mode: 0o600 });
      const { stdout } = await run(p.dir, label + '-capture', process.execPath, [cli, 'capture', '--endpoint', endpoint,
        '--query-file', queryFile, '--token-file', p.tokenFile, '--output', bundle, ...(current ? ['--progressive'] : [])], 3);
      const stages = stdout.toString().trimEnd().split('\n').map(line => JSON.parse(line));
      assert.equal(stages.length, current ? 2 : 1);
      if (current) {
        assert.deepEqual(stages.map(row => row.phase), ['Initial', 'Refined']);
        assert.deepEqual(stages[0].hits.map(h => h.path_hex), [prefix.pathHex]);
      }
      const receipt = stages.at(-1);
      assert.equal(receipt.selection, request.selection);
      assert.equal(receipt.packet.total_tokens, 4);
      assert.equal(receipt.packet.fallback_reason, 'below_candidate_threshold');
      const context = await readFile(join(bundle, 'capture.json'));
      const { native_response: reply, summary } = JSON.parse(context);
      assert.deepEqual(summary.packet.selected_paths_hex, [winner.pathHex]);
      assert.deepEqual(reply.files.map(row => row.path_hex), [winner.pathHex]);
      assert.equal(reply.source_blobs_read, 1);
      assert.equal(reply.omitted_files, 1);
      const proof = await captureContextProof(context, receipt.capture_sha256, p.selected, TOKEN);
      const replay = inspectContextProof(proof.bytes, sha256(proof.bytes), context, receipt.capture_sha256, p.selected);
      assert.equal(replay.excerpt_bytes_verified, true);
      assert.equal(replay.search_evidence_verified, false);
    }
  });

for (const format of ['sha1', 'sha256']) test(format + ': browser packet uses the selected path for full-blob verification',
  { skip: !FG, timeout: 180000 }, async t => {
    const p = await native(t, format, { indexed: true });
    const { CodeSearch } = await import('../../crates/fgit-node/src/smart_http/server/browser/search.mjs');
    const href = p.selected.endpoint + '/ui/search/', calls = [];
    const agent = 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)';
    const client = new CodeSearch({ href, fetchImpl: (url, options) => {
      const headers = new Headers(options.headers);
      headers.set('user-agent', agent);
      calls.push({ path: url.pathname.split('/').pop(), form: new URLSearchParams(options.body) });
      return fetch(url, { ...options, headers });
    } });
    t.after(() => client.disconnect());
    const winner = Buffer.from('src/run').toString('hex');
    for (const current of [false, true]) {
      const start = calls.length;
      await client.connect(TOKEN, p.selected.ref, format);
      const result = await client.search({ mode: 'initial', tokenProfile: 'unicode-word-postings-v1',
        termsHex: [Buffer.from('İSTANBUL').toString('hex')], ...(current ? { indexSource: 'current-native-v1' } : {}),
        context: { selection: 'context-celf-v1', maxFiles: 1, celfTokenBudget: 4, radiusBytes: 0 } },
      { progressive: current });
      assert.equal(calls.length, start + 1);
      assert.equal(calls[start].path, current ? 'search-progressive' : 'context-initial');
      assert.equal(result.pin.head, p.selected.expected_head);
      assert.deepEqual(result.context.packet.selected_paths_hex, [winner]);
      assert.equal(result.context.packet.total_tokens, 4);
      assert.equal(result.context.omittedFiles, 1);
      assert.equal(result.context.complete, false);
      const proof = await client.verifyContext();
      assert.equal(proof.completeSelectedContext, true);
      assert.equal(proof.searchCoverageVerified, false);
      assert.ok(calls.length > start + 1);
      for (const read of calls.slice(start + 1)) {
        assert.equal(read.path, 'blob');
        assert.equal(read.form.get('path_hex'), winner);
        assert.equal(read.form.get('expected_head'), p.selected.expected_head);
      }
      client.disconnect();
    }
    const asset = await fetch(href + 'search-context-packet.mjs', { headers: { 'user-agent': agent }, redirect: 'error' });
    assert.equal(asset.status, 200);
    assert.match(asset.headers.get('content-type'), /^text\/javascript/);
    assert.equal(await asset.text(), await readFile(join(ROOT, 'crates/fgit-node/src/smart_http/server/browser/search-context-packet.mjs'), 'utf8'));
  });

async function remoteUnicode(p, expected, { current = false, ranked = false }) {
  const { endpoint, ref, expected_commit, expected_head, ...scope } = p.selected;
  const cli = join(ROOT, 'scripts/fg_source_context.mjs');
  const label = 'remote' + (current ? '-current' : '') + (ranked ? '-ranked' : '');
  const queryFile = join(p.dir, label + '.json'), bundle = join(p.dir, label);
  const token = ['--token-file', p.tokenFile], profile = 'unicode-word-postings-v1';
  const request = { schema: 'frankengit-source-context-query-v1', scope, reference: ref, expected_commit, expected_head,
    token_profile: profile, terms: ['i\u0307stanbul'], limits: { context_radius_bytes: 0 },
    ...(current ? { index_source: 'current-native-v1' } : {}),
    ...(ranked ? { selection: 'context-weighted-rrf-q16-v1' } : {}) };
  await writeFile(queryFile, JSON.stringify(request), { flag: 'wx', mode: 0o600 });
  const call = async (step, args) => JSON.parse((await run(p.dir, label + step, process.execPath, [cli, ...args], 3)).stdout);
  const capture = ['capture', '--endpoint', endpoint, '--query-file', queryFile, ...token];
  const receipt = await call('-capture', [...capture, '--output', bundle]);
  if (ranked) {
    const streamed = bundle + '-progressive';
    const { stdout } = await run(p.dir, label + '-progressive', process.execPath,
      [cli, ...capture, '--progressive', '--output', streamed], 3);
    const stages = stdout.toString().trimEnd().split('\n').map(row => JSON.parse(row));
    assert.deepEqual(stages.map(s => s.phase), ['Initial', 'Refined']);
    const [early, done] = stages;
    assert.equal(early.exported, false); assert.equal(early.retrieval_complete, false);
    assert.deepEqual(early.coverage, { lexical: { omitted_files: 1, by_reason: { file_bytes: 1 } },
      symbols: { state: 'not_requested' }, truncated_channels: [] });
    assert.deepEqual(early.source, receipt.source);
    assert.deepEqual(early.lexical_checkpoint, receipt.lexical_checkpoint);
    assert.deepEqual(early.hits.map(h => [h.path_hex, h.blob, h.first_match.byte_offset, h.first_match.byte_length]),
      expected.files.map(f => [f.pathHex, f.blob, 0, 9]));
    assert.equal(done.complete, false);
    const inspected = await call('-progressive-inspect', ['inspect', '--bundle', streamed, '--expected-sha256', done.manifest_sha256]);
    const data = JSON.parse(await readFile(join(streamed, 'capture.json')));
    assert.deepEqual(data.summary, JSON.parse(await readFile(join(bundle, 'capture.json'))).summary);
    assert.deepEqual(inspected.source, early.source);
    assert.deepEqual(early.index_sources, data.summary.index_sources);
    const limited = streamed + '-limited', smallQuery = limited + '.json';
    await writeFile(smallQuery, JSON.stringify({ ...request, limits: { ...request.limits, context_max_source_bytes: 1 } }),
      { flag: 'wx', mode: 0o600 });
    const refusal = await run(p.dir, label + '-progressive-limited', process.execPath,
      [cli, 'capture', '--endpoint', endpoint, '--query-file', smallQuery, ...token, '--progressive', '--output', limited], 2);
    const refused = refusal.stdout.toString().trimEnd().split('\n').map(row => JSON.parse(row));
    assert.deepEqual(refused.map(s => s.phase), ['Initial', 'RefinementFailed']);
    assert.deepEqual(refused[0], early);
    assert.equal(refused[1].code, 'resource_limit');
    assert.equal(refused[1].exported, false);
    await assert.rejects(lstat(limited), { code: 'ENOENT' });
  }
  assert.equal(receipt.token_profile, profile);
  assert.equal(receipt.complete, false);
  const pin = ['--bundle', bundle, '--expected-sha256', receipt.manifest_sha256];
  assert.equal(receipt.type, 'source_context_export');
  assert.deepEqual(await call('-inspect', ['inspect', ...pin]), { ...receipt, type: 'source_context_inspection',
    read_only: true, acquisition_retried: false, wire_response_hash_rechecked: false });
  const saved = await readFile(join(bundle, 'capture.json'));
  assert.equal(sha256(saved), receipt.capture_sha256);
  const { native_response: reply, summary } = JSON.parse(saved);
  if (current) {
    const original = JSON.parse(p.contexts[1]).retrieval;
    assert.deepEqual(summary.index_sources.lexical, original.index_sources.lexical);
    assert.equal(summary.current_source.snapshot_token, expected_head);
    assert.equal(summary.lexical_generation.token, original.generation_vector.lexical.index_token);
  }
  if (ranked) {
    assert.equal(summary.ranking.profile, request.selection);
    assert.deepEqual(summary.ranking.selected.map(r => [r.position, r.path_hex, r.score_q16]),
      expected.files.map((file, i) => [i + 1, file.pathHex, Math.floor(65536 / (61 + i))]));
  }
  assert.equal(reply.retrieval.content.omitted_files, 1);
  assert.deepEqual(reply.files.map(file => file.path_hex), expected.files.map(file => file.pathHex));
  for (const file of reply.files) {
    assert.equal(file.anchors[0].byte_length, 9);
    assert.equal(file.excerpts[0].untrusted_bytes_hex, Buffer.from('İSTANBUL').toString('hex'));
  }
  const refused = join(p.dir, label + '-incomplete');
  assert.equal((await call('-require', [...capture, '--output', refused, '--require-complete'])).exported, false);
  await assert.rejects(lstat(refused), { code: 'ENOENT' });
  const follow = join(p.dir, label + '-follow.json'), next = join(p.dir, label + '-next');
  await writeFile(follow, JSON.stringify({ terms: ['東京', 'ΟΣ', 'İ'.repeat(64)] }), { flag: 'wx', mode: 0o600 });
  const continued = await call('-continue', ['continue', ...pin, '--followup-file', follow, ...token, '--output', next]);
  assert.equal(continued.token_profile, profile);
  assert.deepEqual(continued.source, receipt.source);
  const child = JSON.parse(await readFile(join(next, 'capture.json')));
  assert.equal(child.summary.query.expected_head, expected_head);
  assert.deepEqual(child.summary.current_source, summary.current_source);
  assert.deepEqual(child.summary.index_sources, summary.index_sources);
  assert.deepEqual(child.summary.ranking, summary.ranking);
  assert.deepEqual(child.summary.query.minimum_lexical, receipt.lexical_checkpoint);
  assert.deepEqual(child.native_response.retrieval.content.terms_hex,
    ['i\u0307'.repeat(64), 'οσ', '東京'].map(s => Buffer.from(s).toString('hex')));
  assert.equal(child.native_response.files.length, 2);
  assert.deepEqual(child.native_response.files[0].anchors.map(a => a.byte_length), [4, 6, 128]);
  // Two files, one origin, three original witnesses and three windows
  // each, plus the 192-byte normalized word's 64-byte excess per file.
  assert.equal(child.summary.lineage_metadata_bytes, 2 * (1024 + 256 + 3 * 256 + 3 * 192 + 64));
  const short = structuredClone(child.native_response);
  short.lineage_metadata_bytes -= 2 * 64;
  assert.throws(() => validate(short, child.summary.query), /context_lineage_accounting_changed/);
  const session = join(p.dir, label + '-session');
  const base = await createSession(session, bundle, receipt.manifest_sha256, { queries: 1, work: 16777216,
    payload_bytes: 33554432, source_bytes: 67108864, excerpt_bytes: 262144 });
  const step = delta => runSessionStep(session, base.session_sha256, base.tip_sha256, delta, TOKEN);
  await assert.rejects(step({ terms: ['東京'], token_profile: 'ascii-word-postings-v1' }), /invalid_context_followup_fields/);
  const advanced = await step({ terms: ['東京'] });
  const replay = await inspectSession(session, base.session_sha256, advanced.tip_sha256);
  assert.equal(replay.reserved.queries, 1);
  assert.equal(replay.history[0].state, 'captured');
  assert.equal(replay.aggregate_coverage_claimed, false);
  assert.deepEqual(replay.history, advanced.history);
  return saved;
}

// The checkout controller talks directly to the native fixture over HTTP.
// This tests the source modules independently of the ones embedded in FG.
async function checkPagedUnicode(p, boundary = 65536) {
  const { CodeSearch } = await import('../../crates/fgit-node/src/smart_http/server/browser/search.mjs');
  const { bytes, id } = p.f.rows[1];
  const frame = Buffer.concat([Buffer.from('blob ' + bytes.length + '\0'), bytes]);
  let cancelAfterHash = false;
  const client = new CodeSearch({
    href: p.selected.endpoint + '/ui/search/',
    fetchImpl: (url, options) => {
      const headers = new Headers(options.headers);
      headers.set('user-agent', 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)');
      return fetch(url, { ...options, headers });
    },
    cryptoImpl: { subtle: { digest: async (algorithm, data) => {
      const result = await crypto.subtle.digest(algorithm, data);
      if (cancelAfterHash && Buffer.from(data).equals(frame)) {
        cancelAfterHash = false;
        setTimeout(() => client.cancel(), 0);
      }
      return result;
    } } },
  });
  await client.connect(TOKEN, p.selected.ref, p.f.format);
  try {
    const result = await client.search({ mode: 'initial', tokenProfile: 'unicode-word-postings-v1',
      termsHex: [Buffer.from('i\u0307東京').toString('hex')], context: {} });
    assert.equal(result.pin.commit, p.f.commitId);
    assert.equal(result.content.coverageComplete, false);
    assert.equal(result.content.hits.length, 2);
    for (const hit of result.content.hits) {
      assert.equal(hit.blob, id);
      assert.deepEqual(hit.spans, [{ queryIndex: 0, offset: boundary - 1, length: 8 }]);
    }
    for (const read of [() => client.openInitial('content', 0), () => client.verifyContext()]) {
      cancelAfterHash = true;
      await assert.rejects(read(), /superseded/);
      assert.equal(cancelAfterHash, false);
      assert.deepEqual(client.state.result, result);
    }
    const opened = await client.openInitial('content', 0);
    assert.equal(opened.wordSpansVerified, true);
    assert.deepEqual(Buffer.from(opened.bytes), bytes);
    const verified = await client.verifyContext();
    assert.equal(verified.sourceBytesRead, 2 * bytes.length);
    assert.equal(verified.requests, 2 * Math.ceil(bytes.length / boundary));
    assert.equal(verified.searchCoverageVerified, false);
    const query = { mode: 'initial', tokenProfile: 'unicode-word-postings-v1', indexSource: 'current-native-v1',
      termsHex: [Buffer.from('i\u0307東京').toString('hex')] };
    const current = await client.search({ ...query, context: {} });
    const original = JSON.parse(p.contexts[1]).retrieval;
    assert.deepEqual(current.initialSources, { current: original.current_source, ...original.index_sources });
    assert.deepEqual(current.pin, result.pin);
    assert.deepEqual(current.vector, result.vector);
    assert.equal(current.content.coverageComplete, false);
    assert.equal(current.context.profile, 'source-initial-context-revalidated-v1');
    const openedCurrent = await client.openInitial('content', 0);
    assert.deepEqual(openedCurrent.initialSources, current.initialSources);
    assert.ok(bytes.equals(openedCurrent.bytes));
    const exact = { maxSourceBytes: 2 * bytes.length, maxRequests: verified.requests };
    const checked = await client.verifyContext(exact);
    assert.deepEqual(checked.initialSources, current.initialSources);
    assert.equal(checked.requests, verified.requests);
    const indexOnly = await client.search(query);
    assert.deepEqual(indexOnly.initialSources, current.initialSources);
    assert.equal(indexOnly.context, undefined);
  } finally { client.disconnect(); }
}

for (const format of ['sha1', 'sha256']) test(format + ': a real issue write allows explicit Initial reuse and keeps navigation current',
  { skip: !FG, timeout: 180000 }, async t => {
    const p = await native(t, format, { indexed: true, moveHead: true });
    const original = JSON.parse(p.contexts[1]).retrieval;
    const { CodeSearch } = await import('../../crates/fgit-node/src/smart_http/server/browser/search.mjs');
    const calls = [];
    const client = new CodeSearch({ href: p.selected.endpoint + '/ui/search/',
      fetchImpl: (url, options) => {
        calls.push({ path: url.pathname.split('/').pop(), form: new URLSearchParams(options.body) });
        const headers = new Headers(options.headers);
        headers.set('user-agent', 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)');
        return fetch(url, { ...options, headers });
      } });
    await client.connect(TOKEN, p.selected.ref, format);
    try {
      const query = { mode: 'initial', tokenProfile: 'unicode-word-postings-v1',
        termsHex: [Buffer.from('İSTANBUL').toString('hex')], context: { selection: 'context-weighted-rrf-q16-v1' } };
      await assert.rejects(client.search(query), { status: 409 });
      assert.equal(calls.length, 1); assert.equal(calls[0].form.has('index_source'), false);
      assert.equal(client.state.pin, null); assert.equal(client.state.indexMinimum, null);
      const early = [];
      const result = await client.search({ ...query, indexSource: 'current-native-v1' },
        { progressive: true, onInitial: value => early.push(value) });
      assert.equal(early.length, 1); assert.equal(result.progressive.phase, 'Refined');
      assert.deepEqual(result.initialSources, early[0].initialSources);
      assert.deepEqual(result.initialSources.lexical, original.index_sources.lexical);
      assert.equal(result.pin.head, p.selected.expected_head); assert.equal(result.pin.commit, p.f.commitId);
      assert.notEqual(result.pin.head, result.content.pin.head);
      assert.equal(result.vector.lexical.token, original.generation_vector.lexical.index_token);
      assert.equal(result.content.coverageComplete, false);
      const opened = await client.openInitial('content', 0);
      assert.ok(p.f.rows[1].bytes.equals(opened.bytes)); assert.deepEqual(opened.pin, result.pin);
      const verified = await client.verifyContext();
      assert.equal(verified.completeSelectedContext, true); assert.equal(verified.searchCoverageVerified, false);
      assert.equal(calls[1].path, 'search-progressive');
      assert.equal(calls[1].form.get('index_source'), 'current-native-v1');
      assert.equal(calls.length, 2 + 3 * Math.ceil(p.f.rows[1].bytes.length / 65536));
      for (const call of calls.slice(2)) {
        assert.equal(call.path, 'blob'); assert.equal(call.form.get('expected_head'), p.selected.expected_head);
        assert.equal(call.form.get('expected_commit'), p.f.commitId);
      }
    } finally { client.disconnect(); }
    const expected = { ...p.f.expected, files: p.f.expected.files.slice(1, 3) };
    const context = await remoteUnicode(p, expected, { current: true, ranked: true }), hash = sha256(context);
    assert.notEqual(JSON.parse(context).summary.current_source.snapshot_token, original.snapshot_token);
    const acquired = await captureSourcePackage(context, hash, p.selected, expected, TOKEN);
    const replay = await inspectSourcePackage(acquired.bytes, sha256(acquired.bytes), context, hash, p.selected, expected);
    assert.equal(replay.context_excerpt_bytes_verified, true);
    assert.equal(replay.search_evidence_verified, false);
    const proof = await captureContextProof(context, hash, p.selected, TOKEN);
    const verified = inspectContextProof(proof.bytes, sha256(proof.bytes), context, hash, p.selected);
    assert.equal(verified.excerpt_bytes_verified, true);
    assert.equal(verified.search_evidence_verified, false);
  });

for (const format of ['sha1', 'sha256']) test(format + ': native Unicode verification and package capture cross the maximum blob page',
  { skip: !FG, timeout: 180000 }, async t => {
    const boundary = 1024 * 1024, p = await native(t, format, { indexed: true, boundary });
    await checkPagedUnicode(p, boundary);
    const context = p.contexts[0], hash = sha256(context);
    const expected = { ...p.f.expected, files: p.f.expected.files.slice(1, 3) };
    const capture = maxBlobRequests => captureSourcePackage(context, hash, p.selected, expected, TOKEN,
      { nativeFg: FG, limits: { timeoutMs: 60000, package: { maxBlobRequests } } });
    // Two pinned pages and a separate native proof for each selected path.
    await assert.rejects(capture(5), /proof request budget/);
    const acquired = await capture(6);
    assert.equal(acquired.metrics.blobRequests, 4);
    assert.equal(acquired.metrics.nativeProofRequests, 2);
    assert.equal(acquired.receipt.native_read.verified_at_capture, true);
    const replay = await inspectSourcePackage(acquired.bytes, sha256(acquired.bytes), context, hash, p.selected, expected);
    assert.equal(replay.context_excerpt_bytes_verified, true);
    assert.equal(replay.verified.logicalSourceBytes, 2 * p.f.rows[1].bytes.length);
    assert.equal(replay.verified.uniqueSourceBytes, p.f.rows[1].bytes.length);
  });

for (const format of ['sha1', 'sha256']) test(format + ': real partial Unicode context binds package and byte proof',
  { skip: !FG, timeout: 180000 }, async t => {
    const p = await native(t, format, { indexed: true });
    // Both selected paths come from the independent Git fixture, including
    // their shared blob. Never take the expected files from the search hits.
    const expected = { ...p.f.expected, files: p.f.expected.files.slice(1, 3) };
    assert.equal(p.contexts.length, 2);
    await checkPagedUnicode(p);
    const captures = [await remoteUnicode(p, expected, { ranked: true }), await remoteUnicode(p, expected, { current: true })];
    const packages = [];
    for (const context of [...p.contexts, ...captures]) {
      const hash = sha256(context);
      const acquired = await captureSourcePackage(context, hash, p.selected, expected, TOKEN,
        { nativeFg: FG, limits: { timeoutMs: 60000 } });
      assert.equal(acquired.receipt.native_read.verified_at_capture, true);
      assert.equal(acquired.receipt.native_read.files, 2);
      const replay = await inspectSourcePackage(acquired.bytes, sha256(acquired.bytes), context, hash, p.selected, expected);
      assert.equal(replay.context_excerpt_bytes_verified, true);
      assert.equal(replay.search_evidence_verified, false);
      assert.equal(replay.verified.authorityVerified, false);
      const proof = await captureContextProof(context, hash, p.selected, TOKEN);
      const verified = inspectContextProof(proof.bytes, sha256(proof.bytes), context, hash, p.selected);
      assert.equal(verified.excerpt_bytes_verified, true);
      assert.equal(verified.search_evidence_verified, false);
      assert.equal(verified.source_commit, p.f.commitId);
      packages.push(acquired.bytes);
    }
    for (const bytes of packages.slice(1)) assert.deepEqual(bytes, packages[0]);
  });
