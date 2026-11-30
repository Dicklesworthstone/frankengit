// Actual HTTP clients and independently hashed Git objects; the peer models
// native response schemas and is not evidence of native-server execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { acquire, query, command, validate } from '../../scripts/operator/source_context.mjs';
import { archiveSelection, sha256 } from '../../scripts/operator/source_archive.mjs';
import { captureContextProof, inspectContextProof } from '../../scripts/operator/source_context_proof.mjs';
import { contextProvenance } from '../../scripts/operator/source_context_provenance.mjs';
import { captureSourcePackage, inspectSourcePackage, packageAcquisitionSelection } from '../../scripts/operator/source_package.mjs';
import { input, report, peer, json, TOKEN, hex } from './source_context_fixtures.mjs';
import { withRevalidatedSources } from './source_context_revalidated_fixtures.mjs';
import { repository } from './fixtures/source_archive_native.mjs';
import { prepareNativePackageRead, verifyNativePackageRead } from '../../scripts/operator/source_package_native.mjs';

const rawHex = hex('refs/heads/') + 'ff';
const references = [
  { name: 'non-UTF-8 bytes', input: 'hex:' + rawHex, hex: rawHex, text: null },
  { name: 'nonbreaking space at end', input: 'refs/heads/release\u00a0', hex: hex('refs/heads/release\u00a0'), text: 'refs/heads/release\u00a0' },
  { name: 'hex-encoded UTF-8', input: 'hex:' + hex('refs/heads/café'), hex: hex('refs/heads/café'), text: 'refs/heads/café' },
];
const filePath = 'src/recover.rs', fileBytes = Buffer.from('fn recover() { /* exact source */ }\n');
function fixture(format, reference, current = false) {
  const repo = repository(format, [{ path: filePath, data: fileBytes }]);
  Object.assign(repo.common, { ref: reference.text, ref_hex: reference.hex });
  let native = report(input(format), [{ path: filePath, bytes: fileBytes }]);
  const bind = value => {
    if (!value || typeof value !== 'object') return;
    if (Object.hasOwn(value, 'ref_hex')) for (const [key, field] of Object.entries(repo.common)) {
      if (Object.hasOwn(value, key)) value[key] = field;
    }
    for (const child of Object.values(value)) bind(child);
  };
  bind(native);
  if (current) {
    native = withRevalidatedSources(native);
    const source = native.retrieval.current_source;
    Object.assign(repo.common, { snapshot_token: source.snapshot_token, source_head: source.source_head, source_rcr: source.source_rcr });
  }
  const q = input(format, { reference: reference.input, ...(current ? { index_source: 'current-native-v1' } : {}) });
  const expected = { format, commit: repo.commit, files: [{ pathHex: hex(filePath), blob: repo.files.get(hex(filePath)).id }] };
  return { repo, native, q, expected };
}
function wire(form, reference) {
  const key = reference.input.startsWith('hex:') ? 'ref_hex' : 'ref';
  assert.deepEqual(form.getAll(key), [key === 'ref_hex' ? reference.hex : reference.text]);
  assert.equal(form.has(key === 'ref_hex' ? 'ref' : 'ref_hex'), false);
}
function selection(endpoint, f, reference) {
  return { endpoint, ...f.repo.scope, ref: reference.input, expected_commit: f.repo.commit,
    expected_head: f.repo.common.snapshot_token };
}

for (const format of ['sha1', 'sha256']) for (const reference of references) for (const current of [false, true]) {
  test(format + ': ' + reference.name + (current ? ' current-source' : ' exact-source') + ' context, proof and package retain exact branch bytes', async t => {
    const f = fixture(format, reference, current);
    const p = await peer(t, (req, res, call) => {
      assert.equal(req.method, 'POST'); assert.equal(req.headers.authorization, 'Bearer ' + TOKEN);
      assert.equal(req.headers['idempotency-key'], undefined);
      const form = new URLSearchParams(call.body); wire(form, reference);
      assert.equal(form.get('object_format'), format);
      if (req.url.endsWith('/source/context-initial')) return json(res, f.native);
      assert.equal(form.get('expected_commit'), f.repo.commit);
      assert.equal(form.get('expected_head'), f.repo.common.snapshot_token);
      const operation = req.url.split('/source/')[1];
      assert.ok(['commit', 'tree', 'blob'].includes(operation));
      return json(res, f.repo.answer(operation, form));
    });
    const captured = await acquire(p.endpoint, TOKEN, f.q);
    assert.equal(captured.summary.source.reference, reference.input);
    assert.deepEqual(captured.summary.full_blob_hash_verified_paths, [hex(filePath)]);
    assert.equal(captured.native_response.retrieval.ref, reference.text);
    assert.equal(captured.native_response.retrieval.ref_hex, reference.hex);
    const context = Buffer.from(JSON.stringify(captured)), contextHash = sha256(context);
    const selected = selection(p.endpoint, f, reference);
    const proof = await captureContextProof(context, contextHash, selected, TOKEN);
    const receipt = inspectContextProof(proof.bytes, proof.receipt.proof_sha256, context, contextHash, selected);
    assert.deepEqual(receipt, proof.receipt); assert.equal(receipt.excerpt_bytes_verified, true);
    assert.equal(receipt.authority_verified, false); assert.equal(receipt.search_evidence_verified, false);
    const packaged = await captureSourcePackage(context, contextHash, selected, f.expected, TOKEN);
    const replay = await inspectSourcePackage(packaged.bytes, sha256(packaged.bytes), context, contextHash, selected, f.expected);
    assert.deepEqual(replay, packaged.receipt);
    assert.equal(replay.verified.commit, f.repo.commit); assert.equal(replay.context_excerpt_bytes_verified, true);
    assert.equal(replay.verified.authorityVerified, false);
    for (const call of p.calls) wire(new URLSearchParams(call.body), reference);
    assert.ok(p.calls.some(call => call.url.endsWith('/source/commit')));
    assert.ok(p.calls.some(call => call.url.endsWith('/source/tree')));
    assert.ok(p.calls.some(call => call.url.endsWith('/source/blob')));
    if (reference.text !== null) {
      // Portable sparse proofs bind the original independently supplied carrier
      // spelling as well as bytes. They are not silently rewritten on replay.
      const alternate = reference.input.startsWith('hex:') ? reference.text : 'hex:' + reference.hex;
      assert.throws(() => inspectContextProof(proof.bytes, proof.receipt.proof_sha256, context, contextHash,
        { ...selected, ref: alternate }), /Sparse proof changed its independent selection/);
    }
  });
}

test('operator reference inputs retain decoded-byte limits and refuse unknown aliases before I/O', () => {
  const f = fixture('sha1', references[0]), selected = selection('http://127.0.0.1/repo.git', f, references[0]);
  for (const bytes of [1024, 1025]) {
    const text = 'refs/heads/' + 'a'.repeat(bytes - 11);
    for (const reference of [text, 'hex:' + hex(text)]) {
      if (bytes === 1024) {
        assert.equal(query(input('sha1', { reference })).reference, reference);
        assert.equal(archiveSelection({ ...selected, ref: reference }).ref, reference);
        assert.equal(packageAcquisitionSelection({ ...selected, ref: reference }).ref, reference);
      } else {
        assert.throws(() => query(input('sha1', { reference })));
        assert.throws(() => archiveSelection({ ...selected, ref: reference }));
        assert.throws(() => packageAcquisitionSelection({ ...selected, ref: reference }));
      }
    }
  }
  for (const reference of ['hex:', 'hex:0', 'hex:FF', 'hex:' + hex('refs/heads/a b'), 'refs/heads/a..b']) {
    assert.throws(() => query(input('sha1', { reference })), { code: 'invalid_context_reference' });
  }
  for (const key of ['ref', 'ref_hex', 'unknown']) {
    assert.throws(() => query({ ...f.q, [key]: rawHex }));
  }
  for (const key of ['ref_hex', 'unknown']) {
    assert.throws(() => archiveSelection({ ...selected, [key]: rawHex }));
    assert.throws(() => packageAcquisitionSelection({ ...selected, [key]: rawHex }));
  }
  for (const reference of references) wire(new URLSearchParams(command(input('sha1', { reference: reference.input })).body), reference);
});

test('native reference text cannot substitute for invalid UTF-8 or another Unicode spelling', () => {
  for (const reference of references) for (const current of [false, true]) {
    const f = fixture('sha1', reference, current);
    validate(f.native, f.q);
    const altered = structuredClone(f.native);
    altered.retrieval.ref = reference.text === null ? 'refs/heads/\ufffd' : null;
    assert.throws(() => validate(altered, f.q));
  }
  const decomposed = { input: 'refs/heads/cafe\u0301', text: 'refs/heads/cafe\u0301', hex: hex('refs/heads/cafe\u0301') };
  const f = fixture('sha1', decomposed);
  assert.throws(() => validate(f.native, input('sha1', { reference: 'refs/heads/café' })), { code: 'context_source_scope_changed' });
});

test('current-source provenance requires string reference bytes and a closed source record', () => {
  for (const reference of references) {
    const f = fixture('sha1', reference, true);
    contextProvenance(f.native);
    for (const value of [[reference.hex], { value: reference.hex }, null, 123]) {
      const malformed = structuredClone(f.native); malformed.retrieval.current_source.ref_hex = value;
      assert.throws(() => contextProvenance(malformed), { code: 'invalid_context_provenance_reference' });
    }
    const unknown = structuredClone(f.native); unknown.retrieval.current_source.ref_alias = reference.input;
    assert.throws(() => contextProvenance(unknown), { code: 'invalid_context_provenance_fields' });
  }
});

// A real subprocess checks only the owner's argv/report contract. This explicit
// stand-in supplies no native authority evidence; opt-in real-fg tests cover it.
for (const reference of references) test(reference.name + ': native package owner forwards exactly one native reference argument', async t => {
  const f = fixture('sha1', reference), row = f.repo.files.get(hex(filePath));
  const directory = await mkdtemp(join(tmpdir(), 'fg-reference-provider-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const executable = join(directory, 'provider.mjs'), calls = join(directory, 'args.json');
  const selected = selection('http://127.0.0.1/repo.git', f, reference);
  const refKey = reference.input.startsWith('hex:') ? '--ref-hex' : '--ref';
  const inputs = { refKey, refValue: refKey === '--ref-hex' ? reference.hex : reference.text,
    calls, commit: f.repo.commit, blob: row.id, body: hex(fileBytes), head: selected.expected_head };
  const provider = [
    '#!' + process.execPath,
    "import assert from 'node:assert/strict';",
    "import { writeFileSync } from 'node:fs';",
    'const input = ' + JSON.stringify(inputs) + ';',
    'const args = process.argv.slice(2), fields = new Map();',
    "assert.equal(args[0], '--timeout-secs'); assert.equal(args[2], 'verify-read');",
    'for (let at = 3; at < args.length; at += 2) { assert.equal(fields.has(args[at]), false); fields.set(args[at], args[at + 1]); }',
    "assert.deepEqual([...fields.keys()].sort(), ['--output', '--path-hex', input.refKey, '--token-file', '--trusted-head', '--url'].sort());",
    'assert.equal(fields.get(input.refKey), input.refValue);',
    "const body = Buffer.from(input.body, 'hex'), output = fields.get('--output');",
    "writeFileSync(input.calls, JSON.stringify(args), { mode: 0o600 });",
    "writeFileSync(output, body, { flag: 'wx', mode: 0o600 });",
    "process.stdout.write(JSON.stringify({ type: 'verified_blob', schema_version: 1, verified: true, output_state: 'published',",
    "source_head: input.head, source_commit: input.commit, object_id: input.blob, kind: 'file', bytes: body.length, output }));",
    '',
  ].join('\n');
  await writeFile(executable, provider, { mode: 0o700 });
  const plan = { selected, independent: { commit: f.repo.commit }, cost: { blobRequests: 1 },
    files: [{ pathHex: hex(filePath), blob: row.id, sourceBytes: fileBytes.length }] };
  const native = await prepareNativePackageRead(executable, plan, 2, () => {});
  const receipt = await verifyNativePackageRead(native, plan, { blobs: [{ oid: row.id, bytesHex: hex(fileBytes) }] },
    { files: [{ kind: 'file' }] }, TOKEN, performance.now() + 10000, undefined, () => {});
  assert.equal(receipt.files, 1);
  const args = JSON.parse(await readFile(calls, 'utf8'));
  assert.equal(args.includes(reference.input), refKey === '--ref');
  assert.equal(args.filter(arg => arg === refKey).length, 1);
  assert.equal(args.includes(refKey === '--ref-hex' ? '--ref' : '--ref-hex'), false);
});
