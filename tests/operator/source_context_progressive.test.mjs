// Native-schema peers and real loopback sockets, without a Rust index or authority.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, lstat, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { main } from '../../scripts/fg_source_context.mjs';
import { acquire, sha256, validate } from '../../scripts/operator/source_context.mjs';
import { continueCapture } from '../../scripts/operator/source_context_continue.mjs';
import { publishBundle, loadBundle } from '../../scripts/operator/source_context_export.mjs';
import { peer, TOKEN, withReadLabels, input } from './source_context_fixtures.mjs';
import { symbolInput } from './source_context_symbols_fixtures.mjs';
import { nativeRanked, PROFILE, hex, CORPUS, rank } from './source_context_ranking_fixtures.mjs';
import { withRevalidatedSources } from './source_context_revalidated_fixtures.mjs';

const mode = 'current-native-v1';
const headers = { 'Content-Type': 'application/x-ndjson' };
const line = row => JSON.stringify(row) + '\n';
const initial = context => line({ phase: 'Initial', answer: context.retrieval });
const refined = answer => line({ phase: 'Refined', answer });
const failure = line({ phase: 'RefinementFailed', code: 'source_limit' });
const example = (format = 'sha1') => {
  const q = symbolInput(format, { selection: PROFILE, index_source: mode });
  return { q, response: withRevalidatedSources(nativeRanked(q)) };
};
async function directory(t) {
  const root = await mkdtemp(join(tmpdir(), 'fg-progressive-'));
  t.after(() => rm(root, { force: true, recursive: true }));
  return root;
}
const receiver = put => new Writable({ write(data, _encoding, done) { put(JSON.parse(data)); done(); } });

for (const format of ['sha1', 'sha256']) for (const current of [false, true]) {
  test(`${format} ${current ? 'current' : 'strict'}: deliver checked ranked hits before the server may send refinement`, async t => {
    const q = symbolInput(format, current ? { index_source: mode } : {});
    const selected = { ...q, selection: PROFILE };
    const response = (current ? withRevalidatedSources : withReadLabels)(nativeRanked(selected));
    const first = initial(response), second = refined(response);
    let release, preview;
    const p = await peer(t, (_req, res) => {
      release = () => res.end(second);
      res.writeHead(200, headers); res.write(first.slice(0, -1)); res.write('\n');
    });
    const capture = await acquire(p.endpoint, TOKEN, q, { timeoutMs: 5000, onInitial: async value => {
      preview = structuredClone(value);
      value.hits[0].path_hex = '00';
      value.source.snapshot_token = 'changed';
      await Promise.resolve(); release();
    } });
    assert.equal(p.calls.length, 1);
    assert.equal(p.calls[0].url, '/team/repo.git/api/v1/source/search-progressive');
    assert.equal(p.calls[0].headers.accept, 'application/x-ndjson');
    assert.deepEqual(new URLSearchParams(p.calls[0].body).getAll('context_selection'), [PROFILE]);
    assert.equal(preview.phase, 'Initial'); assert.equal(preview.exported, false);
    assert.equal(preview.source_material_untrusted, true);
    assert.deepEqual(preview.source, capture.summary.source);
    assert.deepEqual(preview.lexical_checkpoint, capture.summary.lexical_checkpoint);
    assert.deepEqual(preview.symbol_generation, capture.summary.symbols.generation);
    assert.equal(preview.candidate_files, 2); assert.equal(preview.hits.length, 2);
    assert.equal(preview.hits[0].path_hex, hex('z/Recover.rs'));
    assert.equal(preview.hits[0].score_q16, 4279);
    assert.deepEqual(preview.hits[0].contributions, capture.summary.ranking.selected[0].contributions);
    assert.equal(preview.hits[0].first_match.authorization_label, response.retrieval.content.hits[1].authorization_label);
    assert.equal(preview.hits[0].first_match.byte_offset, 7);
    assert.equal(preview.hits[0].first_match.position_domain, 'source-blob-bytes');
    assert.equal(preview.hits[0].blob, capture.summary.ranking.selected[0].blob);
    assert.deepEqual(preview.index_sources, capture.summary.index_sources);
    assert.deepEqual(capture.summary, validate(response, selected));
    assert.equal(capture.response_sha256, sha256(first + second));
    assert.ok(!JSON.stringify(preview).includes(TOKEN));
    const saved = await publishBundle(join(await directory(t), 'complete'), capture);
    assert.deepEqual((await loadBundle(saved.bundle, saved.manifest_sha256)).capture, capture);
  });
}

test('preview keeps declaration and path byte domains distinct and supports an empty ranking', async t => {
  for (const [q, channel, domain, offset] of [
    [symbolInput('sha256', { terms: ['missing'] }), 'symbol', 'source-declaration-bytes', 7],
    [input('sha1', { terms: ['rs'] }), 'path', 'raw-path-bytes', 10],
    [input('sha1', { terms: ['missing'] }), null],
  ]) {
    const response = withReadLabels(nativeRanked({ ...q, selection: PROFILE }));
    const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(initial(response) + refined(response)); });
    let preview;
    const capture = await acquire(p.endpoint, TOKEN, q, { onInitial: value => { preview = value; } });
    assert.equal(preview.retrieval_complete, true);
    assert.equal(preview.candidate_files, channel ? 1 : 0);
    assert.equal(preview.hits.length, capture.summary.returned_files);
    if (!channel) { assert.deepEqual(preview.hits, []); continue; }
    const hit = preview.hits[0];
    assert.equal(hit.path_hex, hex('z/Recover.rs'));
    assert.deepEqual(hit.contributions.map(c => c.channel), [channel]);
    assert.equal(hit.first_match.channel, channel);
    assert.equal(hit.first_match.position_domain, domain);
    assert.equal(hit.first_match.byte_offset, offset);
    assert.equal(hit.first_match.authorization_label, response.files[0].authorization_labels[0]);
  }
});

test('an empty preview distinguishes no hits from missing lexical and symbol coverage before refusal', async t => {
  const q = symbolInput('sha1', { terms: ['none'], symbols: { name: 'Missing' }, selection: PROFILE });
  const base = nativeRanked(q), r = base.retrieval;
  const read = async (response, code) => {
    const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(initial(response) + failure); });
    let preview;
    await assert.rejects(acquire(p.endpoint, TOKEN, q, { onInitial: value => { preview = value; } }), { code });
    return preview;
  };
  const full = await read(withReadLabels(base), 'context_refinement_failed');
  assert.equal(full.retrieval_complete, true);
  assert.equal(full.coverage.lexical.omitted_files, 0);
  assert.equal(full.coverage.symbols.state, 'available');
  assert.equal(full.coverage.symbols.omitted_files, 0);
  const omitted = { path_hex: hex('gap.rs'), blob: 'f'.repeat(40), source_bytes: 100, reason: 'file_bytes', limit: 50 };
  for (const channel of [r.content, r.path]) Object.assign(channel, {
    schema_version: 2, index_profile: 'ascii-word-postings-omissions-v1', coverage_complete: false,
    omitted_files: 1, omitted_source_bytes: 100, omissions: [{ ...omitted }],
  });
  Object.assign(r.symbols.result, { schema_version: 2, index_profile: 'rust-declaration-omissions-v1',
    coverage_complete: false, coverage_scope: 'recorded-rust-files', omitted_files: 1, omitted_source_bytes: 100,
    omissions: [{ ...omitted, byte_offset: 41, reason: 'invalid_utf8', limit: null }] });
  const response = withReadLabels(rank(base, q, CORPUS));
  const partial = await read(response, 'context_refinement_failed');
  assert.deepEqual(partial.hits, full.hits);
  assert.equal(partial.retrieval_complete, false);
  assert.deepEqual(partial.coverage.lexical, { omitted_files: 1, by_reason: { file_bytes: 1 } });
  assert.deepEqual(partial.coverage.symbols, { state: 'available', omitted_files: 1, by_reason: { invalid_utf8: 1 } });
  assert.deepEqual(partial.coverage.truncated_channels, []);
  assert.ok(!JSON.stringify(partial).includes(omitted.path_hex));
  response.retrieval.path.omissions[0].blob = 'e'.repeat(40);
  // The provenance join compares both inventories before candidate selection.
  assert.equal(await read(response, 'context_provenance_source_changed'), undefined);
});

test('a stale optional symbol index is distinct from channel limits and the preview cutoff', async t => {
  const q = symbolInput('sha256', { symbols: { name: 'Recover', match: 'prefix', policy: 'optional' },
    selection: PROFILE, limits: { max_results_per_channel: 1 } });
  for (const stale of [false, true]) {
    const response = withReadLabels(nativeRanked(q, undefined, undefined, stale ? 'stale' : null));
    const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(initial(response) + refined(response)); });
    let preview;
    const { summary } = await acquire(p.endpoint, TOKEN, q, { onInitial: value => { preview = value; } });
    assert.equal(summary.complete, false);
    assert.equal(preview.candidate_files, preview.hits.length);
    assert.equal(preview.coverage.lexical.omitted_files, 0);
    assert.deepEqual(preview.coverage.truncated_channels, stale ? ['content'] : ['content', 'symbol']);
    assert.deepEqual(preview.coverage.symbols, stale ? { state: 'unavailable', reason: 'stale' }
      : { state: 'available', omitted_files: 0, by_reason: {} });
  }
});

test('refinement failure retains a useful CLI preview without creating a bundle or retrying', async t => {
  const { q, response } = example(), root = await directory(t);
  const token = join(root, 'token'), query = join(root, 'query'), output = join(root, 'out');
  await writeFile(token, TOKEN, { mode: 0o600 }); await writeFile(query, JSON.stringify(q), { mode: 0o600 });
  const out = [], errors = [];
  let release;
  const p = await peer(t, (_req, res) => {
    release = () => res.end(failure);
    res.writeHead(200, headers); res.write(initial(response));
  });
  const code = await main(['capture', '--endpoint', p.endpoint, '--token-file', token, '--query-file', query,
    '--progressive', '--output', output, '--timeout-ms', '5000'], { stdout: receiver(v => {
      out.push(v); if (v.phase === 'Initial') release();
    }), stderr: receiver(e => errors.push(e)) });
  assert.equal(code, 2);
  assert.deepEqual(errors, []);
  assert.deepEqual(out.map(v => v.phase), ['Initial', 'RefinementFailed']);
  assert.equal(out[0].hits[0].score_q16, 4279);
  assert.equal(out[1].code, 'source_limit'); assert.equal(out[1].exported, false);
  assert.equal(p.calls.length, 1);
  await assert.rejects(lstat(output), { code: 'ENOENT' });
});

test('current continuation compares the whole saved source before disclosing preview rows', async t => {
  const { q, response } = example('sha256');
  let altered = false, previews = 0;
  const p = await peer(t, (_req, res) => {
    const next = structuredClone(response);
    if (altered) next.retrieval.current_source.forge_position_root = 'alg:2:' + '4'.repeat(64);
    res.writeHead(200, headers); res.end(initial(next) + refined(next));
  });
  const onInitial = () => { previews++; };
  const capture = await acquire(p.endpoint, TOKEN, q, { onInitial });
  const saved = await publishBundle(join(await directory(t), 'prior'), capture);
  const read = () => continueCapture(saved.bundle, saved.manifest_sha256, TOKEN, { terms: q.terms }, { onInitial });
  const child = await read();
  assert.equal(child.capture.summary.query.expected_head, capture.summary.current_source.snapshot_token);
  assert.deepEqual(child.capture.summary.query.minimum_symbol, capture.summary.symbols.generation);
  assert.equal(previews, 2); altered = true;
  await assert.rejects(read(), /context_followup_source_changed/);
  assert.equal(previews, 2); assert.equal(p.calls.length, 3);
});

test('a provisional terminal needs two complete records and identical retrieval evidence', async t => {
  const { q, response } = example();
  const first = initial(response), second = refined(response);
  const changed = f => { const copy = structuredClone(response); f(copy); return copy; };
  for (const [body, count] of [
    [first, 1], [first + second.slice(0, -1), 1], [first + second + failure, 1],
    [first + failure + second, 1], [first + '\n', 1], [second, 0],
    [first + line({ phase: 'RefinementFailed', code: 'bad code' }), 1],
    [first + line({ phase: 'RefinementFailed', code: 'limit', extra: 1 }), 1],
    [first + refined(changed(c => { c.retrieval.authorization.binding = '4'.repeat(64); })), 1],
    [first + refined(changed(c => { c.ranking.selected[0].score_q16++; })), 1],
    [initial(changed(c => { c.retrieval.content.hits[0].spans[0].byte_offset = 999; })) + second, 0],
    [initial(changed(c => { c.retrieval.generation_vector.lexical.index_number++; })) + second, 0],
    [initial(changed(c => { c.retrieval.path.work_units++; })) + second, 0],
    [initial(changed(c => { delete c.retrieval.authorization; })) + second, 0],
    [initial(changed(c => { c.retrieval.index_sources.lexical.root_tree = 'd'.repeat(40); })) + second, 0],
  ]) {
    let seen = 0;
    const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(body); });
    await assert.rejects(acquire(p.endpoint, TOKEN, q, { onInitial: () => { seen++; } }),
      e => !!e.code && e.code !== 'context_refinement_failed');
    assert.equal(seen, count); assert.equal(p.calls.length, 1);
  }
});

test('progressive requests refuse explicit raw selection, wrong media type and oversize framing', async t => {
  let seen = 0;
  const { q, response } = example();
  const p = await peer(t, (_req, res) => {
    res.writeHead(200, p.calls.length === 1 ? { 'Content-Type': 'application/json' }
      : { ...headers, 'Content-Length': 8388609 });
    res.end(initial(response));
  });
  const run = (selection = PROFILE, onInitial = () => { seen++; }) =>
    acquire(p.endpoint, TOKEN, { ...q, selection }, { onInitial });
  await assert.rejects(run('raw-path-prefix'), /unsupported_context_selection/);
  await assert.rejects(run(PROFILE, true), /invalid_context/);
  assert.equal(p.calls.length, 0);
  await assert.rejects(run(), /invalid_context_response_headers/);
  await assert.rejects(run(), /context_response_limit/);
  assert.equal(seen, 0);
});

test('cancellation, an expired callback and a failed output retain no terminal or extra request', async t => {
  const { q, response } = example(), stop = new AbortController();
  const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(initial(response) + refined(response)); });
  await assert.rejects(acquire(p.endpoint, TOKEN, q, { signal: stop.signal, onInitial: () => stop.abort() }), /cancelled|abort/i);
  await assert.rejects(acquire(p.endpoint, TOKEN, q, { timeoutMs: 250, onInitial: () => new Promise(() => {}) }), /deadline/);
  await assert.rejects(acquire(p.endpoint, TOKEN, q, { onInitial: async () => { throw new Error('writer failed'); } }), /writer failed/);
  assert.equal(p.calls.length, 3);
});

test('an unquoted full-width generation survives both frames and the selected capture', async t => {
  const q = input('sha1', { selection: PROFILE }), response = withReadLabels(nativeRanked(q));
  const number = '18446744073709551615', r = response.retrieval;
  for (const c of [r.content, r.path]) c.index_number = c.selected_index_number = number;
  r.generation_vector.lexical.index_number = number;
  const body = (initial(response) + refined(response)).replaceAll(`"${number}"`, number);
  const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(body); });
  let preview;
  const capture = await acquire(p.endpoint, TOKEN, q, { onInitial: v => { preview = v; } });
  assert.equal(preview.lexical_generation.number, number);
  assert.equal(capture.summary.lexical_checkpoint.number, number);
});

test('CLI preview clips long paths only at a whole hit and preserves partial coverage and the parent', async t => {
  const files = Array.from({ length: 8 }, (_, i) => ({
    path: Buffer.from(`${i}/${'a'.repeat(4094)}`), bytes: Buffer.from('recover'),
  }));
  const q = input('sha256', { selection: PROFILE, limits: { context_max_files: 7 } });
  const response = withReadLabels(nativeRanked(q, files));
  const p = await peer(t, (_req, res) => { res.writeHead(200, headers); res.end(initial(response) + refined(response)); });
  const parent = await acquire(p.endpoint, TOKEN, q, { onInitial() {} });
  const root = await directory(t), saved = await publishBundle(join(root, 'base'), parent);
  const output = join(root, 'child'), token = join(root, 'token'), delta = join(root, 'delta');
  await writeFile(token, TOKEN, { mode: 0o600 });
  await writeFile(delta, JSON.stringify({ terms: q.terms }), { mode: 0o600 });
  const args = ['continue', '--bundle', saved.bundle, '--expected-sha256', saved.manifest_sha256, '--followup-file', delta,
    '--token-file', token, '--output', output, '--progressive'];
  for (const requireComplete of [true, false]) {
    const out = [], errors = [];
    const status = await main(requireComplete ? [...args, '--require-complete'] : args,
      { stdout: receiver(row => out.push(row)), stderr: receiver(e => errors.push(e)) });
    assert.deepEqual(errors, []); assert.equal(status, 3);
    assert.deepEqual(out.map(v => v.phase), ['Initial', 'Refined']);
    assert.equal(out[0].hits.length, 4);
    assert.equal(out[0].omitted_preview_files, 4);
    assert.equal(out[0].hits[3].path_hex, hex(files[3].path));
    assert.ok(Buffer.byteLength(line(out[0])) <= 65536);
    assert.equal(out[1].continued_from.manifest_sha256, saved.manifest_sha256);
    assert.equal(out[1].omitted_files, 1);
    if (requireComplete) {
      assert.equal(out[1].exported, false);
      await assert.rejects(lstat(output), { code: 'ENOENT' });
    } else {
      const child = await loadBundle(output, out[1].manifest_sha256);
      assert.equal(child.capture.summary.ranking.selected.length, 7);
    }
  }
  assert.equal(p.calls.length, 3);
  assert.deepEqual((await loadBundle(saved.bundle, saved.manifest_sha256)).capture, parent);
});
