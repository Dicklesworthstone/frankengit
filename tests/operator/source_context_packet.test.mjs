// Explicit native-schema loopback peers. The small arithmetic examples below
// use disjoint single-letter feature buckets, independent of the operator.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { Writable } from 'node:stream';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main } from '../../scripts/fg_source_context.mjs';
import { packetCertificateBytes } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-packet.mjs';
import { acquire, command, previewPacketBudget, query, validate } from '../../scripts/operator/source_context.mjs';
import { continuationQuery } from '../../scripts/operator/source_context_continue.mjs';
import { assembleSessionContext, createSession, runSessionStep } from '../../scripts/operator/source_context_session.mjs';
import { contextProvenance } from '../../scripts/operator/source_context_provenance.mjs';
import { publishBundle, loadBundle, inspectBundle, renderText } from '../../scripts/operator/source_context_export.mjs';
import { input, peer, report, TOKEN, withReadLabels } from './source_context_fixtures.mjs';
import { assemble, hex } from './source_context_symbols_fixtures.mjs';
import { oracle, packetDigest, PROFILE } from './source_context_ranking_fixtures.mjs';
import { withRevalidatedSources } from './source_context_revalidated_fixtures.mjs';

const selection = 'context-celf-v1', first = hex('a/a'), last = hex('z');
const files = paths => paths.map(name => ({ path: Buffer.from(name), bytes: Buffer.from('recover ' + name + '\n') }));
function example(format = 'sha1', current = false, limits = {}, dense) {
  const q = input(format, { selection, limits, ...(current ? { index_source: 'current-native-v1' } : {}) });
  const corpus = files(dense ? [...dense.names] : ['a/a', 'z']);
  const r = report(q, corpus), pool = oracle(r.retrieval).slice(0, 32);
  const time = limits.refine_budget_ms ?? 50, budget = limits.celf_token_budget ?? 8192;
  const ranked = pool.map(({ path_hex, blob, score_q16 }, i) => {
    const boost = path_hex === last ? 1024 : 0;
    return { path_hex, blob: blob.split(':')[1], initial_rank: i + 1, initial_score_q16: score_q16,
      graph_boost_q16: 0, semantic_boost_q16: boost, final_score_q16: score_q16 + boost,
      channels: ['initial', 'semantic'] };
  }).sort((a, b) => b.final_score_q16 - a.final_score_q16).map((row, i) => ({ ...row, refined_rank: i + 1 }));
  // A single letter contributes 250 feature and 1000 segment units, both
  // at slope 693. a/a adds the second 1000 segment units at slope 405.
  const cap = limits.context_max_files ?? 8;
  const paths = dense ? [...dense.winners].map(name => hex(name))
    : budget === 1 ? [last] : (time ? [last, first] : [first, last]).slice(0, cap);
  const achieved = paths.reduce((sum, p) => sum + (p === first ? 1444500 : 866250), 0);
  const upper = dense ? cap * 866250 : budget === 1 ? 866250 : cap === 1 ? 1444500 : 2310750;
  assemble(r, q, corpus, paths);
  r.selection = selection;
  r.semantic_refinement = time > 0;
  r.refinement = { profile: 'fg032c-node-progressive-v1', mode: 'hybrid', refine_budget_ms: time,
    semantic_refinement: time > 0, advisory_only: true, terminal_phase: time ? 'Refined' : 'RefinementFailed',
    fallback_reason: time ? null : 'disabled_by_policy', work_units_consumed: time ? 1024 : 0,
    initial_frame_digest: '1'.repeat(64), generation_vector_digest: '2'.repeat(64), rank_changes: time ? ranked : [],
    celf_packet: { mode: dense ? 'knapsack_celf_density' : 'deterministic_topk_fallback',
      fallback_reason: dense ? null : time ? 'below_candidate_threshold' : 'zero_time_budget',
      candidate_count: pool.length, token_budget: budget, total_tokens: paths.length + Number(paths.includes(first)),
      achieved_ppm: achieved, upper_bound_ppm: upper, guarantee_ratio_ppm: Math.floor(achieved * 1000000 / upper),
      submodularity_checks: dense ? 16 : 0, submodularity_violations: 0,
      selected_paths_hex: paths, trace: dense ? paths.map((path_hex, i) => ({ step: i + 1, path_hex, token_cost: 1,
        marginal_gain_ppm: 866250, gain_per_token_ppm: 866250000000, cumulative_value_ppm: (i + 1) * 866250,
        lazy_reevaluations: dense.refreshes[i] })) : [] } };
  r.refinement.celf_packet.certificate_digest = packetDigest(r.refinement.celf_packet);
  return { q, response: (current ? withRevalidatedSources : withReadLabels)(r), unlabelled: r };
}

test('packet framing matches a native density step including a gain per token above u32', () => {
  // Captured from fgit-graph via native weighted refinement with a five-token budget.
  const path_hex = hex('bb_aca_11.rs');
  const p = { mode: 'knapsack_celf_density', candidate_count: 32, token_budget: 5, total_tokens: 5,
    achieved_ppm: 8229375, upper_bound_ppm: 8229375, submodularity_violations: 0, selected_paths_hex: [path_hex],
    trace: [{ step: 1, path_hex, token_cost: 5, marginal_gain_ppm: 8229375, gain_per_token_ppm: 1645875000000,
      cumulative_value_ppm: 8229375, lazy_reevaluations: 0 }] };
  const expected = 'd644c09940375a48e62c5256499ca1068ced2d1847a16347f4ef41ab588ddd2c';
  assert.equal(packetDigest(p), expected);
  assert.equal(createHash('sha256').update(packetCertificateBytes(p, () => {})).digest('hex'), expected);
});

test('a certificate for storage order cannot attest to the priority order in either capture mode', async t => {
  const { response, q } = example();
  const p = response.refinement.celf_packet;
  assert.deepEqual(p.selected_paths_hex, [last, first]);
  p.certificate_digest = packetDigest({ ...p, selected_paths_hex: [first, last] });
  const server = await peer(t, (_, res, call) => {
    if (call.url.endsWith('/search-progressive')) {
      res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
      res.write(JSON.stringify({ phase: 'Initial', answer: response.retrieval }) + '\n');
      res.end(JSON.stringify({ phase: 'Refined', answer: response }) + '\n');
    } else {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(response));
    }
  });
  let previews = 0;
  const mismatch = /context_packet_certificate_changed/;
  await assert.rejects(acquire(server.endpoint, TOKEN, q), mismatch);
  await assert.rejects(acquire(server.endpoint, TOKEN, q, { onInitial: () => { previews++; } }), mismatch);
  assert.equal(previews, 1);
});

test('offline inspection rechecks the selection even when the export pins agree', async t => {
  const { response, q } = example();
  const server = await peer(t, (_, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response));
  });
  const capture = await acquire(server.endpoint, TOKEN, q);
  const root = await mkdtemp(join(tmpdir(), 'fg-packet-inspect-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const { bundle } = await publishBundle(join(root, 'capture'), capture);
  const manifestPath = join(bundle, 'manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  const sha = data => createHash('sha256').update(data).digest('hex');
  const digest = capture.summary.packet.certificate_digest;
  for (const entry of manifest.files) {
    const file = join(bundle, entry.name), original = await readFile(file, 'utf8');
    assert.ok(original.includes(digest));
    const changed = original.replaceAll(digest, '0'.repeat(64));
    await writeFile(file, changed);
    entry.sha256 = sha(changed);
  }
  const bytes = JSON.stringify(manifest);
  await writeFile(manifestPath, bytes);
  await assert.rejects(loadBundle(bundle, sha(bytes)), /context_packet_certificate_changed/);
  assert.equal(server.calls.length, 1);
});

test('only explicit packet selection sends the two bounded refinement budgets', () => {
  const params = q => new URLSearchParams(command(q).body);
  assert.equal(params(input()).has('refine_budget_ms'), false);
  assert.equal(params(input('sha1', { selection: PROFILE })).has('celf_token_budget'), false);
  const packet = input('sha1', { selection });
  assert.equal(params(packet).get('context_selection'), selection);
  assert.equal(params(packet).get('refine_budget_ms'), '50');
  assert.equal(params(packet).get('celf_token_budget'), '8192');
  for (const limits of [{ celf_token_budget: 0 }, { celf_token_budget: 1048577 }, { refine_budget_ms: -1 },
    { refine_budget_ms: 60001 }, { refine_budget_ms: 1.5 }, { celf_token_budget: '8' }]) {
    assert.throws(() => query({ ...packet, limits }));
  }
  assert.throws(() => query(input('sha1', { limits: { refine_budget_ms: 0 } })));
});

for (const format of ['sha1', 'sha256']) for (const current of [false, true]) {
  test(format + ' packet capture, priority text and pinned offline inspection, current=' + current, async t => {
    const { q, response } = example(format, current);
    const server = await peer(t, (_, res) => {
      res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
      res.write(JSON.stringify({ phase: 'Initial', answer: response.retrieval }) + '\n');
      res.end(JSON.stringify({ phase: 'Refined', answer: response }) + '\n');
    });
    let preview;
    const capture = await acquire(server.endpoint, TOKEN, q, { onInitial: value => { preview = value; } });
    assert.equal(server.calls.length, 1);
    assert.equal(preview.selection, PROFILE);
    assert.equal(preview.requested_selection, selection);
    assert.equal(preview.hits[0].path_hex, first);
    assert.deepEqual(capture.summary.packet.selected_paths_hex, [last, first]);
    assert.deepEqual(capture.native_response.files.map(f => f.path_hex), [first, last]);
    const lines = renderText(capture).toString().split('\n').filter(l => l.startsWith('{"path_hex"'));
    assert.deepEqual(lines.map(l => JSON.parse(l).path_hex), [last, first]);
    const root = await mkdtemp(join(tmpdir(), 'fg-packet-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const saved = await publishBundle(join(root, 'capture'), capture);
    const loaded = await loadBundle(saved.bundle, saved.manifest_sha256);
    assert.equal(loaded.receipt.selection, selection);
    assert.deepEqual(loaded.capture, capture);
    const reduced = await inspectBundle(saved.bundle, saved.manifest_sha256, { previewTokens: 1 });
    assert.equal(reduced.complete, true);
    assert.equal(reduced.budget_preview.total_tokens, 1);
    assert.deepEqual(reduced.budget_preview.candidates.map(c =>
      [c.initial_rank, c.refined_rank, c.semantic_boost_q16, c.captured_position, c.preview_position]),
    [[1, 2, 0, 2, null], [2, 1, 1024, 1, 1]]);
    assert.equal(server.calls.length, 1);
    assert.equal(capture.summary.agent_context_packet, false);
  });
}

test('offline budget preview can displace a hydrated file without changing the bundle or its status', async t => {
  const { q, response } = example('sha256', true, { context_max_files: 1, refine_budget_ms: 0, celf_token_budget: 1 });
  const server = await peer(t, (_, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response));
  });
  const root = await mkdtemp(join(tmpdir(), 'fg-budget-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const capture = await acquire(server.endpoint, TOKEN, q);
  const { bundle, manifest_sha256 } = await publishBundle(join(root, 'capture'), capture);
  const args = ['inspect', '--bundle', bundle, '--expected-sha256', manifest_sha256];
  const lines = [], stream = new Writable({ write(chunk, _, done) { lines.push(JSON.parse(chunk)); done(); } });
  const run = (...extra) => main([...args, ...extra], { stdout: stream, stderr: stream });
  assert.equal(await run('--preview-tokens', '2'), 3);
  const { budget_preview: preview, ...actual } = lines.at(-1);
  assert.deepEqual(actual, await inspectBundle(bundle, manifest_sha256));
  assert.equal(actual.packet.token_budget, 1);
  assert.equal(preview.advisory_only, true);
  assert.equal(preview.fallback_reason, 'zero_time_budget');
  assert.equal(preview.total_tokens, 2);
  assert.equal(preview.selected_count, 1);
  assert.deepEqual(preview.candidates.map(c =>
    [c.path_hex, c.token_cost, c.captured_position, c.preview_position, c.refined_rank]),
  [[first, 2, null, 1, null], [last, 1, 1, null, null]]);
  assert.equal(await run('--preview-tokens', '1'), 3);
  assert.deepEqual(lines.at(-1).budget_preview.candidates.map(c => c.preview_position), [null, 1]);
  for (const invalid of ['0', '01', '1e2', '2.1', '1048577']) {
    assert.equal(await run('--preview-tokens', invalid), 2);
    assert.equal(lines.at(-1).code, 'invalid_context_preview_tokens');
  }
  assert.equal(await run('--preview-tokens', '1', '--preview-tokens', '2'), 2);
  const broken = new Writable({ write(_bytes, _encoding, done) { done(new Error('broken stdout')); } });
  assert.equal(await main([...args, '--preview-tokens', '2'], { stdout: broken, stderr: stream }), 2);
  assert.equal(lines.at(-1).message, 'broken stdout');
  assert.equal(Object.hasOwn(lines.at(-1), 'retained_export'), false);
  await assert.rejects(inspectBundle(bundle, '0'.repeat(64), { previewTokens: 1 }), /manifest_integrity/);
  assert.deepEqual((await loadBundle(bundle, manifest_sha256)).capture, capture);
  assert.equal(server.calls.length, 1);
});

test('inspection retains a byte identity for maximum-length names and needs a checked packet', async t => {
  const { q, response } = example('sha1', false, { refine_budget_ms: 0, context_max_files: 1 });
  const path = Buffer.concat([Buffer.from('a'), Buffer.alloc(4095, 0x80)]);
  const r = report(q, [{ path, bytes: Buffer.from('recover') }]);
  r.selection = selection;
  r.semantic_refinement = false;
  r.refinement = response.refinement;
  // One ASCII word and one segment, both on the first slope.
  const packet = r.refinement.celf_packet;
  Object.assign(packet, { candidate_count: 1, total_tokens: 1, achieved_ppm: 866250, upper_bound_ppm: 866250,
    guarantee_ratio_ppm: 1000000, selected_paths_hex: [hex(path)] });
  packet.certificate_digest = packetDigest(packet);
  const server = await peer(t, (_, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(withReadLabels(r)));
  });
  const root = await mkdtemp(join(tmpdir(), 'fg-long-path-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const capture = await acquire(server.endpoint, TOKEN, q);
  const { bundle, manifest_sha256 } = await publishBundle(join(root, 'capture'), capture);
  const options = { previewTokens: 1048576 };
  const preview = (await inspectBundle(bundle, manifest_sha256, options)).budget_preview;
  assert.equal(preview.candidates[0].path_hex, null);
  assert.equal(preview.candidates[0].path_sha256, createHash('sha256').update(path).digest('hex'));
  assert.equal(preview.candidates[0].preview_position, 1);
  await assert.rejects(inspectBundle(bundle, manifest_sha256, { ...options, signal: AbortSignal.abort() }), { name: 'AbortError' });
  assert.throws(() => previewPacketBudget(withReadLabels(report()), input(), 1), /context_packet_required/);
  packet.certificate_digest = '0'.repeat(64);
  assert.throws(() => previewPacketBudget(withReadLabels(r), q, 1), /context_packet_certificate_changed/);
});

test('refinement can select outside the preview and follow-ups retain the reduced budgets', () => {
  const { q, response } = example('sha1', false, { context_max_files: 1 });
  const summary = validate(response, q);
  assert.equal(summary.complete, false);
  assert.deepEqual(summary.packet.selected_paths_hex, [last]);
  const followup = limits => continuationQuery(summary, { terms: ['recover'], limits });
  assert.equal(followup({ refine_budget_ms: 0 }).limits.celf_token_budget, 8192);
  for (const limits of [{ refine_budget_ms: 51 }, { celf_token_budget: 8193 }]) {
    assert.throws(() => followup(limits), { code: 'context_followup_budget_widened' });
  }
  const fallback = example('sha1', false, { refine_budget_ms: 0, celf_token_budget: 1 });
  assert.deepEqual(validate(fallback.response, fallback.q).packet.selected_paths_hex, [last]);
  assert.throws(() => continuationQuery(summary, { terms: ['recover'], selection: PROFILE }), /budget_widened/);
});

test('one expensive singleton can beat the first greedy choice under a file cap', () => {
  const { q, response } = example('sha1', false, { context_max_files: 1, celf_token_budget: 2 });
  const corpus = files([...'0123456789abcdefghijklmnopqrstu', 'z/z']);
  const r = report(q, corpus), path = hex('z/z');
  assemble(r, q, corpus, [path]);
  r.selection = selection;
  r.semantic_refinement = true;
  r.refinement = response.refinement;
  r.refinement.rank_changes = oracle(r.retrieval).map(({ path_hex, blob, score_q16 }, i) => ({
    path_hex, blob: blob.split(':')[1], initial_rank: i + 1, refined_rank: i + 1, initial_score_q16: score_q16,
    graph_boost_q16: 0, semantic_boost_q16: 0, final_score_q16: score_q16, channels: ['initial', 'semantic'] }));
  Object.assign(r.refinement.celf_packet, { mode: 'knapsack_celf_best_singleton', candidate_count: 32,
    fallback_reason: null, selected_paths_hex: [path], total_tokens: 2, achieved_ppm: 1444500, guarantee_ratio_ppm: 1000000,
    submodularity_checks: 16, trace: [{ step: 1, path_hex: hex('0'), token_cost: 1, marginal_gain_ppm: 866250,
      gain_per_token_ppm: 866250000000, cumulative_value_ppm: 866250, lazy_reevaluations: 0 }] });
  r.refinement.celf_packet.certificate_digest = packetDigest(r.refinement.celf_packet);
  const reply = withReadLabels(r);
  assert.deepEqual(validate(reply, q).packet.selected_paths_hex, [path]);
  const original = previewPacketBudget(reply, q, 2);
  assert.equal(original.mode, 'knapsack_celf_best_singleton');
  assert.equal(original.candidates[0].greedy_step, 1);
  assert.equal(original.candidates[0].preview_position, null);
  assert.equal(original.candidates.at(-1).greedy_step, null);
  assert.equal(original.candidates.at(-1).preview_position, 1);
  const reduced = previewPacketBudget(reply, q, 1);
  assert.equal(reduced.mode, 'knapsack_celf_density');
  assert.equal(reduced.candidates[0].preview_position, 1);
  assert.equal(reduced.candidates.at(-1).preview_position, null);
  reply.refinement.celf_packet.mode = 'knapsack_celf_density';
  assert.throws(() => validate(reply, q), /context_packet_selection/);
});

test('CLI checks shared-directory coverage, skips an expensive first path and refuses to publish incomplete captures on demand', async t => {
  const corpus = files(['src/a.txt', 'src/run']);
  corpus[1].bytes = corpus[0].bytes;
  const { q, response } = example('sha1', false, { context_max_files: 1, celf_token_budget: 4 });
  const root = await mkdtemp(join(tmpdir(), 'fg-packet-cli-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const token = join(root, 'token');
  await writeFile(token, TOKEN, { mode: 0o600 });
  const server = await peer(t, (_, res, call) => {
    const budget = Number(new URLSearchParams(call.body).get('celf_token_budget'));
    const r = report(q, corpus), selected = budget === 4 ? [hex('src/run')] : [];
    assemble(r, q, corpus, selected);
    r.selection = selection;
    r.semantic_refinement = true;
    r.refinement = structuredClone(response.refinement);
    r.refinement.rank_changes = oracle(r.retrieval).map(({ path_hex, blob, score_q16 }, i) => ({
      path_hex, blob: blob.split(':')[1], initial_rank: i + 1, refined_rank: i + 1, initial_score_q16: score_q16,
      graph_boost_q16: 65536, semantic_boost_q16: 0, final_score_q16: score_q16 + 65536,
      channels: ['initial', 'graph', 'semantic'] }));
    // src/run has two word and two trigram buckets (750), two segments
    // (2000) and one neighbor (750), all on the first slope of 693.
    Object.assign(r.refinement.celf_packet, { token_budget: budget, total_tokens: selected.length * 4,
      selected_paths_hex: selected, achieved_ppm: selected.length * 2425500, upper_bound_ppm: budget * 606375,
      guarantee_ratio_ppm: selected.length * 1000000 });
    r.refinement.celf_packet.certificate_digest = packetDigest(r.refinement.celf_packet);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(withReadLabels(r)));
  });
  const lines = [], stdout = new Writable({ write(chunk, _, done) { lines.push(JSON.parse(chunk)); done(); } });
  for (const budget of [4, 3]) {
    const file = join(root, budget + '.json'), output = join(root, 'bundle-' + budget);
    await writeFile(file, JSON.stringify({ ...q, limits: { ...q.limits, celf_token_budget: budget } }), { mode: 0o600 });
    assert.equal(await main(['capture', '--endpoint', server.endpoint, '--query-file', file, '--token-file', token,
      '--output', output, ...(budget === 3 ? ['--require-complete'] : [])], { stdout }), 3);
    const receipt = lines.at(-1);
    if (budget === 4) {
      const { capture } = await loadBundle(output, receipt.manifest_sha256);
      assert.deepEqual(capture.summary.packet.selected_paths_hex, [hex('src/run')]);
      assert.equal(capture.native_response.source_blobs_read, 1);
      assert.equal(await main(['inspect', '--bundle', output, '--expected-sha256', receipt.manifest_sha256], { stdout }), 3);
      assert.deepEqual(lines.at(-1).packet, receipt.packet);
    } else {
      assert.equal(receipt.returned_files, 0);
      assert.equal(receipt.omitted_files, 2);
      assert.equal(receipt.exported, false);
      await assert.rejects(lstat(output), { code: 'ENOENT' });
    }
  }
  assert.equal(server.calls.length, 2);
});

test('a spent refinement allowance forces lexical fallback even with positive requested time', () => {
  const { response, q } = example('sha1', false, { refine_budget_ms: 0 });
  q.limits.refine_budget_ms = 1;
  Object.assign(response.refinement, { refine_budget_ms: 1, fallback_reason: 'budget_exceeded', work_units_consumed: 5001 });
  const packet = validate(response, q).packet;
  assert.equal(packet.refinement_fallback_reason, 'budget_exceeded');
  assert.deepEqual(packet.selected_paths_hex, [first, last]);
  response.refinement.celf_packet.fallback_reason = 'below_candidate_threshold';
  assert.throws(() => validate(response, q), /context_packet_selection/);
});

test('graph-only refinement distinguishes semantic abstention from a failed artifact check', () => {
  const { q, response } = example();
  response.semantic_refinement = response.refinement.semantic_refinement = false;
  response.refinement.fallback_reason = 'model_absent';
  for (const row of response.refinement.rank_changes) {
    row.channels = ['initial', 'graph'];
    row.graph_boost_q16 = row.semantic_boost_q16;
    row.semantic_boost_q16 = 0;
  }
  assert.equal(validate(response, q).packet.refinement_fallback_reason, 'model_absent');
  for (const reason of ['artifact_digest_mismatch', 'malformed_artifact', 'network_download_forbidden']) {
    response.refinement.fallback_reason = reason;
    assert.throws(() => validate(response, q), /context_packet_terminal/);
  }
});

test('session replay keeps packet priority and narrowed token costs, without reissuing either read', async t => {
  const base = example(), next = example('sha1', false, { celf_token_budget: 1 });
  const server = await peer(t, (_, res, call) => {
    const budget = new URLSearchParams(call.body).get('celf_token_budget');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(budget === '1' ? next.response : base.response));
  });
  const root = await mkdtemp(join(tmpdir(), 'fg-packet-session-')), dir = join(root, 'session');
  t.after(() => rm(root, { recursive: true, force: true }));
  const capture = await acquire(server.endpoint, TOKEN, base.q);
  const saved = await publishBundle(join(root, 'capture'), capture);
  assert.equal(saved.packet.total_tokens, 3);
  assert.equal(saved.packet.selected_paths_hex, undefined);
  const start = await createSession(dir, saved.bundle, saved.manifest_sha256, { queries: 1, work: 16777216,
    payload_bytes: 33554432, source_bytes: 67108864, excerpt_bytes: 262144 });
  const step = await runSessionStep(dir, start.session_sha256, start.tip_sha256, { terms: ['recover'], limits: next.q.limits }, TOKEN);
  const replay = await assembleSessionContext(dir, start.session_sha256, step.tip_sha256);
  assert.equal(server.calls.length, 2);
  assert.equal(new URLSearchParams(server.calls[1].body).get('expected_head'), capture.summary.source.snapshot_token);
  assert.deepEqual(replay.value.context.queries.map(v => v.evidence.packet.selected_paths_hex), [[last, first], [last]]);
  assert.equal(replay.value.context.files.length, 2);
  assert.equal(replay.all_captured_queries_complete, false);
});

test('cancelling a weighted preview for a packet never delivers a capture or retries', async t => {
  const { q, response } = example('sha1', false, { context_max_files: 1 });
  const controller = new AbortController();
  const server = await peer(t, (_, res) => {
    res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
    res.write(JSON.stringify({ phase: 'Initial', answer: response.retrieval }) + '\n');
  });
  await assert.rejects(acquire(server.endpoint, TOKEN, q, { signal: controller.signal, timeoutMs: 3000,
    onInitial: preview => { assert.deepEqual(preview.hits.map(hit => hit.path_hex), [first]); controller.abort(); } }),
  { code: 'context_cancelled' });
  assert.equal(server.calls.length, 1);
});

test('verify a 32-of-33 candidate pool before applying the two-file cap and replaying density ties', () => {
  const { q, response } = example('sha256', true, { context_max_files: 2 }, {
    names: '0123456789abcdefghijklmnopqrstuvw', winners: '01', refreshes: [0, 1],
  });
  const result = validate(response, q);
  assert.equal(result.candidate_files, 33);
  assert.equal(result.packet.candidate_count, 32);
  assert.equal(result.packet.total_tokens, 2);
  assert.equal(result.omitted_files, 31);
  const preview = previewPacketBudget(response, q, 1);
  assert.equal(preview.candidates.length, 32);
  assert.equal(preview.candidates[0].marginal_gain_ppm, 866250);
  assert.equal(preview.candidates[1].preview_position, null);
  assert.equal(previewPacketBudget(response, q, 1048576).selected_count, 2);
  for (const change of [
    p => { p.trace[0].gain_per_token_ppm++; }, p => { p.trace[0].token_cost++; },
    p => { p.trace[0].marginal_gain_ppm++; }, p => { p.trace[1].step--; },
    p => { p.trace[1].lazy_reevaluations = 0; }, p => { p.trace[1].lazy_reevaluations = 2; },
    p => { p.upper_bound_ppm++; }, p => { p.candidate_count++; }, p => { p.trace.length = 0; },
    p => { p.selected_paths_hex.reverse(); p.trace.forEach((s, i) => { s.path_hex = p.selected_paths_hex[i]; }); },
  ]) {
    const broken = structuredClone(response);
    change(broken.refinement.celf_packet);
    assert.throws(() => validate(broken, q), /context_packet/);
  }
});

test('replay refreshes when case-folded paths lose priority and retain the lower gain next round', () => {
  // A, B and C occupy the same feature and segment buckets as a, b and c.
  // Those three stale entries must be visited before d, then stay behind e.
  const { q, response } = example('sha1', false, { context_max_files: 15 }, {
    names: '0123456789ABCabcdefghijklmnopqrs', winners: '0123456789ABCde',
    refreshes: [0, ...Array(12).fill(1), 4, 1],
  });
  assert.equal(validate(response, q).packet.total_tokens, 15);
  const trace = response.refinement.celf_packet.trace;
  [trace[13].lazy_reevaluations, trace[14].lazy_reevaluations] = [1, 4];
  assert.throws(() => validate(response, q), /context_packet_trace_changed/);
});

test('reject inconsistent authorization, source inventory, rank joins, budgets, score and terminal claims', () => {
  const { q, response, unlabelled } = example();
  assert.throws(() => validate(unlabelled, q), /read_labels/);
  for (const change of [
    r => { r.ranking = {}; }, r => { r.semantic_refinement = false; }, r => { r.refinement.advisory_only = false; },
    r => { r.refinement.rank_changes[0].initial_rank = 1; }, r => { r.refinement.rank_changes[0].blob = 'a'.repeat(40); },
    r => { r.refinement.rank_changes[1].final_score_q16++; }, r => { r.refinement.terminal_phase = 'RefinementFailed'; },
    r => { r.refinement.refine_budget_ms++; }, r => { r.refinement.celf_packet.total_tokens++; },
    r => { r.refinement.celf_packet.token_budget++; }, r => { r.refinement.celf_packet.selected_paths_hex.reverse(); },
    r => { r.refinement.celf_packet.submodularity_violations++; }, r => { r.refinement.celf_packet.certificate_digest = ''; },
    r => { r.refinement.celf_packet.fallback_reason = 'zero_time_budget'; }, r => { r.refinement.celf_packet.authorized = true; },
  ]) {
    const broken = structuredClone(response);
    change(broken);
    assert.throws(() => validate(broken, q), /context_packet/);
  }
  response.refinement.celf_packet.selected_paths_hex[0] = first;
  assert.throws(() => contextProvenance(response), /context_packet/);
});
