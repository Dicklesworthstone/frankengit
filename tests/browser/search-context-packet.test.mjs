// Real browser controller, validators and streams with explicit schema peers.
// The independent fixture shares a blob between competing paths.
import test from 'node:test';
import assert from 'node:assert/strict';
import { contextCommand, contextReport } from '../../crates/fgit-node/src/smart_http/server/browser/search-context.mjs';
import { mount } from '../../crates/fgit-node/src/smart_http/server/browser/search-view.mjs';
import { CodeSearch } from '../../crates/fgit-node/src/smart_http/server/browser/search.mjs';
import { input, report, peer, json as send, withReadLabels } from '../operator/source_context_fixtures.mjs';
import { assemble } from '../operator/source_context_symbols_fixtures.mjs';
import { packetDigest } from '../operator/source_context_ranking_fixtures.mjs';
import { withRevalidatedSources } from '../operator/source_context_revalidated_fixtures.mjs';
import { connected, deferred, hex, initial, refined, streamReply, TOKEN, turn, webcrypto } from './search-progressive-fixtures.mjs';
import { dom } from './search-dom-fixture.mjs';

const selection = 'context-celf-v1', winner = hex('src/run');
function packet(format = 'sha1', current = false, budget = 4) {
  const q = input(format, { limits: { context_max_files: 1 } });
  const files = ['src/a.txt', 'src/run'].map(name => ({ path: Buffer.from(name), bytes: Buffer.from('recover\n') }));
  const wire = report(q, files), paths = budget === 4 ? [winner] : [];
  assemble(wire, q, files, paths);
  wire.selection = selection;
  wire.semantic_refinement = true;
  // The first path costs five features. The second has two words, two
  // trigrams, two segments and a neighbor. (750 + 2000 + 750) * 693.
  wire.refinement = { profile: 'fg032c-node-progressive-v1', mode: 'hybrid', refine_budget_ms: 50,
    semantic_refinement: true, advisory_only: true, terminal_phase: 'Refined', fallback_reason: null,
    work_units_consumed: 1024, initial_frame_digest: '1'.repeat(64), generation_vector_digest: '2'.repeat(64),
    rank_changes: wire.retrieval.content.hits.map(({ path_hex, blob }, i) => ({
      path_hex, blob: blob.split(':')[1], initial_rank: i + 1, refined_rank: i + 1,
      initial_score_q16: [1074, 1057][i], graph_boost_q16: 65536, semantic_boost_q16: 0,
      final_score_q16: 65536 + [1074, 1057][i], channels: ['initial', 'graph', 'semantic'] })),
    celf_packet: { mode: 'deterministic_topk_fallback', fallback_reason: 'below_candidate_threshold',
      candidate_count: 2, token_budget: budget, total_tokens: 4 * paths.length, selected_paths_hex: paths,
      achieved_ppm: 2425500 * paths.length, upper_bound_ppm: budget * 606375, guarantee_ratio_ppm: 1000000 * paths.length,
      submodularity_checks: 0, submodularity_violations: 0, trace: [] } };
  wire.refinement.celf_packet.certificate_digest = packetDigest(wire.refinement.celf_packet);
  return { wire: (current ? withRevalidatedSources : withReadLabels)(wire),
    request: { mode: 'initial', termsHex: [hex('recover')], ...(current ? { indexSource: 'current-native-v1' } : {}),
      context: { maxFiles: 1, selection, celfTokenBudget: budget } } };
}
const json = value => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });

test('a well-formed certificate for a different budget withholds buffered and progressive context', async t => {
  const { wire, request } = packet();
  const p = wire.refinement.celf_packet;
  p.certificate_digest = packetDigest({ ...p, token_budget: p.token_budget + 1 });
  const { client, stream } = await connected(t, { fetchImpl: url =>
    String(url).endsWith('/search-progressive') ? stream.response : json(wire) });
  const mismatch = /context_packet_certificate_changed/;
  await assert.rejects(client.search(request), mismatch);
  assert.equal(client.state.result, null);
  const task = client.search(request, { progressive: true });
  stream.record(initial(wire)); stream.record(refined(wire)); stream.close();
  await assert.rejects(task, mismatch);
  assert.equal(client.state.result.progressive.phase, 'Incomplete');
  assert.equal(client.state.result.context, undefined);
});

test('disconnect during packet hashing cannot install the checked result', async t => {
  const { wire, request } = packet();
  const started = deferred(), resume = deferred();
  let hold = false;
  const cryptoImpl = { subtle: { async digest(algorithm, bytes) {
    if (hold) { started.resolve(); await resume.promise; }
    return webcrypto.subtle.digest(algorithm, bytes);
  } } };
  const client = new CodeSearch({ href: 'http://localhost/team/repo.git/ui/search/', cryptoImpl,
    fetchImpl: async () => json(wire) });
  t.after(() => client.disconnect());
  await client.connect(TOKEN, 'refs/heads/main', 'sha1');
  hold = true;
  const task = client.search(request);
  await Promise.race([started.promise, task.then(() => assert.fail('published before digest'))]);
  assert.equal(client.state.result, null);
  client.disconnect();
  resume.resolve();
  await assert.rejects(task, /disconnected/);
  assert.equal(client.state.result, null);
});

test('budget fields are explicit, bounded and exclusive to packets', () => {
  const form = options => new URLSearchParams(contextCommand('term_hex=61', options));
  assert.equal(form({}).has('context_selection'), false);
  assert.equal(form({ selection }).get('celf_token_budget'), '8192');
  assert.equal(form({ selection, refineBudgetMs: 0 }).get('refine_budget_ms'), '0');
  assert.equal(form({ selection, celfTokenBudget: 1048576, refineBudgetMs: 60000 }).get('refine_budget_ms'), '60000');
  for (const change of [{ celfTokenBudget: 0 }, { celfTokenBudget: 1048577 }, { refineBudgetMs: 60001 },
    { refineBudgetMs: null }, { refineBudgetMs: 1.5 }, { celfTokenBudget: '4' }]) {
    assert.throws(() => form({ selection, ...change }));
  }
  for (const key of ['refine_budget_ms', 'celf_token_budget', 'refine_mode']) {
    assert.throws(() => contextCommand(key + '=1', { selection }));
  }
  for (const profile of ['raw-path-prefix', 'context-weighted-rrf-q16-v1']) {
    assert.throws(() => form({ selection: profile, celfTokenBudget: 4 }));
    assert.throws(() => form({ selection: profile, refineBudgetMs: 0 }));
  }
  assert.throws(() => form(Object.assign(Object.create({ selection }), { celfTokenBudget: 4 })));
});

for (const format of ['sha1', 'sha256']) {
  test(format + ' verifies only the winning path over HTTP even when another path has the same blob', async t => {
    const { wire, request } = packet(format, true);
    const { endpoint, calls } = await peer(t, (req, res) => {
      if (req.url.endsWith('/source/context-initial')) return send(res, wire);
      if (req.url.endsWith('/source/blob')) return send(res, { ...wire.retrieval.content,
        ...wire.retrieval.current_source, type: 'source_blob', path_hex: winner, offset: 0, kind: 'file',
        symlink_followed: false, object_id: wire.files[0].blob, total_bytes: 8, returned_bytes: 8,
        content_hex: hex('recover\n'), next_offset: null });
      res.writeHead(404); res.end();
    });
    const client = new CodeSearch({ href: endpoint + '/ui/search/', cryptoImpl: webcrypto,
      fetchImpl: (url, options) => {
        const headers = new Headers(options.headers);
        headers.set('user-agent', 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)');
        return fetch(url, { ...options, headers });
      } });
    t.after(() => client.disconnect());
    await client.connect(TOKEN, 'refs/heads/main', format);
    const result = await client.search(request);
    const proof = await client.verifyContext();
    assert.equal(proof.completeSelectedContext, true);
    assert.equal(proof.searchCoverageVerified, false);
    assert.equal(calls.length, 2);
    const read = new URLSearchParams(calls[1].body);
    assert.equal(read.get('path_hex'), winner);
    assert.equal(read.get('expected_head'), result.pin.head);
    assert.notEqual(result.pin.head, result.content.pin.head);
  });

  test(format + ' checks the entire candidate pool before the file cap and exports only checked packet fields', async t => {
    const { wire, request } = packet(format);
    const { client, calls } = await connected(t, { format, fetchImpl: () => json(wire) });
    const result = await client.search(request);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].body.get('context_selection'), selection);
    assert.equal(calls[0].body.get('refine_budget_ms'), '50');
    assert.equal(calls[0].body.get('celf_token_budget'), '4');
    assert.equal(result.context.complete, false);
    assert.deepEqual(result.context.files.map(f => f.pathHex), [winner]);
    assert.equal(result.context.packet.achieved_ppm, 2425500);
    result.context.packet.extra = TOKEN;
    const text = contextReport(result), exported = JSON.parse(text).context;
    assert.equal(text.includes(TOKEN), false);
    assert.deepEqual(exported.packet, client.state.result.context.packet);
    assert.equal(exported.packet.certificate_verified, false);
    assert.equal(exported.limits.celfTokenBudget, 4);
    assert.equal(exported.rankingInputs.content.length, 2);
    assert.equal(Object.hasOwn(exported, 'ranking'), false);
  });
  test(format + ' progressive current-source selection publishes no empty packet before EOF', async t => {
    const { wire, request } = packet(format, true, 3);
    const { client, calls, stream } = await connected(t, { format });
    const task = client.search(request, { progressive: true });
    stream.record(initial(wire)); stream.record(refined(wire));
    await turn();
    assert.equal(client.state.result?.progressive.phase, 'Initial');
    assert.equal(client.state.result.context, undefined);
    stream.close();
    const result = await task;
    assert.equal(result.progressive.phase, 'Refined');
    assert.equal(result.context.sourceBlobsRead, 0);
    assert.equal(result.context.omittedFiles, 2);
    assert.deepEqual(result.context.packet.selected_paths_hex, []);
    assert.equal(calls[0].body.get('index_source'), 'current-native-v1');
    assert.equal(calls.length, 1);
  });
}
test('zero time preserves raw non-UTF-8 directories and folds only ASCII features', async t => {
  const q = input('sha1', { limits: { context_max_files: 2 } });
  const paths = ['802f41', 'ac2f61'];
  const files = paths.map(path => ({ path: Buffer.from(path, 'hex'), bytes: Buffer.from('recover') }));
  const wire = withReadLabels(report(q, files));
  wire.selection = selection;
  wire.semantic_refinement = false;
  // A and a share one segment and one word bucket. The raw directories
  // are distinct. Decoding them as text would collapse their segment units.
  const achieved = (500 + 2000 + 1000) * 693 + 1000 * 405, upper = 4500 * 693;
  wire.refinement = { ...packet().wire.refinement, refine_budget_ms: 0, terminal_phase: 'RefinementFailed',
    fallback_reason: 'disabled_by_policy', semantic_refinement: false, work_units_consumed: 2, rank_changes: [],
    celf_packet: { mode: 'deterministic_topk_fallback', fallback_reason: 'zero_time_budget',
      candidate_count: 2, token_budget: 2, total_tokens: 2, selected_paths_hex: paths,
      achieved_ppm: achieved, upper_bound_ppm: upper, guarantee_ratio_ppm: Math.floor(achieved * 1000000 / upper),
      submodularity_checks: 0, submodularity_violations: 0, trace: [] } };
  wire.refinement.celf_packet.certificate_digest = packetDigest(wire.refinement.celf_packet);
  const { client } = await connected(t, { fetchImpl: () => json(wire) });
  const { context } = await client.search({ mode: 'initial', termsHex: [hex('recover')],
    context: { selection, maxFiles: 2, celfTokenBudget: 2, refineBudgetMs: 0 } });
  assert.deepEqual(context.files.map(file => file.pathHex), paths);
  assert.equal(context.packet.refinement_fallback_reason, 'disabled_by_policy');
  assert.equal(context.packet.fallback_reason, 'zero_time_budget');
  assert.equal(context.complete, true);
});

test('the first 32 of 33 competitors enter CELF and a changed marginal gain invalidates the answer', async t => {
  const q = input('sha1', { limits: { context_max_files: 2 } });
  const files = [...'0123456789abcdefghijklmnopqrstuvw'].map(name => ({ path: Buffer.from(name), bytes: Buffer.from('recover') }));
  const wire = withReadLabels(report(q, files));
  wire.selection = selection;
  wire.semantic_refinement = true;
  const paths = [hex('0'), hex('1')];
  // One disjoint letter and one segment give (250 + 1000) * 693 gain.
  wire.refinement = packet().wire.refinement;
  wire.refinement.rank_changes = wire.retrieval.content.hits.slice(0, 32).map(({ path_hex, blob }, i) => {
    const score = Math.floor(65536 / (61 + i));
    return { path_hex, blob: blob.split(':')[1], initial_rank: i + 1, refined_rank: i + 1, initial_score_q16: score,
      graph_boost_q16: 0, semantic_boost_q16: 0, final_score_q16: score, channels: ['initial', 'semantic'] };
  });
  Object.assign(wire.refinement.celf_packet, { mode: 'knapsack_celf_density', fallback_reason: null,
    candidate_count: 32, token_budget: 2, total_tokens: 2, selected_paths_hex: paths, submodularity_checks: 16,
    achieved_ppm: 1732500, upper_bound_ppm: 1732500, trace: paths.map((path_hex, i) => ({
      step: i + 1, path_hex, token_cost: 1, marginal_gain_ppm: 866250, gain_per_token_ppm: 866250000000,
      cumulative_value_ppm: (i + 1) * 866250, lazy_reevaluations: i })) });
  wire.refinement.celf_packet.certificate_digest = packetDigest(wire.refinement.celf_packet);
  const { client } = await connected(t, { fetchImpl: () => json(wire) });
  const query = { mode: 'initial', termsHex: [hex('recover')], context: { maxFiles: 2, selection, celfTokenBudget: 2 } };
  const { context } = await client.search(query);
  assert.equal(context.candidateFiles, 33);
  assert.equal(context.omittedFiles, 31);
  assert.deepEqual(context.packet.selected_paths_hex, paths);
  // Only the next path needs a refresh. No other path shares its units.
  wire.refinement.celf_packet.trace[1].lazy_reevaluations = 2;
  await assert.rejects(client.search(query), /context_packet_trace_changed/);
  assert.equal(client.state.result, null);
  wire.refinement.celf_packet.trace[1].lazy_reevaluations = 1;
  wire.refinement.celf_packet.trace[1].marginal_gain_ppm++;
  await assert.rejects(client.search(query), /context_packet_trace_changed/);
  assert.equal(client.state.result, null);
});

test('a mismatched packet never installs a result, advances the pin or retries', async t => {
  const { wire, request } = packet();
  let response;
  const { client, calls } = await connected(t, { fetchImpl: () => json(response) });
  for (const change of [
    r => r.refinement.rank_changes[0].initial_score_q16++,
    r => r.refinement.celf_packet.total_tokens++,
    r => r.refinement.celf_packet.achieved_ppm++,
    r => { r.files[0].path_hex = hex('src/a.txt'); },
    r => { r.semantic_refinement = false; },
    r => { r.ranking = {}; },
    r => { r.files[0].authorization_labels[0] = r.retrieval.content.hits[0].authorization_label; },
  ]) {
    response = structuredClone(wire); change(response);
    const count = calls.length;
    await assert.rejects(client.search(request), /source context/i);
    assert.equal(calls.length, count + 1);
    assert.equal(client.state.pin, null);
    assert.equal(client.state.indexMinimum, null);
    assert.equal(client.state.result, null);
  }
});
test('disconnect with a terminal packet pending EOF discards both stages', async t => {
  const { wire, request } = packet();
  const { client, stream } = await connected(t);
  const task = client.search(request, { progressive: true });
  stream.record(initial(wire)); stream.record(refined(wire));
  await turn();
  client.disconnect();
  await assert.rejects(task);
  assert.equal(client.state.result, null);
});

test('search form exposes packet budgets only on opt-in and shows the selection reason', async t => {
  const { document, get, urlApi, urls } = dom(), stream = streamReply(), { wire } = packet();
  const calls = [];
  const view = mount(document, { href: 'http://localhost/team/repo.git/ui/search/' },
    { cryptoImpl: webcrypto, urlApi, fetchImpl: async (url, options) => {
      calls.push(new URLSearchParams(options.body)); return stream.response;
    } });
  t.after(() => view.disconnect());
  get('token').value = TOKEN;
  await view.connect();
  get('mode').value = 'initial'; get('mode').emit('change');
  get('query').value = 'recover';
  get('context-enabled').checked = true; get('context-enabled').emit('change');
  const tokens = get('context-celf-tokens'), time = get('context-refine-ms');
  assert.equal(tokens.disabled, true);
  get('context-selection').value = selection; get('context-selection').emit('change');
  assert.equal(tokens.disabled, false);
  assert.equal(time.value, '50');
  assert.equal(get('progressive-enabled').disabled, false);
  tokens.value = '4'; get('context-files').value = '1';
  get('progressive-enabled').checked = true; get('progressive-enabled').emit('change');
  const task = view.search();
  stream.record(initial(wire)); stream.record(refined(wire)); stream.close();
  await task;
  assert.equal(calls.length, 1);
  assert.equal(calls[0].get('celf_token_budget'), '4');
  assert.match(get('results').textContent, /below_candidate_threshold/);
  assert.match(get('results').textContent, /Priority 1 · src\/run/);
  const input = get('context-preview-tokens'), compare = get('context-preview-compare');
  const comparison = get('context-preview-results');
  assert.equal(input.value, '4');
  input.value = '5'; compare.click();
  assert.match(comparison.textContent, /Would add.*src\/a\.txt/);
  assert.match(comparison.textContent, /Would drop.*src\/run/);
  assert.match(comparison.textContent, /5 of 5/);
  assert.equal(tokens.value, '4');
  input.value = '3'; input.emit('input');
  assert.equal(comparison.textContent, '');
  compare.click();
  assert.match(comparison.textContent, /No file fits/);
  assert.match(comparison.textContent, /4 tokens/);
  input.value = '0'; compare.click();
  assert.match(comparison.textContent, /1 to 1048576/);
  assert.equal(calls.length, 1);
  get('results').descendants().find(el => el.textContent === 'Download exact source-context report').click();
  const saved = JSON.parse(await [...urls.values()][0].text());
  assert.deepEqual(saved.context.packet.selected_paths_hex, [winner]);
  assert.equal(saved.context.packet.token_budget, 4);
  assert.equal(Object.hasOwn(saved.context, 'packetPool'), false);
  assert.doesNotMatch(get('results').textContent, /no combined continuation, scan, rebuild, semantic refinement/i);
  get('context-selection').value = 'raw-path-prefix'; get('context-selection').emit('change');
  assert.equal(compare.disabled, true);
  assert.equal(input.disabled, true);
  assert.equal(comparison.textContent, '');
  assert.equal(time.disabled, true);
  assert.equal(tokens.disabled, true);
  assert.equal(get('results').textContent, '');
});
