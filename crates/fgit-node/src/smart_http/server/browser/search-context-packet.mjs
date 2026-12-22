// Replay context-celf-v1 over the already checked, authorized weighted pool.
// The node uses lazy CELF. At most 32 rows lets this reader independently
// rescore every remaining candidate at each step without a second heap.
export const PACKET_PROFILE = 'context-celf-v1';
export const PACKET_DEFAULTS = Object.freeze({ refine_budget_ms: 50, celf_token_budget: 8192 });
const FALLBACK = 'deterministic_topk_fallback';
// Only clean abstentions may accompany a successful graph-only terminal.
const ABSTENTIONS = ['model_absent', 'disabled_by_policy', 'unsupported_target', 'statistical_fallback'];
const FAILURES = [...ABSTENTIONS, 'network_download_forbidden', 'malformed_artifact', 'artifact_digest_mismatch',
  'budget_exceeded', 'regime_drift', 'graph_channel_refused', 'score_overflow', 'codec_failure'];
const digest = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const natural = n => Number.isSafeInteger(n) && n >= 0;
const fields = (v, names) => v && typeof v === 'object' && !Array.isArray(v) &&
  Object.keys(v).length === names.length && names.every(k => Object.hasOwn(v, k));
const byPath = (a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0;

// Source-only consumers have no query to replay. Bind the selected set to
// the exact raw-path inventory before either strict or current-source joins.
export function checkPacketInventory(context, fail, check) {
  const paths = context.refinement?.celf_packet?.selected_paths_hex, files = context.files;
  if (Object.hasOwn(context, 'ranking') || !Array.isArray(paths) || paths.length > 32 ||
      !Array.isArray(files) || paths.length !== files.length || typeof context.semantic_refinement !== 'boolean' ||
      context.semantic_refinement !== context.refinement.semantic_refinement) fail('context_packet_inventory_changed');
  const remaining = new Set(paths);
  let previous = '';
  for (const file of files) {
    check();
    const path = file?.path_hex;
    if (typeof path !== 'string' || path.length > 8192 || !/^(?:[0-9a-f]{2})+$/.test(path) ||
        path <= previous || !remaining.delete(path)) fail('context_packet_inventory_changed');
    previous = path;
  }
}

// Match fgit-graph refinement/local_semantic.rs on raw path bytes. Keep one
// code unit per byte even for invalid UTF-8. Browser 'latin1' decodes as
// Windows-1252, which would change some bytes before feature hashing.
function candidate({ path_hex: path, score_q16: score }) {
  let raw = '';
  for (let i = 0; i < path.length; i += 2) {
    const byte = Number.parseInt(path.slice(i, i + 2), 16);
    raw += String.fromCharCode(byte >= 65 && byte <= 90 ? byte + 32 : byte);
  }
  const weights = new Map(), units = new Map();
  let tokens = 0;
  function hash(s, tag) {
    let h = 0x811c9dc5;
    if (tag !== undefined) h = Math.imul(h ^ tag, 0x01000193);
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
    return h;
  }
  function add(word, tag, weight) {
    const dim = hash(word, tag) & 255;
    weights.set(dim, Math.min(65536, (weights.get(dim) ?? 0) + weight));
    tokens++;
  }
  // A validated path is at most 4096 bytes. Each word emits at most
  // one feature per byte, below both the native scan and token ceilings.
  for (const [word] of raw.matchAll(/[a-z0-9]+/g)) {
    add(word.slice(0, 64), 1, 16384);
    for (let i = 0; i < 32 && i + 2 < word.length; i++) add(word.slice(i, i + 3), 3, 8192);
  }
  if (!tokens) add(raw.slice(0, 16), 0, 8192);
  for (const [dim, weight] of weights) units.set(dim, Math.max(100, Math.floor(weight * 1000 / 65536)));
  const parts = raw.split('/');
  for (const segment of parts) {
    const unit = 10000 + (hash(segment) & 1023);
    units.set(unit, (units.get(unit) ?? 0) + 1000);
  }
  const slash = raw.lastIndexOf('/');
  return { path, score, tokens, units, weights, parent: slash < 0 ? '' : path.slice(0, 2 * slash) };
}

function addGraph(rows, check) {
  const sorted = rows.slice().sort(byPath);
  for (const [i, a] of sorted.entries()) {
    check();
    for (let j = i + 1; j < sorted.length; j++) {
      const b = sorted[j];
      let shared = 0;
      for (const key of a.weights.keys()) if (b.weights.has(key) && ++shared === 2) break;
      if (shared === 2 || (a.parent && a.parent === b.parent)) {
        a.units.set(20001 + j, 750);
        b.units.set(20001 + i, 750);
      }
    }
  }
}

// Integer piecewise log coverage from refinement/celf_context.rs. A path
// contributes at most (256 + 64 + 31) * 1000 units, so sums and pairwise
// density cross-products stay exact. Use BigInt for the final ppm ratios.
const segments = [[1000, 693], [1000, 405], [2000, 255], [4000, 147], [8000, 79],
  [16000, 41], [32000, 21], [64000, 10], [128000, 5], [256000, 2]];
function value(units) {
  let sum = 0;
  for (const [width, slope] of segments) {
    const used = Math.min(units, width);
    sum += used * slope;
    if (used === units) return sum;
    units -= used;
  }
  return sum + units;
}
function gain(row, coverage, commit = false) {
  let total = 0;
  for (const [key, weight] of row.units) {
    const before = coverage.get(key) ?? 0;
    total += value(before + weight) - value(before);
    if (commit) coverage.set(key, before + weight);
  }
  return total;
}
const byGain = (a, b) => b.gain - a.gain || byPath(a, b);
const byDensity = (a, b) => b.gain * a.tokens - a.gain * b.tokens || byGain(a, b);
const ppm = (a, b) => b === 0 ? 1000000 : Number(BigInt(a) * 1000000n / BigInt(b));

// Both relaxations use the full original budgets. The fractional final
// item rounds up, since rounding down could understate the upper bound.
function bound(rows, budget, cap) {
  const cardinality = rows.slice().sort(byGain).slice(0, cap).reduce((sum, row) => sum + row.gain, 0);
  let fraction = 0;
  for (const row of rows) {
    if (row.tokens > budget) {
      fraction += Math.floor((row.gain * budget + row.tokens - 1) / row.tokens);
      break;
    }
    fraction += row.gain;
    budget -= row.tokens;
  }
  return Math.min(cardinality, fraction);
}

// Consume a private set of rows. Both receipt replay and local comparisons
// start from the whole checked pool, never just the files that were read.
function select(rows, limits, failedBudget, check) {
  const { celf_token_budget: budget, context_max_files: cap } = limits;
  const coverage = new Map();
  const score = () => {
    for (const row of rows) { check(); row.gain = gain(row, coverage); }
    rows.sort(byDensity);
  };
  score();
  const best = rows.filter(r => r.tokens <= budget).sort(byGain)[0];
  const singleton = best?.gain;
  const reason = !limits.refine_budget_ms || failedBudget ? 'zero_time_budget'
    : rows.length < 32 ? 'below_candidate_threshold' : !best ? 'no_feasible_candidates' : null;
  let upper = bound(rows, budget, cap), achieved = 0, tokens = 0, mode = FALLBACK;
  const trace = [];
  let selected = [];
  if (reason) {
    for (const row of rows.sort((a, b) => b.score - a.score || byPath(a, b))) {
      check();
      if (selected.length === cap) break;
      if (tokens + row.tokens > budget) continue;
      achieved += gain(row, coverage, true);
      tokens += row.tokens;
      selected.push(row.path);
    }
  } else {
    mode = 'knapsack_celf_density';
    // Initially the queue has exact singleton gains. Later each cached
    // gain is an upper bound because coverage only increases.
    const queued = new Map(rows.map(({ path, tokens, gain }) => [path, { path, tokens, gain }]));
    while (selected.length < cap) {
      const i = rows.findIndex(r => r.tokens <= budget - tokens);
      if (i < 0) break;
      const [winner] = rows.splice(i, 1);
      let refreshes = 0;
      if (selected.length) {
        // The winner must be refreshed, as must every feasible stale
        // entry ahead of its true priority. Nothing behind it can be
        // popped first. This also handles ties without simulating a heap.
        refreshes = 1;
        for (const row of rows) {
          const prior = queued.get(row.path);
          if (row.tokens <= budget - tokens && byDensity(prior, winner) < 0) {
            prior.gain = row.gain;
            refreshes++;
          }
        }
      }
      achieved += gain(winner, coverage, true);
      tokens += winner.tokens;
      selected.push(winner.path);
      trace.push({ step: selected.length, path_hex: winner.path, token_cost: winner.tokens,
        marginal_gain_ppm: winner.gain, gain_per_token_ppm: ppm(winner.gain, winner.tokens),
        cumulative_value_ppm: achieved, lazy_reevaluations: refreshes });
      score();
      if (selected.length <= 8) upper = Math.min(upper, achieved + bound(rows, budget, cap));
    }
    // The trace always describes greedy, even when the singleton wins.
    if (singleton > achieved) {
      mode = 'knapsack_celf_best_singleton';
      selected = [best.path]; achieved = singleton; tokens = best.tokens;
    }
  }
  upper = Math.max(upper, achieved);
  return { mode, fallback_reason: reason, total_tokens: tokens, achieved_ppm: achieved, upper_bound_ppm: upper,
    guarantee_ratio_ppm: ppm(achieved, upper), selected, trace, checks: reason ? 0 : Math.min(16, rows.length) };
}

function replay(rows, limits, failedBudget, packet, fail, check) {
  const { selected, trace, checks, ...scores } = select(rows, limits, failedBudget, check);
  if (packet.trace.length !== trace.length || packet.submodularity_checks !== checks) {
    fail(scores.mode === FALLBACK ? 'context_packet_fallback_changed' : 'context_packet_trace_changed');
  }
  for (const [i, step] of trace.entries()) {
    const entry = packet.trace[i], keys = Object.keys(step);
    if (!fields(entry, keys) || keys.some(key => entry[key] !== step[key])) fail('context_packet_trace_changed');
  }
  if (Object.keys(scores).some(key => packet[key] !== scores[key]) ||
      selected.length !== packet.selected_paths_hex.length || selected.some((p, i) => p !== packet.selected_paths_hex[i])) {
    fail('context_packet_selection_changed');
  }
}

// Keep only joined rank data for the local comparison. No references to
// excerpts, channel hits, credentials or mutable feature maps survive.
export function packetPool(priority, refinement) {
  const changes = new Map(refinement.rank_changes.map(row => [row.path_hex, row]));
  return priority.map(({ path_hex, score_q16 }, i) => {
    const change = changes.get(path_hex);
    return { path_hex, initial_rank: i + 1, initial_score_q16: score_q16,
      refined_rank: change?.refined_rank ?? null, graph_boost_q16: change?.graph_boost_q16 ?? 0,
      semantic_boost_q16: change?.semantic_boost_q16 ?? 0, final_score_q16: change?.final_score_q16 ?? score_q16 };
  });
}

// Hold the original refinement outcome and file cap fixed. Changing the
// feature allowance can change even the first winner, or enable greedy
// selection after the original budget admitted no feasible candidates.
export function comparePacketBudget(pool, packet, limits, tokens, fail, check) {
  if (!Number.isSafeInteger(tokens) || tokens < 1 || tokens > 1048576) fail('invalid_context_preview_tokens');
  if (!Array.isArray(pool) || pool.length > 32 || pool.length !== packet.candidate_count) fail('invalid_context_preview_pool');
  const rows = pool.map(({ path_hex, final_score_q16 }) => {
    check();
    if (typeof path_hex !== 'string' || path_hex.length > 8192 || !/^(?:[0-9a-f]{2})+$/.test(path_hex) ||
        !natural(final_score_q16)) fail('invalid_context_preview_pool');
    return candidate({ path_hex, score_q16: final_score_q16 });
  });
  if (packet.terminal_phase === 'Refined') addGraph(rows, check);
  const result = select(rows.slice(), { ...limits, celf_token_budget: tokens },
    packet.refinement_fallback_reason === 'budget_exceeded', check);
  const position = (order, path) => order.indexOf(path) + 1 || null;
  const candidates = pool.map((row, i) => {
    const step = result.trace.find(t => t.path_hex === row.path_hex);
    return { ...row, token_cost: rows[i].tokens,
      captured_position: position(packet.selected_paths_hex, row.path_hex),
      preview_position: position(result.selected, row.path_hex),
      greedy_step: step?.step ?? null, marginal_gain_ppm: step?.marginal_gain_ppm ?? null };
  });
  check();
  return { advisory_only: true, token_budget: tokens, context_max_files: limits.context_max_files,
    mode: result.mode, fallback_reason: result.fallback_reason, selected_count: result.selected.length,
    total_tokens: result.total_tokens, achieved_ppm: result.achieved_ppm, upper_bound_ppm: result.upper_bound_ppm,
    guarantee_ratio_ppm: result.guarantee_ratio_ppm, candidates };
}

// Encode only after validatePacket has replayed every value and matched both
// path lists against the bounded candidate pool. Mirror compute_certificate_digest
// in fgit-graph, refinement_digest and fgit-crypto's internal_id_preimage_header.
export function packetCertificateBytes(packet, check) {
  const utf8 = new TextEncoder(), chunks = [];
  let length = 0;
  function append(bytes) { chunks.push(bytes); length += bytes.length; }
  function reserve(size) {
    const bytes = new Uint8Array(size);
    append(bytes);
    return new DataView(bytes.buffer);
  }
  const u32 = n => reserve(4).setUint32(0, n);
  const u64 = n => reserve(8).setBigUint64(0, BigInt(n));
  // The native codec writes u128 scores as length-prefixed big-endian
  // bytes. Replayed scores fit in safe JS integers, so the high half is zero.
  function score(n) { u32(16); reserve(16).setBigUint64(8, BigInt(n)); }
  function path(hex) {
    check();
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    u32(bytes.length); append(bytes);
  }
  for (const tag of ['frankengit/merkle-leaf/v1', 'search-refinement']) {
    const bytes = utf8.encode(tag);
    reserve(1).setUint8(0, bytes.length); append(bytes);
  }
  const version = reserve(4);
  version.setUint16(0, 1); version.setUint16(2, 0);
  const bodyLength = reserve(8), bodyStart = length;
  const label = utf8.encode('celf-context-packet-v1');
  u32(label.length); append(label);
  const payloadLength = reserve(4), payloadStart = length;
  const mode = utf8.encode(packet.mode);
  u32(mode.length); append(mode);
  u64(packet.candidate_count); u64(packet.token_budget); u64(packet.total_tokens);
  score(packet.achieved_ppm); score(packet.upper_bound_ppm); u64(packet.submodularity_violations);
  u32(packet.selected_paths_hex.length);
  for (const selected of packet.selected_paths_hex) path(selected);
  u32(packet.trace.length);
  for (const step of packet.trace) {
    u64(step.step); path(step.path_hex); u64(step.token_cost);
    score(step.marginal_gain_ppm); score(step.gain_per_token_ppm); score(step.cumulative_value_ppm);
  }
  payloadLength.setUint32(0, length - payloadStart);
  bodyLength.setBigUint64(0, BigInt(length - bodyStart));
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { result.set(chunk, offset); offset += chunk.length; }
  return result;
}

export function validatePacket(refinement, priority, limits, fail, check) {
  const r = refinement;
  if (!fields(r, ['profile', 'mode', 'refine_budget_ms', 'semantic_refinement', 'advisory_only', 'terminal_phase',
    'fallback_reason', 'work_units_consumed', 'initial_frame_digest', 'generation_vector_digest', 'rank_changes', 'celf_packet']) ||
      r.profile !== 'fg032c-node-progressive-v1' || r.mode !== 'hybrid' || r.advisory_only !== true ||
      r.refine_budget_ms !== limits.refine_budget_ms || !natural(r.work_units_consumed) ||
      !digest(r.initial_frame_digest) || !digest(r.generation_vector_digest) || !Array.isArray(r.rank_changes)) {
    fail('context_packet_refinement_changed');
  }
  const packet = r.celf_packet, refined = r.terminal_phase === 'Refined';
  if (!fields(packet, ['mode', 'fallback_reason', 'candidate_count', 'token_budget', 'total_tokens', 'achieved_ppm',
    'upper_bound_ppm', 'guarantee_ratio_ppm', 'submodularity_checks', 'submodularity_violations', 'certificate_digest',
    'selected_paths_hex', 'trace']) || packet.candidate_count !== priority.length || priority.length > 32 ||
      packet.token_budget !== limits.celf_token_budget || !digest(packet.certificate_digest) ||
      packet.submodularity_violations !== 0 || !Array.isArray(packet.trace) || packet.trace.length > limits.context_max_files ||
      !Array.isArray(packet.selected_paths_hex) || packet.selected_paths_hex.length > limits.context_max_files) {
    fail('context_packet_receipt_changed');
  }
  if (refined) {
    const workLimit = Math.min(10000000, limits.refine_budget_ms * 5000);
    if (!workLimit || !priority.length || r.work_units_consumed > workLimit ||
        (r.fallback_reason !== null && !ABSTENTIONS.includes(r.fallback_reason))) fail('context_packet_terminal_changed');
  } else if (r.terminal_phase !== 'RefinementFailed' || !FAILURES.includes(r.fallback_reason)) {
    fail('context_packet_terminal_changed');
  }
  if (r.semantic_refinement !== (refined && r.fallback_reason === null) || r.rank_changes.length !== (refined ? priority.length : 0)) {
    fail('context_packet_terminal_changed');
  }
  const rows = priority.map(item => { check(); return candidate(item); });
  let previous;
  const seen = new Set();
  for (const [i, change] of r.rank_changes.entries()) {
    check();
    if (!fields(change, ['path_hex', 'blob', 'initial_rank', 'refined_rank', 'initial_score_q16', 'graph_boost_q16',
      'semantic_boost_q16', 'final_score_q16', 'channels']) || !natural(change.initial_rank)) fail('context_packet_rank_changed');
    const index = change.initial_rank - 1, original = priority[index], channels = change.channels;
    if (!original || seen.has(index) || change.refined_rank !== i + 1 || change.path_hex !== original.path_hex ||
        change.blob !== original.blob || change.initial_score_q16 !== original.score_q16 ||
        ![change.graph_boost_q16, change.semantic_boost_q16, change.final_score_q16].every(natural) ||
        change.final_score_q16 !== original.score_q16 + change.graph_boost_q16 + change.semantic_boost_q16 ||
        !Array.isArray(channels) || channels.length > 3 || channels[0] !== 'initial' ||
        (channels.length === 3 && (channels[1] !== 'graph' || channels[2] !== 'semantic')) ||
        (channels.length === 2 && !['graph', 'semantic'].includes(channels[1])) ||
        (channels.includes('semantic') && !r.semantic_refinement) || change.semantic_boost_q16 > 4 * 65536 ||
        (!channels.includes('graph') && change.graph_boost_q16) || (!channels.includes('semantic') && change.semantic_boost_q16) ||
        previous && (previous.final_score_q16 < change.final_score_q16 ||
          previous.final_score_q16 === change.final_score_q16 && previous.initial_rank > change.initial_rank)) {
      fail('context_packet_rank_changed');
    }
    seen.add(index);
    rows[index].score = change.final_score_q16;
    previous = change;
  }
  if (refined) addGraph(rows, check);
  replay(rows, limits, r.fallback_reason === 'budget_exceeded', packet, fail, check);
  return { profile: PACKET_PROFILE, mode: packet.mode, fallback_reason: packet.fallback_reason,
    candidate_count: priority.length, token_budget: packet.token_budget, total_tokens: packet.total_tokens,
    selected_paths_hex: packet.selected_paths_hex.slice(), achieved_ppm: packet.achieved_ppm,
    upper_bound_ppm: packet.upper_bound_ppm, guarantee_ratio_ppm: packet.guarantee_ratio_ppm,
    submodularity_checks: packet.submodularity_checks, submodularity_violations: packet.submodularity_violations,
    certificate_digest: packet.certificate_digest, semantic_refinement: r.semantic_refinement,
    terminal_phase: r.terminal_phase, refinement_fallback_reason: r.fallback_reason,
    advisory_only: true, certificate_verified: false };
}
