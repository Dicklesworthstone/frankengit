// Independent BigInt arithmetic oracle over explicit native-schema peers.
// No production ranking helper is imported. These fixtures are not a Rust node.
import { createHash } from 'node:crypto';
import { report, defaults } from './source_context_fixtures.mjs';
import { nativeSymbols, assemble, hex } from './source_context_symbols_fixtures.mjs';
export const PROFILE = 'context-weighted-rrf-q16-v1';
// Independent fixture encoder for fgit-graph's compute_certificate_digest.
// Only seal valid examples, before applying individual response mutations.
export function packetDigest(p) {
  const uint = (value, width = 8) => Buffer.from(BigInt(value).toString(16).padStart(2 * width, '0'), 'hex');
  const field = (bytes, width = 4) => Buffer.concat([uint(bytes.length, width), bytes]);
  const wide = n => field(uint(n, 16));
  const path = hex => field(Buffer.from(hex, 'hex'));
  const payload = Buffer.concat([field(Buffer.from(p.mode)), uint(p.candidate_count), uint(p.token_budget),
    uint(p.total_tokens), wide(p.achieved_ppm), wide(p.upper_bound_ppm), uint(p.submodularity_violations),
    uint(p.selected_paths_hex.length, 4), ...p.selected_paths_hex.map(path), uint(p.trace.length, 4),
    ...p.trace.flatMap(t => [uint(t.step), path(t.path_hex), uint(t.token_cost), wide(t.marginal_gain_ppm),
      wide(t.gain_per_token_ppm), wide(t.cumulative_value_ppm)])]);
  const body = Buffer.concat([field(Buffer.from('celf-context-packet-v1')), field(payload)]);
  return createHash('sha256').update(field(Buffer.from('frankengit/merkle-leaf/v1'), 1))
    .update(field(Buffer.from('search-refinement'), 1)).update(uint(1, 2)).update(uint(0, 2))
    .update(field(body, 8)).digest('hex');
}
export const CODE = Buffer.from('pub fn Recover() {}\npub fn RecoverAgain() {}\n');
export const CORPUS = [
  { path: Buffer.from('a/note.txt'), bytes: Buffer.from('Recover is mentioned here.\n') },
  { path: Buffer.from('z/Recover.rs'), bytes: CODE },
];
export const DECLARATIONS = [
  { path: CORPUS[1].path, name: 'Recover', at: 7 },
  { path: CORPUS[1].path, name: 'RecoverAgain', at: CODE.indexOf('RecoverAgain') },
];
export function oracle(retrieval) {
  const entries = { content: retrieval.content.hits, path: retrieval.path.hits,
    symbol: retrieval.symbols.state === 'available' ? retrieval.symbols.result.matches : [] };
  const positions = Object.fromEntries(Object.entries(entries).map(([c, hits]) => [c, [...new Set(hits.map(h => h.path_hex))].sort()]));
  const identities = new Map(Object.values(entries).flat().map(h => [h.path_hex, h.blob]));
  return [...identities].map(([path_hex, blob]) => {
    const contributions = Object.keys(entries).filter(c => positions[c].includes(path_hex)).map(channel => {
      const document_rank = positions[channel].indexOf(path_hex) + 1, weight = channel === 'symbol' ? 2 : 1;
      return { channel, document_rank, weight, score_q16: Number(BigInt(weight) * 65536n / (60n + BigInt(document_rank))) };
    });
    return { path_hex, blob, score_q16: contributions.reduce((n, c) => n + c.score_q16, 0), contributions };
  }).sort((a, b) => a.score_q16 !== b.score_q16 ? b.score_q16 - a.score_q16 : Buffer.compare(Buffer.from(a.path_hex, 'hex'), Buffer.from(b.path_hex, 'hex')));
}
export function rank(response, q, files) {
  const limits = { ...defaults, ...q.limits };
  const selected = oracle(response.retrieval).slice(0, limits.context_max_files).map((r, i) => ({ position: i + 1, ...r }));
  assemble(response, q, files, selected.map(s => s.path_hex));
  response.selection = PROFILE;
  response.ranking = { profile: PROFILE, rank_constant: 60, score_scale: 65536,
    input_order: 'raw-path-distinct-documents', tie_break: 'raw-path-ascending',
    ranked_over: 'returned-channel-hits', semantic_relevance: false, selected };
  return response;
}
export function nativeRanked(q, files = CORPUS, declarations = DECLARATIONS, unavailable = null) {
  const base = q.symbols ? nativeSymbols(q, files, declarations, unavailable) : report(q, files);
  return rank(base, q, files);
}
export { hex };
