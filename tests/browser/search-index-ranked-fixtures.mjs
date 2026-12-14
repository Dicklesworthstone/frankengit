// Native-shaped transport double; this is not a Rust index or authority store.
// The scalar reference computes ANY matches and frequencies before selecting k.
import { fixture, hex, words } from './search-index-fixtures.mjs';
export { crypto, token, href, hex, json } from './search-index-fixtures.mjs';
const profile = 'source-lexical-coverage-rarity-v1';
const unicodeProfile = 'unicode-word-postings-v1';
const lower = text => Array.from(text, scalar => scalar.toLowerCase()).join('');
function tokens(bytes, unicode) {
  if (!unicode) return new Map([...words(bytes)].map(([term, offset]) => [term, { offset, length: term.length / 2 }]));
  // Keep a byte map while decoding: a malformed source byte is one delimiter,
  // not the three UTF-8 bytes of its presentation replacement character.
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const positions = [], found = new Map();
  let text = '';
  for (let at = 0; at < bytes.length;) {
    const lead = bytes[at];
    let width = lead < 0x80 ? 1 : lead >= 0xc2 && lead < 0xe0 ? 2 : lead >= 0xe0 && lead < 0xf0 ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 1;
    let scalar;
    try { scalar = decoder.decode(bytes.subarray(at, at + width)); }
    catch { scalar = '\ufffd'; width = 1; }
    for (let i = 0; i < scalar.length; i++) positions.push(at);
    text += scalar; at += width;
  }
  positions.push(bytes.length);
  for (const match of text.matchAll(/[\p{L}\p{N}\p{M}_]+/gu)) {
    const term = hex(lower(match[0]));
    if (!found.has(term)) found.set(term, { offset: positions[match.index], length: positions[match.index + match[0].length] - positions[match.index] });
  }
  return found;
}
export const documents = () => [
  { path: Buffer.from('src/a-common.txt'), bytes: Buffer.from('alpha') },
  { path: Buffer.from('src/b-common.txt'), bytes: Buffer.from('alpha alpha') },
  { path: Buffer.from('src/c-empty.txt'), bytes: Buffer.from('neither') },
  { path: Buffer.from('src/m-rare.txt'), bytes: Buffer.from('beta') },
  { path: Buffer.from('src/z-best.txt'), bytes: Buffer.from('alpha beta') },
];
export function rankedFixture(algorithm = 'sha1', docs = documents()) {
  const f = fixture(algorithm, docs);
  f.mutate = null;
  f.config.query = async (reply, call) => {
    const p = call.params, ranked = p.get('ranked') === 'true', current = p.get('source_mode') === 'revalidated';
    if (ranked) {
      const unicode = p.get('token_profile') === unicodeProfile;
      const terms = [...new Set(p.getAll('term_hex').map(term =>
        hex(lower(Buffer.from(term, 'hex').toString(unicode ? 'utf8' : 'ascii')))))].sort();
      const prefixes = p.getAll('path_prefix_hex'), channel = p.get('channel');
      const corpus = f.docs.filter(d => !prefixes.length || prefixes.some(prefix => hex(d.path) === prefix || hex(d.path).startsWith(prefix + '2f')));
      const postings = corpus.map(d => tokens(channel === 'path' ? d.path : d.bytes, unicode));
      const frequencies = terms.map(term => postings.filter(posting => posting.has(term)).length);
      const candidates = corpus.flatMap((d, i) => {
        const spans = terms.flatMap((term, query_index) => {
          const span = postings[i].get(term);
          return span ? [{ query_index, byte_offset: span.offset, byte_length: span.length }] : [];
        });
        if (!spans.length) return [];
        const rarity = spans.reduce((sum, span) => sum + BigInt(corpus.length + 1) * 65536n / BigInt(frequencies[span.query_index] + 1), 0n);
        return [{ document_id: String(d.documentId), path_hex: hex(d.path), blob: d.blob, content_bytes: d.bytes.length,
          matched_terms: spans.length, rarity_q16: String(rarity), spans }];
      });
      candidates.sort((a, b) => b.matched_terms - a.matched_terms ||
        (BigInt(a.rarity_q16) < BigInt(b.rarity_q16) ? 1 : BigInt(a.rarity_q16) > BigInt(b.rarity_q16) ? -1 : 0) ||
        (a.path_hex < b.path_hex ? -1 : a.path_hex > b.path_hex ? 1 : 0));
      const hits = candidates.slice(0, Number(p.get('limit')));
      Object.assign(reply, { type: 'source_search_index_ranked', profile, terms_hex: terms, hits,
        query_mode: 'any', candidate_scan_complete: true, ranking_order: ['matched_terms_desc', 'rarity_q16_desc', 'raw_path_asc'],
        rarity_scale: 65536, scoped_documents: corpus.length, matched_documents: candidates.length,
        term_document_frequencies: frequencies, returned_hits: hits.length, complete: hits.length === candidates.length,
        after: null, next_after: null });
      if (unicode) Object.assign(reply, { schema_version: 3, token_profile: unicodeProfile });
    }
    if (current) {
      if (!ranked) Object.assign(reply, { type: 'source_search_index_current', profile: 'source-lexical-revalidated-v1' });
      const names = ['tenant_id', 'repository_id', 'repository_incarnation', 'object_format', 'ref_hex', 'source_head',
        'snapshot_token', 'source_rcr', 'source_commit', 'root_tree'];
      const source = Object.fromEntries(names.map(name => [name, reply[name]]));
      source.forge_position_root = 'alg:2:' + 'd'.repeat(64);
      Object.assign(reply, { source_mode: 'revalidated', distinct_provenance: false,
        current_source: source, indexed_source: { ...source },
        index_number: String(reply.index_number), selected_index_number: String(reply.selected_index_number) });
      reply.hits.forEach(hit => hit.document_id = String(hit.document_id));
      if (reply.after !== null) reply.after = String(reply.after);
      if (reply.next_after !== null) reply.next_after = String(reply.next_after);
    }
    await f.mutate?.(reply, call);
  };
  return f;
}

