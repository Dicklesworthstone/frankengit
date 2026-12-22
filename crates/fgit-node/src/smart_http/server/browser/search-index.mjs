// Persisted lexical results. The browser never builds or refreshes the index.
// Generation tokens are opaque native claims, not authenticated roots here.
import { copy, fail, form, hex, integer, keys, oid, record, snapshot, unhex, utf8 } from './pulls-core.mjs';
import { coordinates, fields, FILE_LIMIT, pathHex, same, sourcePin } from './search-data.mjs';
import { compareCounters, currentSources, sourceMode, symbolSources, wireCounter, CURRENT_INDEX_SOURCE, initialSources } from './search-current.mjs';
import { ASCII_WORDS, MAX_SOURCE_WORD_BYTES, UNICODE_WORDS, checkSymbolBytes, hasEarlierWord, normalizedWord, verifyFileWordSpans, verifyWordSpans, verifyRankedFileWordSpans, verifyRankedWordSpans } from './search-context-verify.mjs';
export { verifyWordSpans };
export const INDEX_WORK = 16 * 1024 * 1024, INDEX_PAYLOAD = 32 * 1024 * 1024;
export const INDEX_SOURCE_BYTES = 256 * 1024 * 1024;
export const SYMBOL_INDEX_PAYLOAD = 64 * 1024 * 1024;
// Persistent corpus limits are independent of a single declaration table and
// of the unchanged query work/output budgets (source_symbols::index in Rust).
const SYMBOL_INDEX_DECLARATIONS = 131_072, SYMBOL_TABLE_DECLARATIONS = 20_000;
export const INDEX_PAGE = 100;
export const RANKED_INDEX_PROFILE = 'source-lexical-coverage-rarity-v1';
const RANKING_ORDER = ['matched_terms_desc', 'rarity_q16_desc', 'raw_path_asc'];
const word = b => (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b === 95;
const fold = b => b >= 65 && b <= 90 ? b + 32 : b;

function lexicalTerms(input) {
  const profile = input.tokenProfile;
  if (Object.hasOwn(input, 'tokenProfile') && ![ASCII_WORDS, UNICODE_WORDS].includes(profile)) fail('Unsupported lexical profile.');
  if (!Array.isArray(input.termsHex) || !input.termsHex.length || input.termsHex.length > 32) fail('Supply 1–32 whole words.');
  // The wire caps the original spelling at 128 bytes. Send the least raw
  // spelling of each normalized token even when lowercase expands past 128.
  const original = new Map();
  for (const value of input.termsHex) {
    const raw = unhex(value, 128);
    let key;
    if (profile === UNICODE_WORDS) {
      key = hex(utf8.encode(normalizedWord(raw)));
      if (key.length > 384 * 2) fail('Normalized word exceeds the index limit.');
    } else {
      if (!raw.length || !raw.every(word)) fail('Indexed terms are whole ASCII alphanumeric/underscore words, not patterns.');
      key = hex(Uint8Array.from(raw, fold));
    }
    if (!original.has(key) || value < original.get(key)) original.set(key, value);
  }
  const termsHex = [...original.keys()].sort();
  return { termsHex, ...(profile ? { tokenProfile: profile } : {}),
    ...(profile === UNICODE_WORDS ? { inputTermsHex: termsHex.map(key => original.get(key)) } : {}) };
}
function lexicalFields(q) {
  return { term_hex: q.inputTermsHex ?? q.termsHex, ...(q.tokenProfile ? { token_profile: q.tokenProfile } : {}) };
}
function requireProfile(reply, q) {
  const unicode = q.tokenProfile === UNICODE_WORDS;
  if (unicode ? reply.token_profile !== UNICODE_WORDS : Object.hasOwn(reply, 'token_profile')) fail('Lexical token profile changed.');
  return unicode;
}
function checkContinuation(previous, q) {
  if (sourceMode(previous.query.sourceMode) !== sourceMode(q.sourceMode)) fail('Indexed continuation changed source mode.');
  if (previous.query.tokenProfile !== q.tokenProfile) fail('Indexed continuation changed token profile.');
}

export function indexQuery(input) {
  keys(input, ['mode', 'sourceMode', 'ranked', 'channel', 'tokenProfile', 'termsHex', 'prefixesHex', 'maxMatches', 'maxWork', 'maxPayloadBytes', 'maxFileBytes']);
  const mode = sourceMode(input.sourceMode);
  if (Object.hasOwn(input, 'ranked') && typeof input.ranked !== 'boolean') fail('Ranked search requires a boolean selector.');
  if (input.ranked && mode !== 'revalidated') fail('Ranked search requires Current Git source.');
  if (input.mode !== 'indexed' || !['content', 'path'].includes(input.channel)) fail('Select an indexed content or path channel.');
  const terms = lexicalTerms(input);
  const prefixes = input.prefixesHex ?? [];
  if (!Array.isArray(prefixes) || prefixes.length > 128) fail('Too many index path prefixes.');
  let size = 0;
  for (const prefix of prefixes) {
    pathHex(prefix); const bytes = unhex(prefix, 4096);
    if (bytes.filter(b => b === 47).length >= 64 || (size += bytes.length) > 32 * 1024) fail('Indexed path scope exceeds its bounds.');
  }
  return { mode: 'indexed', ...(mode === 'revalidated' ? { sourceMode: mode } : {}), ...(input.ranked ? { ranked: true } : {}), channel: input.channel, ...terms, prefixesHex: [...new Set(prefixes)].sort(),
    maxMatches: integer(input.maxMatches ?? INDEX_PAGE, 'indexed page limit', 1, INDEX_PAGE),
    maxWork: integer(input.maxWork ?? INDEX_WORK, 'index work', 1, INDEX_WORK),
    maxPayloadBytes: integer(input.maxPayloadBytes ?? INDEX_PAYLOAD, 'index payload bytes', 1, INDEX_PAYLOAD),
    maxFileBytes: integer(input.maxFileBytes ?? FILE_LIMIT, 'file byte limit', 1, FILE_LIMIT) };
}
function activation(token, number, mode) {
  snapshot(token);
  if (!/:[0-9a-f]{64}$/.test(token) || /^0+$/.test(token.split(':')[2])) fail('Invalid index identity.');
  return { token, number: mode === 'revalidated' ? wireCounter(number, mode) : integer(number, 'index generation number', 1) };
}
function atLeast(observed, floor) {
  if (!floor) return;
  const order = compareCounters(observed.number, floor.number);
  if (order < 0 || (order === 0 && observed.token !== floor.token)) fail('Index checkpoint regressed or changed identity.');
}
export function indexCommand(selected, pin, q, previous = null, minimum = null) {
  if (q.ranked && previous) fail('Ranked search has no document-ID continuation.');
  const values = { ...fields(selected, pin), channel: q.channel, ...lexicalFields(q),
    path_prefix_hex: q.prefixesHex, limit: q.maxMatches, max_work: q.maxWork, max_payload_bytes: q.maxPayloadBytes };
  values.source_mode = sourceMode(q.sourceMode);
  if (q.ranked) values.ranked = true;
  if (previous) {
    checkContinuation(previous, q);
    if (!pin || previous.nextAfter === null) fail('No pinned indexed continuation remains.');
    Object.assign(values, { index_token: previous.index.token, index_number: previous.index.number, after: previous.nextAfter });
  }
  if (minimum) Object.assign(values, { minimum_index_token: minimum.token, minimum_index_number: minimum.number });
  return form(values);
}
function rankingMetadata(reply, q, stats) {
  if (reply.query_mode !== 'any' || reply.candidate_scan_complete !== true ||
      reply.rarity_scale !== 65536 || !Array.isArray(reply.ranking_order) || !same(reply.ranking_order, RANKING_ORDER) || reply.next_after !== null) fail('Invalid ranked search profile.');
  const scopedDocuments = integer(reply.scoped_documents, 'scoped indexed documents', 0, stats.documents);
  const matchedDocuments = integer(reply.matched_documents, 'ranked matching documents', 0, scopedDocuments);
  if (!Array.isArray(reply.term_document_frequencies) || reply.term_document_frequencies.length !== q.termsHex.length) fail('Invalid ranked term frequencies.');
  const frequencies = reply.term_document_frequencies.map(value => integer(value, 'term document frequency', 0, matchedDocuments));
  if ((!q.prefixesHex.length && scopedDocuments !== stats.documents) ||
      frequencies.reduce((sum, value) => sum + value, 0) < matchedDocuments ||
      reply.hits.length !== Math.min(q.maxMatches, matchedDocuments) || reply.complete !== (reply.hits.length === matchedDocuments)) fail('Ranked corpus or completion counters disagree.');
  return { profile: RANKED_INDEX_PROFILE, scopedDocuments, matchedDocuments, frequencies };
}
export function indexReply(reply, selected, q, scope = null, pin = null, previous = null, minimum = null, authorization = null) {
  record(reply);
  const unicode = requireProfile(reply, q), version = unicode ? 3 : 1;
  const partial = reply.schema_version === version + 1;
  if (partial && reply.index_profile !== (unicode ? 'unicode-word-postings-omissions-v1' : 'ascii-word-postings-omissions-v1')) fail('Unsupported indexed coverage profile.');
  const source = coordinates(reply, selected, scope, pin, partial ? version + 1 : version);
  const mode = sourceMode(q.sourceMode), revalidated = mode === 'revalidated', ranked = q.ranked === true;
  if (ranked && (!revalidated || previous)) fail('Ranked search requires a fresh current-source query.');
  if (previous) checkContinuation(previous, q);
  const sources = revalidated ? currentSources(reply, source, previous) : null;
  if (reply.type !== (ranked ? 'source_search_index_ranked' : revalidated ? 'source_search_index_current' : 'source_search_index') ||
      reply.profile !== (ranked ? RANKED_INDEX_PROFILE : revalidated ? 'source-lexical-revalidated-v1' : q.tokenProfile ?? ASCII_WORDS) || reply.channel !== q.channel ||
      !Array.isArray(reply.terms_hex) || !same(reply.terms_hex, q.termsHex) ||
      !Array.isArray(reply.path_prefix_hex) || !same(reply.path_prefix_hex, q.prefixesHex) ||
      reply.after !== (previous?.nextAfter ?? null) || reply.limit !== q.maxMatches ||
      !Array.isArray(reply.hits) || reply.hits.length > q.maxMatches || reply.returned_hits !== reply.hits.length ||
      typeof reply.complete !== 'boolean') fail('Invalid indexed result or normalized query echo.');
  if (reply.next_after !== null) wireCounter(reply.next_after, mode);
  const index = activation(reply.index_token, reply.index_number, mode), selectedIndex = activation(reply.selected_index_token, reply.selected_index_number, mode);
  atLeast(selectedIndex, index); atLeast(selectedIndex, minimum);
  if (previous && (index.token !== previous.index.token || index.number !== previous.index.number)) fail('Indexed continuation switched generations.');
  const stats = { documents: integer(reply.indexed_documents, 'indexed documents', 0, 20_000),
    sourceBytes: integer(reply.indexed_source_bytes, 'indexed source bytes', 0, INDEX_SOURCE_BYTES),
    nonRegular: integer(reply.non_regular_entries, 'excluded entries', 0, 50_000),
    segments: integer(reply.segments_read, 'read segments', 0, 20_000),
    payloadBytes: integer(reply.payload_bytes_read, 'index payload bytes', 0, q.maxPayloadBytes),
    generationBytes: integer(reply.generation_bytes_read, 'generation bytes'),
    work: integer(reply.work_units, 'index work', 0, q.maxWork) };
  if (stats.documents < reply.hits.length || (!stats.documents && (stats.sourceBytes || stats.segments)) ||
      (reply.hits.length && (!stats.segments || !stats.payloadBytes)) ||
      (previous && ['documents', 'sourceBytes', 'nonRegular'].some(k => stats[k] !== previous.stats[k]))) fail('Indexed corpus or work counters changed.');
  const ranking = ranked ? rankingMetadata(reply, q, stats) : null;
  const ids = new Set(), paths = new Set(), hitFrequencies = q.termsHex.map(() => 0);
  let lastScore = null, lastId = previous?.nextAfter ?? 0, lastPath = previous?.hits.at(-1)?.pathHex ?? '', retained = ranked ? 256 + q.termsHex.length * 8 : 0;
  const hits = reply.hits.map(raw => {
    record(raw); pathHex(raw.path_hex);
    const id = revalidated ? wireCounter(raw.document_id, mode) : integer(raw.document_id, 'absolute document ID', 1);
    const path = unhex(raw.path_hex, 4096);
    if ((!ranked && (compareCounters(id, lastId) <= 0 || raw.path_hex <= lastPath)) ||
        ids.has(String(id)) || paths.has(raw.path_hex) || path.filter(b => b === 47).length >= 64 ||
        (q.prefixesHex.length && !q.prefixesHex.some(p => raw.path_hex === p || raw.path_hex.startsWith(`${p}2f`)))) fail('Indexed path order, cursor or scope changed.');
    ids.add(String(id)); paths.add(raw.path_hex);
    const contentBytes = integer(raw.content_bytes, 'indexed file bytes', 0, FILE_LIMIT), blob = oid(raw.blob, selected.format);
    const matchedTerms = ranked ? integer(raw.matched_terms, 'matched query terms', 1, q.termsHex.length) : q.termsHex.length;
    if (contentBytes > stats.sourceBytes || !Array.isArray(raw.spans) || raw.spans.length !== matchedTerms) fail('Incomplete indexed document.');
    const bound = q.channel === 'content' ? contentBytes : path.length;
    let lastQueryIndex = -1;
    const spans = raw.spans.map((s, i) => {
      record(s); const offset = integer(s.byte_offset, 'term offset', 0, bound), length = integer(s.byte_length, 'term length', 1, unicode ? MAX_SOURCE_WORD_BYTES : 128);
      const queryIndex = ranked ? integer(s.query_index, 'ranked query index', 0, q.termsHex.length - 1) : i;
      if (s.query_index !== queryIndex || queryIndex <= lastQueryIndex || (!unicode && length !== q.termsHex[queryIndex].length / 2) || offset + length > bound) fail('Indexed word span changed.');
      lastQueryIndex = queryIndex; hitFrequencies[queryIndex]++;
      return { queryIndex, offset, length };
    });
    let score = null;
    if (ranked) {
      const rarity = wireCounter(raw.rarity_q16, 'revalidated');
      const expected = spans.reduce((sum, span) => sum + BigInt(ranking.scopedDocuments + 1) * 65536n / BigInt(ranking.frequencies[span.queryIndex] + 1), 0n);
      if (spans.some(span => ranking.frequencies[span.queryIndex] === 0) || BigInt(rarity) !== expected ||
          (lastScore && (matchedTerms > lastScore.matchedTerms || (matchedTerms === lastScore.matchedTerms &&
            (BigInt(rarity) > BigInt(lastScore.rarityQ16) || (rarity === lastScore.rarityQ16 && raw.path_hex <= lastPath)))))) fail('Ranked score or ordering changed.');
      score = { matchedTerms, rarityQ16: rarity }; lastScore = score;
    }
    lastId = id; lastPath = raw.path_hex;
    retained += path.length + spans.length * 24 + 64 + (ranked ? 32 : 0);
    if (retained > 2 * 1024 * 1024) fail('Indexed result byte budget exceeded.');
    if (q.channel === 'path') (ranked ? verifyRankedWordSpans : verifyWordSpans)(path, q, spans);
    return { documentId: id, pathHex: raw.path_hex, blob, contentBytes, spans, ...(score ?? {}),
      ...rowAuthorization(raw, authorization, q.channel === 'path' ? 'raw-path-bytes' : 'source-blob-bytes') };
  });
  if (ranked ? ranking.frequencies.some((frequency, i) => reply.complete ? frequency !== hitFrequencies[i] : frequency < hitFrequencies[i]) :
      (previous && !hits.length) || (reply.complete ? reply.next_after !== null : (!hits.length || hits.length !== q.maxMatches || reply.next_after !== lastId))) fail('Invalid indexed completion or continuation.');
  const seen = (previous?.seen ?? 0) + hits.length;
  const seenSourceBytes = hits.reduce((total, hit) => total + hit.contentBytes, previous?.seenSourceBytes ?? 0);
  if (seenSourceBytes > stats.sourceBytes || seen > stats.documents || (!reply.complete && seen >= stats.documents)) fail('Indexed page exceeds the corpus.');
  const omissions = lexicalOmissions(reply, selected.format, partial, stats, new Set(hits.map(hit => hit.pathHex)), retained);
  if (previous && (previous.coverageComplete !== !partial || !sameOmissions(previous.omissions, omissions))) {
    fail('Indexed continuation changed source coverage.');
  }
  return { ...source, ...(sources ? { sources } : {}), ...(ranking ? { ranking } : {}), query: copy(q), index, selectedIndex, stats, hits,
    complete: reply.complete, coverageComplete: !partial, omissions, nextAfter: reply.next_after, seen, seenSourceBytes };
}

function sameOmissions(left, right) {
  return left.length === right.length && left.every((entry, i) =>
    ['pathHex', 'blob', 'sourceBytes', 'reason', 'offset', 'limit'].every(field => entry[field] === right[i][field]));
}
function lexicalOmissions(reply, format, partial, stats, matchedPaths, retained) {
  const fields = ['index_profile', 'coverage_complete', 'coverage_scope', 'omitted_files', 'omitted_source_bytes', 'omissions'];
  if (!partial) {
    if (fields.some(field => Object.hasOwn(reply, field))) fail('A complete indexed result cannot carry omission metadata.');
    return [];
  }
  if (reply.coverage_complete !== false || Object.hasOwn(reply, 'coverage_scope') ||
      !Array.isArray(reply.omissions) || !reply.omissions.length || reply.omissions.length > 20_000 ||
      reply.omitted_files !== reply.omissions.length || stats.documents + reply.omissions.length > 20_000) {
    fail('Invalid indexed coverage inventory.');
  }
  let previous = '', bytes = 0;
  const omissions = reply.omissions.map(raw => {
    keys(raw, ['path_hex', 'blob', 'source_bytes', 'reason', 'limit']);
    pathHex(raw.path_hex);
    const path = unhex(raw.path_hex, 4096), blob = oid(raw.blob, format);
    const sourceBytes = integer(raw.source_bytes, 'omitted source bytes', 1, INDEX_SOURCE_BYTES);
    const limit = integer(raw.limit, 'omitted file limit', 1, FILE_LIMIT);
    if (path.filter(byte => byte === 47).length >= 64 || raw.path_hex <= previous ||
        matchedPaths.has(raw.path_hex) || /^0+$/.test(blob) || !lexicalOmissionDiagnostic(raw.reason, sourceBytes, limit)) {
      fail('Invalid omitted indexed path, identity or file-size diagnostic.');
    }
    bytes += sourceBytes; retained += path.length + 96;
    if (bytes + stats.sourceBytes > INDEX_SOURCE_BYTES || retained > 2 * 1024 * 1024) fail('Indexed omission metadata exceeds its corpus or result budget.');
    previous = raw.path_hex;
    return { pathHex: raw.path_hex, blob, sourceBytes, reason: raw.reason, offset: null, limit };
  });
  if (reply.omitted_source_bytes !== bytes) fail('Omitted indexed source-byte accounting changed.');
  return omissions;
}
// A file over the selected per-file bound, or one admitted file that alone
// exceeds a fixed index-segment bound: 32,768 distinct terms or 1 MiB encoded
// (docs/NATIVE_SOURCE_INDEX.md). Each reason binds exactly one limit.
const LEXICAL_SEGMENT_LIMITS = new Map([['segment_terms', 32_768], ['segment_bytes', 1024 * 1024]]);
function lexicalOmissionDiagnostic(reason, sourceBytes, limit) {
  if (reason === 'file_bytes') return sourceBytes > limit;
  return LEXICAL_SEGMENT_LIMITS.get(reason) === limit && sourceBytes <= FILE_LIMIT;
}
export async function verifyIndexedFile(bytes, hit, q, algorithm, crypto, checkpoint) {
  checkpoint();
  if (bytes.length !== hit.contentBytes) fail('Indexed file length changed.');
  const prefix = utf8.encode(`blob ${bytes.length}\0`), framed = new Uint8Array(prefix.length + bytes.length);
  framed.set(prefix); framed.set(bytes, prefix.length);
  const actual = hex(new Uint8Array(await crypto.subtle.digest(algorithm === 'sha1' ? 'SHA-1' : 'SHA-256', framed)));
  checkpoint(); if (actual !== hit.blob) fail('Indexed file native blob identity mismatch.');
  // Reproduce content witnesses on the owned snapshot passed to WebCrypto.
  const verified = { blobVerified: true, wordSpansVerified: true, coverageVerified: false, channel: q.channel };
  if (q.channel === 'content') {
    verified.contentPositions = await (q.ranked ? verifyRankedFileWordSpans : verifyFileWordSpans)(framed.subarray(prefix.length), q, hit.spans, checkpoint);
  } else {
    (q.ranked ? verifyRankedWordSpans : verifyWordSpans)(unhex(hit.pathHex, 4096), q, hit.spans, checkpoint);
  }
  return verified;
}

// Persisted Rust declaration tables remain a distinct native profile. In
// particular, neither lexical case folding nor lexical generation checkpoints
// apply to these case-sensitive names. No query falls back to a source scan.
export const SYMBOL_KINDS = Object.freeze(['enum', 'function', 'macro', 'module', 'struct', 'trait', 'type', 'union']);
function symbolName(value) {
  const bytes = unhex(value, 128);
  if (!bytes.length || !((bytes[0] >= 65 && bytes[0] <= 90) || (bytes[0] >= 97 && bytes[0] <= 122) || bytes[0] === 95) ||
      !bytes.every(word)) fail('Use a case-sensitive ASCII declaration name without the r# prefix.');
  return bytes;
}
export function symbolQuery(input) {
  keys(input, ['mode', 'sourceMode', 'nameHex', 'match', 'kinds', 'prefixesHex', 'maxMatches', 'maxBytes', 'maxFileBytes', 'maxWork']);
  const mode = sourceMode(input.sourceMode);
  if (input.mode !== 'symbols') fail('Select persisted Rust declarations.');
  symbolName(input.nameHex);
  const match = input.match ?? 'exact', kinds = input.kinds ?? [], prefixes = input.prefixesHex ?? [];
  if (!['exact', 'prefix'].includes(match) || !Array.isArray(kinds) || kinds.length > 8 ||
      kinds.some(kind => !SYMBOL_KINDS.includes(kind))) fail('Unsupported declaration match or kind.');
  if (!Array.isArray(prefixes) || prefixes.length > 128) fail('Too many declaration path prefixes.');
  let size = 0;
  for (const prefix of prefixes) {
    pathHex(prefix); const bytes = unhex(prefix, 4096);
    if (bytes.filter(b => b === 47).length >= 64 || (size += bytes.length) > 32 * 1024) fail('Declaration path scope exceeds its bounds.');
  }
  return { mode: 'symbols', ...(mode === 'revalidated' ? { sourceMode: mode } : {}), nameHex: input.nameHex, match, kinds: [...new Set(kinds)].sort(), prefixesHex: [...new Set(prefixes)].sort(),
    maxMatches: integer(input.maxMatches ?? INDEX_PAGE, 'declaration result limit', 1, INDEX_PAGE),
    maxBytes: integer(input.maxBytes ?? 64 * 1024 * 1024, 'referenced declaration source bytes', 1, 64 * 1024 * 1024),
    maxFileBytes: integer(input.maxFileBytes ?? FILE_LIMIT, 'declaration file bytes', 1, FILE_LIMIT),
    maxWork: integer(input.maxWork ?? INDEX_WORK, 'declaration query work', 1, INDEX_WORK) };
}
export function symbolCommand(selected, pin, q, minimum = null) {
  const values = { ...fields(selected, pin), name_hex: q.nameHex, match: q.match, kind: q.kinds,
    path_prefix_hex: q.prefixesHex, max_matches: q.maxMatches, max_bytes: q.maxBytes,
    max_file_bytes: q.maxFileBytes, max_work: q.maxWork };
  values.source_mode = sourceMode(q.sourceMode);
  if (minimum) Object.assign(values, { minimum_index_token: minimum.token, minimum_index_number: minimum.number });
  return form(values);
}
export function symbolReply(reply, selected, q, scope = null, pin = null, minimum = null, authorization = null) {
  if (sourceMode(q.sourceMode) !== 'revalidated') return exactSymbolReply(reply, selected, q, scope, pin, minimum, authorization);
  const sources = symbolSources(reply);
  // These source records inherit the validated wrapper's read-only schema, not
  // a fabricated current result. The nested receipt is validated unchanged.
  const frame = source => ({ ...source, schema_version: reply.schema_version,
    read_only: reply.read_only, transaction_created: reply.transaction_created, published: reply.published });
  const current = coordinates(frame(sources.current), selected, scope, pin);
  const original = coordinates(frame(sources.indexed), selected, current.scope);
  const result = exactSymbolReply(reply.result, selected, q, current.scope, original.pin, minimum, authorization);
  return { ...result, ...current, sources };
}
function exactSymbolReply(reply, selected, q, scope = null, pin = null, minimum = null, authorization = null) {
  record(reply);
  if (Object.hasOwn(reply, 'token_profile')) fail('A declaration result cannot select a lexical token profile.');
  const partial = reply.schema_version === 2;
  if (reply.schema_version !== (partial ? 2 : 1) ||
      reply.index_profile !== (partial ? 'rust-declaration-omissions-v1' : 'rust-declaration-tables-v1')) fail('Unsupported declaration coverage profile.');
  const source = coordinates(reply, selected, scope, pin, partial ? 2 : 1);
  if (reply.type !== 'source_search_symbols_index' || reply.profile !== 'rust-declaration-heads-v1' ||
      reply.authority_class !== 'deterministic-derived' ||
      reply.compiler_resolved !== false || reply.macro_expansion !== false || reply.cfg_evaluated !== false ||
      reply.source_blobs_read !== 0 || reply.source_bytes_read !== 0 ||
      reply.name_hex !== q.nameHex || reply.match !== q.match || reply.max_work !== q.maxWork || reply.max_matches !== q.maxMatches ||
      !Array.isArray(reply.kinds) || !same(reply.kinds, q.kinds) ||
      !Array.isArray(reply.path_prefix_hex) || !same(reply.path_prefix_hex, q.prefixesHex) ||
      !Array.isArray(reply.matches) || reply.matches.length > q.maxMatches || reply.returned_matches !== reply.matches.length ||
      !['complete', 'match_limit'].includes(reply.completion) || reply.complete !== (reply.completion === 'complete')) {
    fail('Invalid declaration profile, completion or query echo.');
  }
  // This native endpoint uses numeric JSON generations. Refuse unsafe numbers
  // rather than treating a rounded wire value as an exact checkpoint.
  const index = activation(reply.index_token, reply.index_number, 'exact');
  atLeast(index, minimum);
  const stats = { files: integer(reply.indexed_files, 'indexed Rust files', 0, 20_000),
    declarations: integer(reply.indexed_declarations, 'indexed declarations', 0, SYMBOL_INDEX_DECLARATIONS),
    sourceBytes: integer(reply.indexed_source_bytes, 'indexed Rust bytes', 0, INDEX_SOURCE_BYTES),
    unsupported: integer(reply.unsupported_language_files, 'unsupported language files', 0, 20_000),
    nonRegular: integer(reply.non_regular_entries, 'non-regular entries', 0, 50_000),
    tables: integer(reply.tables_read, 'declaration tables read', 0, 20_000),
    payloadBytes: integer(reply.payload_bytes_read, 'declaration payload bytes', 0, SYMBOL_INDEX_PAYLOAD),
    work: integer(reply.work_units, 'declaration work', 0, q.maxWork) };
  if (stats.files + stats.unsupported > 20_000 || stats.tables > stats.files || stats.declarations < reply.matches.length ||
      stats.declarations > stats.files * SYMBOL_TABLE_DECLARATIONS ||
      (!stats.files && (stats.declarations || stats.sourceBytes)) ||
      (reply.matches.length && (!stats.tables || !stats.payloadBytes)) ||
      (!reply.complete && (reply.matches.length !== q.maxMatches || reply.matches.length >= stats.declarations))) {
    fail('Inconsistent declaration corpus or truncation.');
  }
  let previous = null, retained = 0;
  const blobs = new Map();
  const hits = reply.matches.map(raw => {
    record(raw); const name = symbolName(raw.name_hex); pathHex(raw.path_hex);
    const path = unhex(raw.path_hex, 4096), blob = oid(raw.blob, selected.format);
    if (!raw.path_hex.endsWith('2e7273') || path.filter(b => b === 47).length >= 64 ||
        !SYMBOL_KINDS.includes(raw.kind) || (q.kinds.length && !q.kinds.includes(raw.kind)) ||
        (q.match === 'exact' ? raw.name_hex !== q.nameHex : !raw.name_hex.startsWith(q.nameHex)) ||
        (q.prefixesHex.length && !q.prefixesHex.some(p => raw.path_hex === p || raw.path_hex.startsWith(`${p}2f`))) ||
        typeof raw.raw_identifier !== 'boolean' || raw.match_truncated_in_excerpt !== false) fail('Declaration escaped its name, kind or path scope.');
    const offset = integer(raw.byte_offset, 'declaration offset', 0, q.maxFileBytes);
    const length = integer(raw.match_length, 'declaration length', 1, 128);
    const line = integer(raw.line, 'declaration line', 1, q.maxFileBytes + 1);
    const column = integer(raw.byte_column, 'declaration byte column', 1, offset + 1);
    const lineStart = offset - column + 1, excerptOffset = integer(raw.excerpt_offset, 'declaration excerpt offset', lineStart, offset);
    const excerpt = unhex(raw.excerpt_hex, 416), relative = offset - excerptOffset;
    if (length !== name.length || offset + length > q.maxFileBytes || offset + length > stats.sourceBytes ||
        line > lineStart + 1 || excerpt.includes(10) || excerptOffset + excerpt.length > q.maxFileBytes ||
        !same(excerpt.subarray(relative, relative + length), name) ||
        (raw.raw_identifier && (relative < 2 || excerpt[relative - 2] !== 114 || excerpt[relative - 1] !== 35)) ||
        (previous && (raw.path_hex < previous.pathHex || (raw.path_hex === previous.pathHex && offset <= previous.offset))) ||
        (blobs.has(raw.path_hex) && blobs.get(raw.path_hex) !== blob)) fail('Inconsistent declaration coordinates or native identity.');
    retained += path.length + name.length + excerpt.length + 96;
    if (retained > 2 * 1024 * 1024) fail('Declaration result byte budget exceeded.');
    blobs.set(raw.path_hex, blob);
    previous = { nameHex: raw.name_hex, kind: raw.kind, rawIdentifier: raw.raw_identifier,
      pathHex: raw.path_hex, blob, offset, length, line, column, excerptHex: raw.excerpt_hex, excerptOffset, truncated: false };
    return previous;
  });
  if (blobs.size > stats.tables) fail('Declaration matches exceed the tables read.');
  const omissions = symbolOmissions(reply, selected.format, partial, stats, blobs);
  for (let i = 0; i < hits.length; i++) Object.assign(hits[i], rowAuthorization(reply.matches[i], authorization, 'source-declaration-bytes'));
  const result = { ...source, query: copy(q), index, stats, hits, complete: reply.complete,
    coverageComplete: !partial, omissions };
  checkSymbolBytes(result);
  return result;
}

const omissionReasons = new Set(['file_bytes', 'invalid_utf8', 'unsupported_identifier', 'unterminated_comment',
  'unterminated_literal', 'unbalanced_delimiter', 'depth_limit', 'name_limit', 'table_bytes', 'declaration_limit']);
function symbolOmissions(reply, format, partial, stats, matchedBlobs) {
  const fields = ['coverage_complete', 'coverage_scope', 'omitted_files', 'omitted_source_bytes', 'omissions'];
  if (!partial) {
    if (fields.some(field => Object.hasOwn(reply, field))) fail('A v1 declaration result cannot carry omission metadata.');
    return [];
  }
  if (reply.coverage_complete !== false || reply.coverage_scope !== 'recorded-rust-files' ||
      !Array.isArray(reply.omissions) || !reply.omissions.length || reply.omissions.length > 20_000 ||
      reply.omitted_files !== reply.omissions.length || stats.files + stats.unsupported + reply.omissions.length > 20_000) {
    fail('Invalid declaration coverage inventory.');
  }
  let previous = '', bytes = 0, retained = 0;
  const omissions = reply.omissions.map(raw => {
    keys(raw, ['path_hex', 'blob', 'source_bytes', 'reason', 'byte_offset', 'limit']);
    pathHex(raw.path_hex);
    const path = unhex(raw.path_hex, 4096), blob = oid(raw.blob, format);
    const sourceBytes = integer(raw.source_bytes, 'omitted source bytes', 1, INDEX_SOURCE_BYTES);
    if (!raw.path_hex.endsWith('2e7273') || path.filter(byte => byte === 47).length >= 64 ||
        raw.path_hex <= previous || matchedBlobs.has(raw.path_hex) || !omissionReasons.has(raw.reason) || /^0+$/.test(blob)) {
      fail('Invalid omitted Rust path, identity or reason.');
    }
    let offset = null, limit = null;
    if (raw.reason === 'file_bytes') {
      limit = integer(raw.limit, 'omitted file limit', 1, FILE_LIMIT);
      if (raw.byte_offset !== null || sourceBytes <= limit) fail('Invalid file-size omission.');
    } else if (raw.reason === 'table_bytes') {
      if (raw.byte_offset !== null || raw.limit !== 1024 * 1024 || sourceBytes > FILE_LIMIT) fail('Invalid table-size omission.');
      limit = raw.limit;
    } else if (raw.reason === 'declaration_limit') {
      offset = integer(raw.byte_offset, 'omitted source offset', 0, sourceBytes);
      if (raw.limit !== 20_000 || sourceBytes > FILE_LIMIT) fail('Invalid declaration-limit omission.');
      limit = raw.limit;
    } else {
      offset = integer(raw.byte_offset, 'omitted source offset', 0, sourceBytes);
      if (raw.limit !== null || sourceBytes > FILE_LIMIT) fail('Invalid scanner omission.');
    }
    bytes += sourceBytes; retained += path.length + 96;
    if (bytes + stats.sourceBytes > INDEX_SOURCE_BYTES || retained > 2 * 1024 * 1024) fail('Omission metadata exceeds its corpus budget.');
    previous = raw.path_hex;
    return { pathHex: raw.path_hex, blob, sourceBytes, reason: raw.reason, offset, limit };
  });
  if (reply.omitted_source_bytes !== bytes) fail('Omitted source-byte accounting changed.');
  return omissions;
}

// One native Initial invocation owns the source and generation join. Never
// approximate it with parallel single-channel HTTP requests in the browser.
export function initialQuery(input) {
  keys(input, ['mode', 'indexSource', 'tokenProfile', 'termsHex', 'prefixesHex', 'symbol', 'maxMatches', 'maxWork', 'maxPayloadBytes', 'maxResultBytes', 'maxFileBytes']);
  if (Object.hasOwn(input, 'indexSource') && input.indexSource !== CURRENT_INDEX_SOURCE) fail('Unsupported combined index source.');
  if (input.mode !== 'initial') fail('Select combined indexed search.');
  const lexical = indexQuery({ mode: 'indexed', channel: 'content', termsHex: input.termsHex,
    ...(Object.hasOwn(input, 'tokenProfile') ? { tokenProfile: input.tokenProfile } : {}),
    prefixesHex: input.prefixesHex, maxMatches: input.maxMatches, maxWork: input.maxWork,
    maxPayloadBytes: input.maxPayloadBytes, maxFileBytes: input.maxFileBytes });
  let symbol = null;
  if (input.symbol !== undefined && input.symbol !== null) {
    keys(input.symbol, ['nameHex', 'match', 'kinds', 'policy']);
    const query = symbolQuery({ mode: 'symbols', nameHex: input.symbol.nameHex,
      match: input.symbol.match, kinds: input.symbol.kinds, prefixesHex: lexical.prefixesHex });
    const policy = input.symbol.policy === undefined ? 'optional' : input.symbol.policy;
    if (!['optional', 'required'].includes(policy)) fail('Select optional or required declarations.');
    symbol = { nameHex: query.nameHex, match: query.match, kinds: query.kinds, policy };
  }
  const channels = symbol ? 3 : 2;
  if (lexical.maxWork < channels || lexical.maxPayloadBytes < channels) fail('Each combined channel needs a nonzero work and payload share.');
  return { mode: 'initial', termsHex: lexical.termsHex, prefixesHex: lexical.prefixesHex, symbol,
    ...(input.indexSource ? { indexSource: input.indexSource } : {}),
    ...(lexical.tokenProfile ? { tokenProfile: lexical.tokenProfile } : {}),
    ...(lexical.inputTermsHex ? { inputTermsHex: lexical.inputTermsHex } : {}),
    maxMatches: lexical.maxMatches, maxWork: lexical.maxWork, maxPayloadBytes: lexical.maxPayloadBytes,
    maxResultBytes: integer(input.maxResultBytes ?? 2 * 1024 * 1024, 'combined result bytes', 1, 2 * 1024 * 1024),
    maxFileBytes: lexical.maxFileBytes };
}
export function initialCommand(selected, pin, q, minimum = {}) {
  const values = { ...fields(selected, pin), ...lexicalFields(q), path_prefix_hex: q.prefixesHex,
    ...(q.indexSource ? { index_source: q.indexSource } : {}),
    max_results_per_channel: q.maxMatches, max_work: q.maxWork,
    max_payload_bytes: q.maxPayloadBytes, max_result_bytes: q.maxResultBytes };
  if (q.symbol) Object.assign(values, { symbol_name_hex: q.symbol.nameHex, symbol_match: q.symbol.match,
    symbol_kind: q.symbol.kinds, symbol_policy: q.symbol.policy });
  for (const [name, floor] of [['lexical', minimum.lexical], ['symbol', q.symbol ? minimum.symbols : null]]) {
    if (!floor) continue;
    activation(floor.token, floor.number, typeof floor.number === 'string' ? 'revalidated' : 'exact');
    values[`minimum_${name}_token`] = floor.token; values[`minimum_${name}_number`] = floor.number;
  }
  // An unrequested symbol floor is retained by the controller, never sent as
  // an inapplicable option or erased to make a later optional read succeed.
  return form(values);
}
function initialQueries(q) {
  const count = q.symbol ? 3 : 2;
  const share = (total, ordinal) => Math.floor(total / count) + Number(ordinal < total % count);
  const lexical = channel => indexQuery({ mode: 'indexed', channel, termsHex: q.inputTermsHex ?? q.termsHex,
    ...(q.tokenProfile ? { tokenProfile: q.tokenProfile } : {}),
    prefixesHex: q.prefixesHex, maxMatches: q.maxMatches, maxWork: share(q.maxWork, channel === 'content' ? 0 : 1),
    maxPayloadBytes: share(q.maxPayloadBytes, channel === 'content' ? 0 : 1), maxFileBytes: q.maxFileBytes });
  return { content: lexical('content'), path: lexical('path'),
    symbols: q.symbol ? symbolQuery({ mode: 'symbols', nameHex: q.symbol.nameHex, match: q.symbol.match,
      kinds: q.symbol.kinds, prefixesHex: q.prefixesHex, maxMatches: q.maxMatches, maxWork: INDEX_WORK }) : null,
    symbolWork: q.symbol ? share(q.maxWork, 2) : 0,
    symbolPayload: q.symbol ? share(q.maxPayloadBytes, 2) : 0 };
}
function vectorEntry(value) {
  keys(value, ['index_token', 'index_number']);
  return activation(value.index_token, value.index_number, 'exact');
}
const sameActivation = (a, b) => a.token === b.token && a.number === b.number;
// Native response commitments are not browser cryptographic proofs, credential
// authentication, delegation, or permission. Missing profile is legacy/no-label.
const READ_LABEL_PROFILE = 'source-read-result-labels-v1';
function digestLabel(value) {
  if (typeof value !== 'string' || value.length !== 64 || !/^[0-9a-f]{64}$/.test(value)) fail('Invalid source-read result label.');
  return value;
}
function readAuthorization(reply) {
  if (!Object.hasOwn(reply, 'authorization')) return { state: 'legacy-unlabelled' };
  const raw = reply.authorization;
  keys(raw, ['profile', 'host', 'principal', 'scope', 'binding', 'reusable_capability']);
  const sponsored = raw.host === 'http-sponsored-agent-source-read-credential';
  const remote = sponsored || raw.host === 'http-repository-read-credential';
  if (raw.profile !== READ_LABEL_PROFILE || (!remote && !['trusted-local-native', 'trusted-local-cli', 'trusted-local-mcp'].includes(raw.host)) ||
      raw.scope !== 'whole-repository' || raw.reusable_capability !== false ||
      (remote ? typeof raw.principal !== 'string' || !/^[0-9a-f]{32}$/.test(raw.principal) : raw.principal !== null) ||
      (sponsored && /^0+$/.test(raw.principal))) {
    fail('Invalid source-read authorization descriptor.');
  }
  return { state: 'labelled', profile: raw.profile, host: raw.host, principal: raw.principal,
    scope: raw.scope, binding: digestLabel(raw.binding), reusableCapability: false };
}
function rowAuthorization(raw, authorization, domain) {
  if (authorization?.state !== 'labelled') {
    if (Object.hasOwn(raw, 'authorization_label') || Object.hasOwn(raw, 'position_domain')) fail('Undeclared or mixed source-read result labels.');
    return {};
  }
  if (raw.position_domain !== domain) fail('Source-read result position domain changed.');
  return { authorizationLabel: digestLabel(raw.authorization_label), positionDomain: domain };
}
export function initialReply(reply, selected, q, scope = null, pin = null, minimum = {}, check = () => {}) {
  record(reply);
  const unicode = requireProfile(reply, q);
  const current = q.indexSource === CURRENT_INDEX_SOURCE;
  if (reply.type !== 'source_search_initial' || reply.schema_version !== (unicode ? 2 : 1) ||
      reply.profile !== (current ? 'source-initial-revalidated-v1' : 'source-initial-retrieval-v1') ||
      (!current && ['current_source', 'index_sources', 'index_source'].some(k => Object.hasOwn(reply, k))) ||
      (Object.hasOwn(reply, 'published') && reply.published !== false) ||
      reply.phase !== 'Initial' || reply.streaming !== false || reply.semantic_refinement !== false ||
      reply.read_only !== true || reply.transaction_created !== false || reply.source_blobs_read !== 0 || reply.source_bytes_read !== 0 ||
      reply.max_results_per_channel !== q.maxMatches || reply.max_work !== q.maxWork ||
      reply.max_payload_bytes !== q.maxPayloadBytes || reply.max_result_bytes !== q.maxResultBytes || typeof reply.complete !== 'boolean') {
    fail('Invalid combined retrieval profile or shared limits.');
  }
  const authorization = readAuthorization(reply), queries = initialQueries(q);
  if (current && authorization.state !== 'labelled') fail('Revalidated Initial requires source-read labels.');
  const sources = current ? initialSources(reply) : null;
  const currentPin = sources ? sourcePin(sources.current, selected, pin) : null;
  const content = indexReply(reply.content, selected, queries.content, scope, sources ? null : pin, null, minimum.lexical, authorization);
  const path = indexReply(reply.path, selected, queries.path, content.scope, content.pin, null, minimum.lexical, authorization);
  // A strict join shares the channel position. Revalidated envelopes were
  // bound to their respective positions before validating the child receipts.
  if (!sources) {
    for (const field of ['tenant_id', 'repository_id', 'repository_incarnation', 'object_format', 'ref', 'ref_hex',
      'snapshot_token', 'source_rcr', 'source_commit', 'root_tree']) {
      if (reply[field] !== reply.content[field]) fail('Combined source envelope differs from its channels.');
    }
  }
  keys(reply.generation_vector, ['lexical', 'symbols']);
  const lexical = vectorEntry(reply.generation_vector.lexical);
  if (!sameActivation(content.index, path.index) || !sameActivation(lexical, content.index) ||
      ['documents', 'sourceBytes', 'nonRegular'].some(key => content.stats[key] !== path.stats[key]) ||
      content.coverageComplete !== path.coverageComplete || !sameOmissions(content.omissions, path.omissions)) {
    fail('Combined lexical channels changed generation or corpus.');
  }
  // Maintenance may advance the observed head between reads, not the queried
  // generation. Retain the newest observed checkpoint without rewriting it.
  const order = compareCounters(content.selectedIndex.number, path.selectedIndex.number);
  if (order === 0 && content.selectedIndex.token !== path.selectedIndex.token) fail('Contradictory observed lexical checkpoints.');
  const lexicalCheckpoint = order >= 0 ? content.selectedIndex : path.selectedIndex;
  record(reply.symbols);
  let symbols, symbolGeneration = null;
  if (!q.symbol) {
    keys(reply.symbols, ['state']);
    if (reply.symbols.state !== 'not_requested' || reply.generation_vector.symbols !== null) fail('Unrequested symbol channel disclosed data.');
    symbols = { state: 'not_requested' };
  } else if (reply.symbols.state === 'unavailable') {
    keys(reply.symbols, ['state', 'reason', 'result']);
    if (q.symbol.policy !== 'optional' || minimum.symbols || !['uninitialized', 'stale'].includes(reply.symbols.reason) ||
        reply.symbols.result !== null || reply.generation_vector.symbols !== null) fail('Required or checkpointed symbol channel is unavailable.');
    symbols = { state: 'unavailable', reason: reply.symbols.reason, result: null };
  } else {
    keys(reply.symbols, ['state', 'result']);
    if (reply.symbols.state !== 'available') fail('Requested symbol channel has no result.');
    const result = symbolReply(reply.symbols.result, selected, queries.symbols, content.scope, sources ? null : content.pin, minimum.symbols, authorization);
    symbolGeneration = vectorEntry(reply.generation_vector.symbols);
    // The native child renderer echoes the original symbol-query ceiling.
    // Independently enforce the smaller fixed allowance used by its lookup.
    if (!sameActivation(result.index, symbolGeneration) || result.stats.payloadBytes > queries.symbolPayload ||
        result.stats.work > queries.symbolWork) fail('Combined symbol generation or resource share changed.');
    symbols = { state: 'available', result };
  }
  let retained = 0, payload = content.stats.payloadBytes + path.stats.payloadBytes, work = content.stats.work + path.stats.work;
  const documents = new Map();
  for (const channel of [content, path]) for (const hit of channel.hits) {
    const previous = documents.get(hit.pathHex);
    if (previous && (previous.documentId !== hit.documentId || previous.blob !== hit.blob || previous.contentBytes !== hit.contentBytes)) {
      fail('Combined channels disagree on a document identity.');
    }
    documents.set(hit.pathHex, hit);
    retained += hit.pathHex.length / 2 + hit.spans.length * 24 + 64;
  }
  // The two pages may overlap. Count each distinct path once against the
  // corpus, preserving absolute ID gaps left by omissions.
  let lastId = 0, matchedBytes = 0;
  for (const key of [...documents.keys()].sort()) {
    const doc = documents.get(key);
    if (compareCounters(doc.documentId, lastId) <= 0) fail('Combined document order disagrees with raw paths.');
    lastId = doc.documentId; matchedBytes += doc.contentBytes;
  }
  if (documents.size > content.stats.documents || matchedBytes > content.stats.sourceBytes) fail('Combined hits exceed the indexed corpus.');
  // Both channel receipts retain the same whole-corpus inventory. Charge it
  // once per channel, just like duplicate lexical hits across the channels.
  for (const channel of [content, path]) for (const omission of channel.omissions) {
    retained += omission.pathHex.length / 2 + 96;
  }
  if (symbols.state === 'available') {
    payload += symbols.result.stats.payloadBytes; work += symbols.result.stats.work;
    // Declaration bytes arrive with Initial, even for files that will never
    // be hydrated. Only content postings use those byte coordinates.
    const terms = content.query.termsHex.map(term => unhex(term, 384));
    const postings = new Map(content.hits.map(hit => [hit.pathHex,
      hit.spans.map(span => ({ offset: span.offset, word: terms[span.queryIndex] }))]));
    // An omitted file has no lexical postings but still names an exact
    // blob and length. It may legitimately have a declaration table.
    for (const row of content.omissions) documents.set(row.pathHex, { blob: row.blob, contentBytes: row.sourceBytes });
    for (const hit of symbols.result.hits) {
      check();
      const doc = documents.get(hit.pathHex);
      if (doc && (doc.blob !== hit.blob || hit.offset + hit.length > doc.contentBytes ||
          hit.excerptOffset + hit.excerptHex.length / 2 > doc.contentBytes)) fail('Combined declaration disagrees with the indexed file.');
      if (doc) hit.contentBytes = doc.contentBytes;
      const witnesses = postings.get(hit.pathHex);
      if (witnesses && hasEarlierWord(unhex(hit.excerptHex, 416), hit.excerptOffset, unicode, witnesses, check)) {
        fail('Declaration excerpt contains an earlier complete word.');
      }
      retained += (hit.pathHex.length + hit.nameHex.length + hit.excerptHex.length) / 2 + 96;
    }
    checkSymbolBytes(symbols.result);
    for (const omission of symbols.result.omissions) {
      const doc = documents.get(omission.pathHex);
      if (doc && (doc.blob !== omission.blob || doc.contentBytes !== omission.sourceBytes)) fail('Combined omission disagrees with the indexed file.');
      retained += omission.pathHex.length / 2 + 96;
    }
  }
  if (authorization.state === 'labelled') {
    const count = content.hits.length + path.hits.length + (symbols.state === 'available' ? symbols.result.hits.length : 0);
    retained += count * 192 + 768 + unhex(reply.ref_hex, 4096).length;
  }
  const complete = content.complete && path.complete && content.coverageComplete && path.coverageComplete && (symbols.state === 'not_requested' ||
    (symbols.state === 'available' && symbols.result.complete && symbols.result.coverageComplete));
  if (integer(reply.retained_result_bytes, 'combined retained bytes', 0, q.maxResultBytes) !== retained ||
      integer(reply.completed_payload_bytes_read, 'successful channel payload bytes', 0, q.maxPayloadBytes) !== payload ||
      integer(reply.completed_work_units, 'successful channel work', 0, q.maxWork) !== work || reply.complete !== complete) {
    fail('Combined completion or aggregate accounting disagrees with its channels.');
  }
  return { scope: content.scope, pin: currentPin ?? content.pin, query: copy(q), content, path, symbols, authorization,
    ...(sources ? { initialSources: sources } : {}),
    vector: { lexical, symbols: symbolGeneration }, lexicalCheckpoint: copy(lexicalCheckpoint), complete,
    stats: { retainedBytes: retained, payloadBytes: payload, work },
    totalHits: content.hits.length + path.hits.length + (symbols.state === 'available' ? symbols.result.hits.length : 0) };
}
