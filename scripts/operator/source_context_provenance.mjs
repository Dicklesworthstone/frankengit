// Source-only projection shared by context acquisition, byte proofs and selected
// packages. These are checked server claims, not authority or index verification.
// Original index coordinates never become a replacement current-source receipt.
import { sourceReference } from '../../crates/fgit-node/src/smart_http/server/browser/source-reference.mjs';
import { PACKET_PROFILE, checkPacketInventory } from '../../crates/fgit-node/src/smart_http/server/browser/search-context-packet.mjs';
export const CURRENT_INDEX_SOURCE = 'current-native-v1';
export const RANKING_HEADER = Object.freeze({
  profile: 'context-weighted-rrf-q16-v1', rank_constant: 60, score_scale: 65536,
  input_order: 'raw-path-distinct-documents', tie_break: 'raw-path-ascending',
  ranked_over: 'returned-channel-hits', semantic_relevance: false,
});
export const UNICODE = 'unicode-word-postings-v1';
const COVERAGE = ['index_profile', 'coverage_complete', 'omitted_files', 'omitted_source_bytes', 'omissions'];
const OMISSION_FIELDS = ['path_hex', 'blob', 'source_bytes', 'reason', 'limit'];
const SOURCE_FIELDS = ['tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
  'ref', 'ref_hex', 'source_head', 'snapshot_token', 'source_rcr', 'forge_position_root', 'source_commit', 'root_tree'];
const ENVELOPE_FIELDS = SOURCE_FIELDS.filter(k => k !== 'forge_position_root');
const JOIN_FIELDS = ENVELOPE_FIELDS.filter(k => k !== 'source_head');
const NATIVE_FIELDS = ['tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
  'ref', 'ref_hex', 'source_commit', 'root_tree'];
const reject = code => { throw Object.assign(new Error(code), { code }); };

export function checkRankingHeader(value, fail) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid_context_record');
  const fields = [...Object.keys(RANKING_HEADER), 'selected'];
  if (Object.keys(value).length !== fields.length || fields.some(k => !Object.hasOwn(value, k))) fail('unsupported_context_fields');
  if (Object.entries(RANKING_HEADER).some(([k, v]) => value[k] !== v) || !Array.isArray(value.selected)) fail('context_ranking_profile_changed');
}

// null keeps the old strict path, including legacy source-only proof inputs.
// Current records are bounded, detached copies of the full native source_json
// shape. Callers still enforce independent expected scope/head/commit and their
// own query, generation, label, membership, byte and resource requirements.
export function contextProvenance(context, fail = reject, check = () => {}) {
  if (!context || typeof context !== 'object') fail('invalid_context_provenance');
  return sourcePositions(context.retrieval, context, fail, check);
}

// A progressive Initial report has no hydration envelope yet. Apply the same
// source and channel joins without inventing files or a ranking receipt.
export function initialProvenance(retrieval, fail = reject, check = () => {}) {
  return sourcePositions(retrieval, null, fail, check);
}

function sourcePositions(r, context, fail, check) {
  const record = value => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid_context_provenance');
    return value;
  };
  const keys = (value, names) => {
    record(value);
    if (Object.keys(value).length !== names.length || names.some(k => !Object.hasOwn(value, k))) fail('invalid_context_provenance_fields');
  };
  const opaque = value => {
    if (typeof value !== 'string' || !value || Buffer.byteLength(value) > 256 || /[\s\x00-\x1f\x7f]/u.test(value)) fail('invalid_context_provenance_identity');
  };
  const digest = (value, nonzero = false) => {
    if (typeof value !== 'string' || !/^alg:[1-9][0-9]{0,4}:[0-9a-f]{64}$/.test(value) ||
        Number(value.split(':')[1]) > 65535 || nonzero && /^0+$/.test(value.split(':')[2])) fail('invalid_context_provenance_identity');
  };
  const objectId = (id, format) => {
    const raw = typeof id === 'string' && id.startsWith(`${format}:`) ? id.slice(format.length + 1) : id;
    if (typeof raw !== 'string' || !new RegExp(`^[0-9a-f]{${format === 'sha1' ? 40 : 64}}$`).test(raw) || /^0+$/.test(raw)) fail('invalid_context_provenance_object');
    return raw;
  };
  const source = value => {
    check(); keys(value, SOURCE_FIELDS);
    for (const k of ['tenant_id', 'repository_id', 'repository_incarnation']) {
      if (typeof value[k] !== 'string' || !/^[0-9a-f]{32}$/.test(value[k])) fail('invalid_context_provenance_identity');
    }
    if (!['sha1', 'sha256'].includes(value.object_format)) fail('invalid_context_provenance_format');
    let validReference = false;
    try { validReference = typeof value.ref_hex === 'string' && value.ref === sourceReference(`hex:${value.ref_hex}`).text; }
    catch { /* Refuse invalid native bytes below. */ }
    if (!validReference) fail('invalid_context_provenance_reference');
    for (const k of ['source_commit', 'root_tree']) objectId(value[k], value.object_format);
    opaque(value.source_head); opaque(value.source_rcr);
    digest(value.snapshot_token, true); digest(value.forge_position_root);
    const [, algorithm, bytes] = value.snapshot_token.split(':');
    if (!value.source_head.startsWith('frankengit/authority-head/v1/') ||
        !value.source_head.endsWith(`/alg:${algorithm}/${bytes}`)) fail('context_provenance_head_changed');
    return Object.fromEntries(SOURCE_FIELDS.map(k => [k, value[k]]));
  };
  const sameFields = (value, selected, fields) => {
    record(value);
    if (fields.some(k => value[k] !== selected[k])) fail('context_provenance_source_changed');
  };
  const read = value => {
    record(value);
    if (value.read_only !== true || value.transaction_created !== false ||
        Object.hasOwn(value, 'published') && value.published !== false) fail('context_provenance_not_read_only');
  };
  check(); read(r);
  const unicode = r.schema_version === 2;
  const current = r.profile === 'source-initial-revalidated-v1';
  const matchesProfile = value => unicode ? value.token_profile === UNICODE : !Object.hasOwn(value, 'token_profile');
  if (r.type !== 'source_search_initial' || ![1, 2].includes(r.schema_version) || !matchesProfile(r)) fail('unsupported_native_context');
  if (context) {
    read(context);
    if (context.selection === PACKET_PROFILE) checkPacketInventory(context, fail, check);
    if (context.type !== 'source_context_initial' || context.schema_version !== r.schema_version ||
        context.profile !== (current ? 'source-initial-context-revalidated-v1' : 'source-initial-context-v1') ||
        context.source_material_untrusted !== true || !matchesProfile(context)) fail('unsupported_native_context');
  }

  const channel = (value, selected, kind) => {
    check(); read(value);
    // A strict join carries its source head only in the channels. In current
    // mode each channel must instead agree with its original index source.
    sameFields(value, selected, current ? ENVELOPE_FIELDS : JOIN_FIELDS);
    if (!current && value.source_head !== r.content.source_head) fail('context_provenance_source_changed');
    const symbol = kind === 'symbol';
    if (value.published !== false ||
        value.type !== (symbol ? 'source_search_symbols_index' : 'source_search_index') ||
        value.profile !== (symbol ? 'rust-declaration-heads-v1' : unicode ? UNICODE : 'ascii-word-postings-v1') ||
        (!symbol && value.channel !== kind) ||
        Object.hasOwn(value, 'forge_position_root') && value.forge_position_root !== selected.forge_position_root) fail('context_provenance_channel_changed');
    if (symbol) {
      if (![1, 2].includes(value.schema_version) || Object.hasOwn(value, 'token_profile')) fail('context_provenance_channel_changed');
      return;
    }
    // Check the wire family before projecting source coordinates. A byte
    // proof does not reconstruct the index or certify the supplied omissions.
    const completeVersion = unicode ? 3 : 1;
    if (!matchesProfile(value) || Object.hasOwn(value, 'coverage_scope')) fail('context_provenance_channel_changed');
    if (value.schema_version === completeVersion) {
      if (COVERAGE.some(key => Object.hasOwn(value, key))) fail('context_provenance_channel_changed');
    } else if (value.schema_version !== completeVersion + 1 ||
        value.index_profile !== (unicode ? 'unicode-word-postings-omissions-v1' : 'ascii-word-postings-omissions-v1') ||
        value.coverage_complete !== false || !Array.isArray(value.omissions) || !value.omissions.length ||
        value.omissions.length > 20000 || value.omitted_files !== value.omissions.length ||
        !Number.isSafeInteger(value.omitted_source_bytes) || value.omitted_source_bytes < 1) fail('context_provenance_channel_changed');
  };
  const lexicalChannels = selected => {
    channel(r.content, selected, 'content'); channel(r.path, selected, 'path');
    sameFields(r.path, r.content, ['schema_version', 'index_token', 'index_number', 'omitted_files', 'omitted_source_bytes']);
    if (!r.content.omissions) return;
    let bytes = 0;
    for (const [i, item] of r.content.omissions.entries()) {
      check(); keys(item, OMISSION_FIELDS); keys(r.path.omissions[i], OMISSION_FIELDS);
      sameFields(r.path.omissions[i], item, OMISSION_FIELDS);
      if (!Number.isSafeInteger(item.source_bytes) || item.source_bytes < 1) fail('invalid_context_omission');
      bytes += item.source_bytes;
      if (bytes > 256 * 1024 * 1024) fail('invalid_context_omission_accounting');
    }
    if (bytes !== r.content.omitted_source_bytes) fail('invalid_context_omission_accounting');
  };

  if (!current) {
    if (r.profile !== 'source-initial-retrieval-v1' ||
        [context, r].some(v => v && ['index_source', 'current_source', 'index_sources'].some(k => Object.hasOwn(v, k)))) fail('unsupported_native_context');
    // Only legacy ASCII source-only captures can lack both joined channels.
    if (unicode || Object.hasOwn(r, 'content') || Object.hasOwn(r, 'path')) {
      opaque(record(r.content).source_head);
      lexicalChannels(r);
      if (unicode && (Object.hasOwn(r, 'source_head') || Object.hasOwn(r, 'published'))) fail('invalid_context_provenance_fields');
      if (r.symbols?.state === 'available') channel(r.symbols.result, r, 'symbol');
    }
    check(); return null;
  }
  if (r.index_source !== CURRENT_INDEX_SOURCE || (context && context.index_source !== CURRENT_INDEX_SOURCE)) fail('unsupported_index_source');
  if (context && (Object.hasOwn(context, 'current_source') || Object.hasOwn(context, 'index_sources'))) fail('invalid_context_provenance_fields');
  const selected = source(r.current_source);
  if (context?.selection === RANKING_HEADER.profile) {
    // Source-only readers bind the ranked set to the hydrated inventory.
    // Only query validation recomputes scores and chooses the winning prefix.
    const { ranking, files } = context;
    checkRankingHeader(ranking, fail);
    if (!Array.isArray(files) || files.length > 32 || ranking.selected.length !== files.length) fail('context_ranking_selection_changed');
    const remaining = new Map();
    for (const file of files) {
      check(); record(file);
      if (typeof file.path_hex !== 'string' || file.path_hex.length > 8192 || remaining.has(file.path_hex)) fail('context_ranking_selection_changed');
      remaining.set(file.path_hex, objectId(file.blob, selected.object_format));
    }
    for (const [i, row] of ranking.selected.entries()) {
      check(); keys(row, ['position', 'path_hex', 'blob', 'score_q16', 'contributions']);
      if (row.position !== i + 1 || typeof row.path_hex !== 'string' || row.path_hex.length > 8192 ||
          remaining.get(row.path_hex) !== objectId(row.blob, selected.object_format)) fail('context_ranking_selection_changed');
      remaining.delete(row.path_hex);
    }
  } else if (context && (!['raw-path-prefix', PACKET_PROFILE].includes(context.selection) || Object.hasOwn(context, 'ranking'))) fail('unsupported_context_selection');
  sameFields(r, selected, JOIN_FIELDS);
  for (const k of ['source_head', 'forge_position_root']) {
    if (Object.hasOwn(r, k) && r[k] !== selected[k]) fail('context_provenance_source_changed');
  }
  keys(r.index_sources, ['lexical', 'symbols']);
  const lexical = source(r.index_sources.lexical);
  sameFields(lexical, selected, NATIVE_FIELDS);
  lexicalChannels(lexical);
  const symbol = record(r.symbols); let symbols = null;
  if (symbol.state === 'available') {
    keys(symbol, ['state', 'result']);
    symbols = source(r.index_sources.symbols);
    sameFields(symbols, selected, NATIVE_FIELDS);
    channel(symbol.result, symbols, 'symbol');
  } else {
    if (r.index_sources.symbols !== null) fail('context_provenance_symbol_changed');
    if (symbol.state === 'not_requested') keys(symbol, ['state']);
    else if (symbol.state === 'unavailable') {
      keys(symbol, ['state', 'reason', 'result']);
      if (symbol.result !== null || !['uninitialized', 'stale'].includes(symbol.reason)) fail('context_provenance_symbol_changed');
    } else fail('context_provenance_symbol_changed');
  }
  const positions = [selected, lexical, ...(symbols ? [symbols] : [])];
  for (let i = 0; i < positions.length; i++) for (let j = i + 1; j < positions.length; j++) {
    const a = positions[i], b = positions[j];
    if ((a.snapshot_token === b.snapshot_token || a.source_head === b.source_head) &&
        ['source_head', 'snapshot_token', 'source_rcr', 'forge_position_root'].some(k => a[k] !== b[k])) fail('context_provenance_head_changed');
  }
  check(); return { mode: CURRENT_INDEX_SOURCE, current: selected, lexical, symbols };
}
