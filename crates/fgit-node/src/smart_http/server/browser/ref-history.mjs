// A decision-derived reference view, including deleted names. This does not
// authorize access to an old object or turn its identity into a restore command.
import { fail, keys, integer, format, oid, principal, snapshot, pinned } from './pulls-core.mjs';
import { sourceReference } from './source-reference.mjs';

export const REF_HISTORY_REPLY_LIMIT = 256 * 1024;
export const REF_HISTORY_LIMITS = Object.freeze({ limit: 100, max_history_edges: 4096,
  max_decisions: 65536, max_ref_state_bytes: 64 * 1024 * 1024 });
const U64_MAX = 18446744073709551615n;
const queryFields = ['ref', 'ref_hex', 'object_format', 'limit', 'before_decision', 'expected_head',
  'max_history_edges', 'max_decisions', 'max_ref_state_bytes'];

// Positions are decimal strings on this wire. Never round a u64 through Number.
export function historyPosition(value, name, zero = false) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value) ||
      BigInt(value) > U64_MAX || (!zero && value === '0')) fail(`Invalid exact ${name}.`);
  return value;
}
function nativeIdentity(value, domain) {
  if (typeof value !== 'string') fail('Missing native history identity.');
  const prefix = `frankengit/${domain}/v1.0/alg:`, parts = value.startsWith(prefix) ? value.slice(prefix.length).split('/') : [];
  if (parts.length !== 2) fail('Invalid native history identity domain.');
  return snapshot(`alg:${parts[0]}:${parts[1]}`);
}
function selectedReference(query) {
  return sourceReference(Object.hasOwn(query, 'ref_hex') ? `hex:${query.ref_hex}` : query.ref);
}
export function refHistoryQuery(input) {
  keys(input, queryFields);
  if (Object.hasOwn(input, 'ref') === Object.hasOwn(input, 'ref_hex')) fail('Supply exactly one reference encoding.');
  // The text alias must contain actual reference text, never a hex: UI label.
  if (Object.hasOwn(input, 'ref') && (typeof input.ref !== 'string' || !input.ref.startsWith('refs/'))) fail('Enter a full refs/ name.');
  const reference = selectedReference(input);
  const query = reference.encoded ? { ref_hex: reference.hex } : { ref: reference.text };
  if (Object.hasOwn(input, 'object_format')) query.object_format = format(input.object_format);
  query.limit = integer(input.limit ?? 50, 'reference history page size', 1, REF_HISTORY_LIMITS.limit);
  if (Object.hasOwn(input, 'expected_head')) query.expected_head = snapshot(input.expected_head);
  if (Object.hasOwn(input, 'before_decision')) {
    query.before_decision = historyPosition(input.before_decision, 'reference history cursor');
    if (!query.expected_head) fail('Reference history continuation requires its original snapshot.');
  }
  for (const name of ['max_history_edges', 'max_decisions', 'max_ref_state_bytes']) {
    if (Object.hasOwn(input, name)) query[name] = integer(input[name], name, 1, REF_HISTORY_LIMITS[name]);
  }
  return query;
}
export function refHistoryPage(reply, input, scope = null, previous = null) {
  const query = refHistoryQuery(input), reference = selectedReference(query);
  keys(reply, ['type', 'schema_version', 'tenant_id', 'repository_id', 'repository_incarnation', 'object_format',
    'source_head', 'snapshot_token', 'source_generation', 'reference_hex', 'entries', 'next_before_decision', 'history_complete', 'read_only']);
  const selected = pinned(reply, scope, query.expected_head ?? null);
  for (const name of ['tenant_id', 'repository_id', 'repository_incarnation']) principal(reply[name]);
  historyPosition(reply.source_generation, 'source generation', true);
  if (reply.type !== 'reference_history_page' || reply.read_only !== true ||
      reply.reference_hex !== reference.hex || (query.object_format && reply.object_format !== query.object_format) ||
      nativeIdentity(reply.source_head, 'authority-head/v1') !== reply.snapshot_token ||
      !Array.isArray(reply.entries) || reply.entries.length > query.limit || typeof reply.history_complete !== 'boolean') fail('Invalid reference history page or source binding.');
  if (previous && (query.before_decision !== previous.next_before_decision || query.expected_head !== previous.snapshot_token ||
      reply.source_head !== previous.source_head || reply.source_generation !== previous.source_generation ||
      reply.reference_hex !== previous.reference_hex)) fail('Reference history continuation changed its pinned source.');
  let newer = previous?.entries.at(-1) ?? null;
  const records = new Set();
  for (const row of reply.entries) {
    keys(row, ['decision_sequence', 'repository_sequence', 'repository_commit_id', 'tx_id', 'old', 'new']);
    const decision = BigInt(historyPosition(row.decision_sequence, 'decision sequence'));
    const sequence = BigInt(historyPosition(row.repository_sequence, 'repository sequence'));
    nativeIdentity(row.repository_commit_id, 'rcr/v1'); nativeIdentity(row.tx_id, 'ref-txn/v2');
    const old = row.old === null ? null : oid(row.old, selected.binding.format);
    const next = row.new === null ? null : oid(row.new, selected.binding.format);
    if (old === next || sequence > decision || records.has(row.repository_commit_id) ||
        (query.before_decision && decision >= BigInt(query.before_decision)) ||
        (newer && (decision >= BigInt(newer.decision_sequence) || sequence >= BigInt(newer.repository_sequence) ||
          (newer.old === null ? null : oid(newer.old, selected.binding.format)) !== next))) fail('Reference changes are duplicated, unordered or discontinuous.');
    records.add(row.repository_commit_id); newer = row;
  }
  if (reply.history_complete) {
    if (reply.next_before_decision !== null) fail('Complete reference history cannot continue.');
  } else {
    historyPosition(reply.next_before_decision, 'next reference history cursor');
    if (reply.entries.length !== query.limit || reply.next_before_decision !== reply.entries.at(-1)?.decision_sequence) fail('Invalid reference history continuation.');
  }
  return { ...selected, reference, reply };
}
