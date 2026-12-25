// Native history is derived read data, not author authentication or write authority.
import { fail, record, integer, text, format, oid, binding, snapshot, opaque, utf8, hex, unhex } from './pulls-core.mjs';
import { fullRef, referenceHex } from './source-reference.mjs';
export { fullRef, referenceField, referenceHex } from './source-reference.mjs';
import { findBytes, joinBytes } from './pulls-candidate.mjs';
export const HISTORY_LIMITS = Object.freeze({ reply: 8 * 1024 * 1024, commits: 4096, edges: 16384,
  metadata: 4 * 1024 * 1024, commitBytes: 65536, blob: 1024 * 1024, lines: 20000, comparisons: 128, messageQuery: 4096,
  treeEntries: 100000, cachedBytes: 32 * 1024 * 1024, pathCursorBytes: 12 * 1024 });
export function messageQuery(value) {
  if (value === null) return null;
  if (!unhex(value, HISTORY_LIMITS.messageQuery).length) fail('Commit message search requires nonempty bytes.');
  return value;
}
export function bytePath(value, root = false) {
  if (value === null && root) return null;
  const bytes = unhex(value, 4096);
  if (!bytes.length || bytes.includes(0)) fail('An exact nonempty repository path is required.');
  let start = 0, depth = 0;
  for (let i = 0; i <= bytes.length; i++) if (i === bytes.length || bytes[i] === 47) {
    const part = bytes.subarray(start, i);
    if (++depth > 64 || !part.length || (part.length <= 2 && part.every(byte => byte === 46))) fail('Invalid repository path component.');
    start = i + 1;
  }
  return value;
}
export function readOnly(reply) {
  record(reply);
  if (reply.read_only !== true || reply.transaction_created !== false || reply.published !== false) fail('History unexpectedly claims publication.');
}
export function selected(reply, request, previous = null, historicalCommit = null) {
  readOnly(reply);
  const scope = binding(reply, previous?.scope), head = snapshot(reply.snapshot_token);
  opaque(reply.source_head);
  if (scope.format !== request.object_format || reply.ref_hex !== referenceHex(request.ref)) fail('Source reference or hash domain changed.');
  const tip = oid(reply.source_commit, scope.format);
  if (previous && (head !== previous.head || tip !== (historicalCommit ?? previous.tip))) fail('Source snapshot moved. Reopen explicitly.');
  return { ref: request.ref, object_format: scope.format, scope, head, tip };
}
export async function nativeHash(kind, bytes, algorithm, crypto) {
  format(algorithm);
  if (!['blob', 'commit'].includes(kind) || !(bytes instanceof Uint8Array) || bytes.length > HISTORY_LIMITS.blob) fail('Invalid native hashing request.');
  return hex(new Uint8Array(await crypto.subtle.digest(algorithm === 'sha1' ? 'SHA-1' : 'SHA-256',
    joinBytes(utf8.encode(`${kind} ${bytes.length}\0`), bytes))));
}
// Preserve arbitrary message/identity bytes. Only tree/parent headers are decoded
// as ASCII IDs; signature continuation lines are never mistaken for headers.
export async function commitRecord(row, algorithm, crypto, check = () => {}) {
  record(row); check();
  const id = oid(row.object_id, algorithm), tree = oid(row.tree, algorithm), bytes = unhex(row.body_hex, HISTORY_LIMITS.commitBytes);
  if (!Array.isArray(row.parents) || row.parents.length > HISTORY_LIMITS.edges) fail('Invalid commit parents.');
  const parents = row.parents.map(value => oid(value, algorithm));
  if (parents.includes(id)) fail('Self-referential history.');
  if (await nativeHash('commit', bytes, algorithm, crypto) !== id) fail('Commit bytes do not match their native identity.');
  check();
  const split = findBytes(bytes, Uint8Array.of(10, 10));
  if (split < 0) fail('Malformed commit headers.');
  const headers = [], rawParents = []; let at = 0, rawTree = null;
  while (at <= split) {
    const end = bytes.indexOf(10, at), stop = end < 0 || end > split ? split : end;
    const line = bytes.subarray(at, stop);
    const prefix = name => name.every((b, i) => line[i] === b);
    if (prefix(utf8.encode('tree ')) || prefix(utf8.encode('parent '))) {
      const isTree = line[0] === 116, width = isTree ? 5 : 7;
      const raw = new TextDecoder('utf-8', { fatal: true }).decode(line.subarray(width));
      if (!new RegExp(`^[0-9a-fA-F]{${algorithm === 'sha1' ? 40 : 64}}$`).test(raw)) fail('Invalid commit reference header.');
      if (isTree) { if (rawTree !== null || at !== 0) fail('Ambiguous commit tree.'); rawTree = raw.toLowerCase(); }
      else rawParents.push(raw.toLowerCase());
    }
    headers.push(hex(line)); if (stop === split) break; at = stop + 1;
  }
  if (rawTree !== tree || JSON.stringify(rawParents) !== JSON.stringify(parents)) fail('Commit summary disagrees with its original headers.');
  return { id, tree, parents, body_hex: row.body_hex, headers_hex: headers, message_hex: hex(bytes.subarray(split + 2)) };
}
export async function logPage(reply, request, previous, options, crypto, check) {
  const selection = selected(reply, request, previous), { after, limit, path_hex } = options;
  const message_contains_hex = messageQuery(options.message_contains_hex ?? null), filtered = path_hex !== null || message_contains_hex !== null;
  if (reply.author_identity_verified !== false || reply.type !== (path_hex === null ? 'source_log' : 'source_path_log') ||
      reply.ordering !== 'child-before-parent-native-id-v1' || reply.page_complete !== true || reply.after !== after || reply.limit !== limit) fail('Invalid native history page.');
  if (path_hex !== null && (reply.path_hex !== path_hex || reply.path_selection !== 'changed-against-any-parent-v1' ||
      reply.total_commits_scope !== 'matching-path' || reply.history_simplified !== false || reply.renames_followed !== false)) fail('Path history selection changed.');
  if (message_contains_hex !== null && (path_hex !== null || reply.message_contains_hex !== message_contains_hex ||
      reply.message_selection !== 'byte-exact-contains-v1' || reply.total_commits_scope !== 'matching-message' ||
      reply.history_simplified !== false || Object.hasOwn(reply, 'path_hex'))) fail('Commit message search selection changed.');
  if (message_contains_hex === null && (Object.hasOwn(reply, 'message_contains_hex') || Object.hasOwn(reply, 'message_selection'))) fail('Unexpected commit message filter.');
  integer(reply.total_commits, 'history count', filtered ? 0 : 1, HISTORY_LIMITS.commits);
  if (after > reply.total_commits || !Array.isArray(reply.commits) || reply.commits.length !== Math.min(limit, reply.total_commits - after)) fail('Incomplete history page.');
  const end = after + reply.commits.length;
  if (reply.next_after !== (end < reply.total_commits ? end : null)) fail('Invalid history continuation.');
  const seen = new Set(), commits = [], needle = message_contains_hex === null ? null : unhex(message_contains_hex, HISTORY_LIMITS.messageQuery); let metadata = 0;
  for (const row of reply.commits) {
    if (typeof row?.body_hex !== 'string' || (metadata += row.body_hex.length / 2) > HISTORY_LIMITS.metadata) fail('Commit metadata budget exceeded.');
    const commit = await commitRecord(row, selection.object_format, crypto, check);
    if (needle !== null && findBytes(unhex(commit.message_hex, HISTORY_LIMITS.commitBytes), needle) < 0) fail('Returned commit message does not match the requested bytes.');
    if (seen.has(commit.id) || commit.parents.some(parent => seen.has(parent))) fail('Duplicate or non-topological commit page.');
    seen.add(commit.id); commits.push(commit);
  }
  if (!filtered && after === 0 && commits[0]?.id !== selection.tip) fail('History does not start at its selected tip.');
  check(); return { selection, commits, after, limit, path_hex, message_contains_hex, total: reply.total_commits, next: reply.next_after, raw: reply };
}
// The cursor is a comparison pin, not a new object selector. Bind every field
// before sending it, and accept only the exact continuation for a checked page.
export function firstParentCursor(value, selection) {
  text(value, 4096, 'first-parent cursor', true);
  const parts = value.split('/');
  if (parts.length !== 6 || parts[0] !== 'fgfp1' || parts[1] !== selection.head ||
      parts[2] !== referenceHex(selection.ref) || parts[3] !== selection.object_format ||
      parts[4] !== selection.tip || !/^[1-9][0-9]*$/.test(parts[5])) fail('First-parent cursor changed its snapshot, reference, tip or profile.');
  return integer(Number(parts[5]), 'first-parent offset', 1, HISTORY_LIMITS.commits);
}
export async function firstParentMessageCursor(value, selection, messageHex, crypto) {
  text(value, 4096, 'first-parent message cursor', true);
  const needle = unhex(messageQuery(messageHex), HISTORY_LIMITS.messageQuery);
  const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', needle)));
  const prefix = `fgfpm1/${digest}/`;
  if (!value.startsWith(prefix)) fail('First-parent cursor does not match the selected message.');
  return firstParentCursor(value.slice(prefix.length), selection);
}
export async function firstParentMessagePage(reply, request, previous, query, crypto, check) {
  const selection = selected(reply, request, previous), needle = unhex(query.message_contains_hex, HISTORY_LIMITS.messageQuery);
  const after = query.cursor === null ? 0 : await firstParentMessageCursor(query.cursor, selection, query.message_contains_hex, crypto);
  check();
  if (reply.type !== 'source_first_parent_message_log' || reply.profile !== 'first-parent-message-prefix-v1' ||
      reply.ordering !== 'stored-first-parent-v1' || reply.scope !== 'first_parent_matching_message' ||
      reply.message_selection !== 'byte-exact-contains-v1' || reply.message_contains_hex !== query.message_contains_hex ||
      reply.after !== after || reply.limit !== query.limit || reply.scan_limit !== query.scan_limit ||
      reply.page_complete !== true || typeof reply.root_reached !== 'boolean' || reply.author_identity_verified !== false ||
      !Array.isArray(reply.commits) || reply.commits.length > query.limit ||
      ['total_commits', 'total_commits_scope', 'next_after', 'path_hex'].some(field => Object.hasOwn(reply, field))) fail('Invalid first-parent message search page.');
  const scanned = integer(reply.scanned_commits, 'scanned message count', 0, query.scan_limit);
  const visited = integer(after + scanned, 'visited first-parent positions', 1, HISTORY_LIMITS.commits);
  if (reply.visited_commits !== visited || reply.commits.length > scanned || (scanned === 0 && (!after || !reply.root_reached))) fail('Invalid message scan accounting.');
  integer(reply.visited_parent_edges, 'visited parent headers', visited - Number(reply.root_reached), HISTORY_LIMITS.edges);
  integer(reply.metadata_bytes, 'visited commit bytes', 1, HISTORY_LIMITS.metadata);
  // This client uses the native default cumulative commit allowance.
  const reason = reply.root_reached ? 'root_reached' : visited === HISTORY_LIMITS.commits ? 'commit_limit' :
    reply.commits.length === query.limit ? 'match_limit' : 'scan_limit';
  if (reply.stop_reason !== reason || (reason === 'scan_limit' && scanned !== query.scan_limit)) fail('Invalid message search stop reason.');
  if (reply.root_reached || visited === HISTORY_LIMITS.commits) {
    if (reply.next_cursor !== null) fail('Unexpected message search continuation.');
  } else if (await firstParentMessageCursor(reply.next_cursor, selection, query.message_contains_hex, crypto) !== visited) fail('Message search cursor does not advance to the verified position.');
  check();
  const commits = [], seen = new Set();
  let bytes = 0, edges = 0;
  for (const row of reply.commits) {
    if (typeof row?.body_hex !== 'string' || (bytes += row.body_hex.length / 2) > reply.metadata_bytes) fail('Message search exceeds reported metadata.');
    const commit = await commitRecord(row, selection.object_format, crypto, check);
    edges += commit.parents.length;
    if (edges > reply.visited_parent_edges || seen.has(commit.id) || commit.parents.some(parent => seen.has(parent)) ||
        (!commit.parents.length && (!reply.root_reached || row !== reply.commits.at(-1))) ||
        findBytes(unhex(commit.message_hex, HISTORY_LIMITS.commitBytes), needle) < 0) fail('Invalid commit or nonmatching message in search response.');
    seen.add(commit.id); commits.push(commit);
  }
  if (commits.length && commits.length === scanned) {
    if ((!after && (commits[0].id !== selection.tip || bytes !== reply.metadata_bytes || edges !== reply.visited_parent_edges)) ||
        commits.some((row, i) => i > 0 && commits[i - 1].parents[0] !== row.id) ||
        (commits.at(-1).parents.length === 0) !== reply.root_reached) fail('Message search contradicts the stored first-parent chain.');
  }
  check();
  return { selection, first_parent: true, after, limit: query.limit, scan_limit: query.scan_limit, message_contains_hex: query.message_contains_hex,
    commits, scannedCommits: scanned, visitedCommits: visited, rootReached: reply.root_reached,
    stopReason: reason, nextCursor: reply.next_cursor, raw: reply };
}
export async function firstParentPage(reply, request, previous, query, crypto, check, prefix = null) {
  const selection = selected(reply, request, previous);
  const after = query.cursor === null ? 0 : firstParentCursor(query.cursor, selection), { limit } = query;
  if (reply.type !== 'source_first_parent_log' || reply.profile !== 'first-parent-prefix-v1' ||
      reply.ordering !== 'stored-first-parent-v1' || reply.author_identity_verified !== false ||
      reply.page_complete !== true || reply.after !== after || reply.limit !== limit ||
      typeof reply.root_reached !== 'boolean' || Object.hasOwn(reply, 'total_commits') || Object.hasOwn(reply, 'next_after') ||
      !Array.isArray(reply.commits) || reply.commits.length > limit ||
      (!reply.root_reached && reply.commits.length !== limit)) fail('Invalid first-parent history page.');
  const end = integer(after + reply.commits.length, 'visited first-parent prefix', 1, HISTORY_LIMITS.commits);
  if (reply.visited_commits !== end) fail('First-parent visited prefix changed.');
  integer(reply.visited_parent_edges, 'visited parent headers', end - Number(reply.root_reached), HISTORY_LIMITS.edges);
  integer(reply.metadata_bytes, 'visited metadata bytes', 1, HISTORY_LIMITS.metadata);
  const next = reply.root_reached ? null : `fgfp1/${selection.head}/${referenceHex(selection.ref)}/${selection.object_format}/${selection.tip}/${end}`;
  if (reply.next_cursor !== next) fail('Invalid first-parent continuation.');
  // The previous page names the next commit, even at a merge boundary.
  if (after && !prefix) fail('Missing first-parent history prefix.');
  if (!reply.commits.length) fail('First-parent continuation ended before the expected commit.');
  const expected = prefix?.next ?? selection.tip;
  const seen = new Set(), commits = [];
  let metadata = prefix?.metadataBytes ?? 0, edges = prefix?.visitedParentEdges ?? 0;
  for (const row of reply.commits) {
    check();
    if (typeof row?.body_hex !== 'string' || (metadata += row.body_hex.length / 2) > reply.metadata_bytes) fail('First-parent metadata accounting mismatch.');
    const commit = await commitRecord(row, selection.object_format, crypto, check);
    edges += commit.parents.length;
    if (edges > reply.visited_parent_edges || seen.has(commit.id) || commit.parents.some(parent => seen.has(parent) || parent === commit.id) ||
        (commits.length && commits.at(-1).parents[0] !== commit.id)) fail('Invalid stored first-parent chain.');
    seen.add(commit.id); commits.push(commit);
  }
  if (commits[0].id !== expected || (commits.at(-1).parents.length === 0) !== reply.root_reached) fail('First-parent chain boundary changed.');
  if (metadata !== reply.metadata_bytes || edges !== reply.visited_parent_edges) fail('First-parent prefix accounting mismatch.');
  check(); return { selection, first_parent: true, commits, after, limit, rootReached: reply.root_reached,
    visitedCommits: reply.visited_commits, visitedParentEdges: reply.visited_parent_edges,
    metadataBytes: reply.metadata_bytes, nextCursor: reply.next_cursor, raw: reply };
}
export function firstParentPathCursor(value, selection, path_hex) {
  bytePath(path_hex);
  text(value, HISTORY_LIMITS.pathCursorBytes, 'first-parent path cursor', true);
  const parts = value.split('/');
  if (parts.length !== 7 || parts[0] !== 'fgfpp1' || parts[1] !== selection.head ||
      parts[2] !== referenceHex(selection.ref) || parts[3] !== selection.object_format ||
      parts[4] !== selection.tip || parts[5] !== path_hex || !/^[1-9][0-9]*$/.test(parts[6])) fail('First-parent path cursor changed its snapshot, reference, tip, path or profile.');
  return integer(Number(parts[6]), 'first-parent path offset', 1, HISTORY_LIMITS.commits);
}
export async function firstParentPathPage(reply, request, previous, query, crypto, check) {
  const selection = selected(reply, request, previous), path_hex = bytePath(query.path_hex), { limit } = query;
  const after = query.cursor === null ? 0 : firstParentPathCursor(query.cursor, selection, path_hex);
  if (reply.type !== 'source_first_parent_path_log' || reply.profile !== 'first-parent-path-prefix-v1' ||
      reply.ordering !== 'stored-first-parent-v1' || reply.path_hex !== path_hex ||
      reply.path_selection !== 'changed-against-first-parent-v1' || reply.history_simplified !== false || reply.renames_followed !== false ||
      reply.author_identity_verified !== false || reply.page_complete !== true || reply.after !== after || reply.limit !== limit ||
      typeof reply.root_reached !== 'boolean' || ['total_commits', 'total_commits_scope', 'next_after', 'message_contains_hex', 'message_selection'].some(name => Object.hasOwn(reply, name)) ||
      !Array.isArray(reply.commits) || reply.commits.length > limit ||
      (!reply.root_reached && reply.commits.length !== limit)) fail('Invalid first-parent path history page.');
  const scanned = integer(reply.scanned_commits, 'evaluated first-parent positions', 0, HISTORY_LIMITS.commits);
  const end = integer(after + scanned, 'evaluated first-parent prefix', 1, HISTORY_LIMITS.commits);
  const visited = integer(end + Number(!reply.root_reached), 'visited first-parent prefix', 1, HISTORY_LIMITS.commits);
  if (reply.visited_commits !== visited || scanned < reply.commits.length ||
      (scanned === 0 && (!reply.root_reached || after === 0))) fail('First-parent path traversal accounting changed.');
  integer(reply.visited_parent_edges, 'visited parent headers', visited - 1, HISTORY_LIMITS.edges);
  integer(reply.metadata_bytes, 'visited metadata bytes', 1, HISTORY_LIMITS.metadata);
  integer(reply.tree_entries, 'visited tree entries', 0, HISTORY_LIMITS.treeEntries);
  integer(reply.cached_bytes, 'retained path cache bytes', scanned > 0 ? 1 : 0, HISTORY_LIMITS.cachedBytes);
  const next = reply.root_reached ? null : `fgfpp1/${selection.head}/${referenceHex(selection.ref)}/${selection.object_format}/${selection.tip}/${path_hex}/${end}`;
  if (reply.next_cursor !== next) fail('Invalid first-parent path continuation.');
  const seen = new Set(), commits = []; let metadata = 0, edges = 0;
  for (const row of reply.commits) {
    check();
    if (typeof row?.body_hex !== 'string' || (metadata += row.body_hex.length / 2) > reply.metadata_bytes) fail('First-parent path metadata accounting mismatch.');
    const commit = await commitRecord(row, selection.object_format, crypto, check);
    edges += commit.parents.length;
    if (edges > reply.visited_parent_edges || seen.has(commit.id) || commit.parents.some(parent => seen.has(parent)) ||
        (commit.parents.length === 0 && (!reply.root_reached || row !== reply.commits.at(-1)))) fail('Invalid first-parent path record order or root.');
    seen.add(commit.id); commits.push(commit);
  }
  // Filtering can omit the selected tip, intervening commits and the root.
  // Native hashes verify returned bytes; they do not prove omitted path history.
  if (commits.length && commits.length === scanned) {
    if (!after && commits[0].id !== selection.tip) fail('First-parent path tip changed.');
    if (commits.some((row, i) => i > 0 && commits[i - 1].parents[0] !== row.id) ||
        (commits.at(-1).parents.length === 0) !== reply.root_reached) fail('Invalid first-parent path chain.');
    // Only a complete tip-to-root page has neither a skipped prefix nor a
    // charged lookahead outside the returned records.
    if (!after && reply.root_reached && (metadata !== reply.metadata_bytes || edges !== reply.visited_parent_edges)) fail('First-parent path accounting mismatch.');
  }
  check(); return { selection, first_parent: true, path_hex, commits, after, limit, rootReached: reply.root_reached,
    scannedCommits: scanned, visitedCommits: visited, visitedParentEdges: reply.visited_parent_edges,
    metadataBytes: reply.metadata_bytes, treeEntries: reply.tree_entries, cachedBytes: reply.cached_bytes,
    nextCursor: reply.next_cursor, raw: reply };
}
export async function blamePage(reply, selection, query, crypto, check) {
  selected(reply, selection, selection);
  if (reply.type !== 'source_blame' || reply.author_identity_verified !== false || reply.profile !== 'exact-lines-all-parents-v1' ||
      reply.scope !== 'same_path' || reply.range_complete !== true || reply.line_origin !== 0 || reply.path_hex !== query.path_hex ||
      reply.first_line !== query.first) fail('Invalid native blame selection.');
  integer(reply.total_lines, 'file lines', 0, HISTORY_LIMITS.lines);
  integer(reply.end_line, 'range end', query.first, reply.total_lines);
  if (reply.end_line !== (query.end ?? reply.total_lines) || !Array.isArray(reply.lines) || reply.lines.length !== reply.end_line - query.first) fail('Incomplete blame range.');
  oid(reply.tree, selection.object_format); const blob = oid(reply.blob, selection.object_format);
  integer(reply.graph_commits, 'ancestry count', 1, HISTORY_LIMITS.commits);
  // Older servers loaded the full DAG and omitted this field. An explicit
  // traversal must be recognized; unknown semantics cannot become a count claim.
  const traversal = reply.traversal === undefined ? 'full-dag-v1' : reply.traversal;
  if (!['full-dag-v1', 'line-frontier-v1'].includes(traversal)) fail('Invalid blame traversal.');
  integer(reply.comparisons, 'line comparisons', 0, HISTORY_LIMITS.comparisons);
  if (reply.max_diff_work !== 1000000 || !Array.isArray(reply.algorithms) || reply.algorithms.length > HISTORY_LIMITS.comparisons ||
      new Set(reply.algorithms).size !== reply.algorithms.length) fail('Invalid blame work report.');
  for (const algorithm of reply.algorithms) text(algorithm, 128, 'diff algorithm', true);
  const content = unhex(reply.content_hex, HISTORY_LIMITS.blob);
  if (content.includes(0)) fail('Binary content is outside native line blame.');
  integer(reply.content_byte_start, 'content offset', 0, HISTORY_LIMITS.blob - content.length);
  if (!Array.isArray(reply.origins) || reply.origins.length > HISTORY_LIMITS.commits) fail('Invalid origin set.');
  const origins = new Map(); let metadata = 0, last = '';
  for (const row of reply.origins) {
    if (typeof row?.body_hex !== 'string' || (metadata += row.body_hex.length / 2) > HISTORY_LIMITS.metadata) fail('Origin metadata budget exceeded.');
    const origin = await commitRecord(row, selection.object_format, crypto, check);
    if (origin.id <= last) fail('Unordered or duplicate blame origins.'); last = origin.id; origins.set(origin.id, origin);
  }
  let cursor = reply.content_byte_start; const used = new Set(), lines = [];
  for (let i = 0; i < reply.lines.length; i++) {
    check(); const line = record(reply.lines[i]);
    if (line.line !== query.first + i || line.byte_start !== cursor) fail('Gap in attributed content.');
    integer(line.byte_end, 'line end', cursor + 1, reply.content_byte_start + content.length);
    integer(line.origin_line, 'origin line', 0, HISTORY_LIMITS.lines - 1);
    integer(line.origin_byte_start, 'origin byte offset', 0, HISTORY_LIMITS.blob);
    integer(line.origin_byte_end, 'origin byte end', line.origin_byte_start + 1, HISTORY_LIMITS.blob);
    const origin = oid(line.origin_commit, selection.object_format), originBlob = oid(line.origin_blob, selection.object_format);
    if (!origins.has(origin) || line.byte_end - cursor !== line.origin_byte_end - line.origin_byte_start) fail('Invalid line origin.');
    const bytes = content.subarray(cursor - reply.content_byte_start, line.byte_end - reply.content_byte_start);
    if (bytes.subarray(0, bytes.length - 1).includes(10) || (line.line + 1 < reply.total_lines && bytes.at(-1) !== 10)) fail('Attribution row is not exactly one native line.');
    lines.push({ ...line, origin_commit: origin, origin_blob: originBlob, content_hex: hex(bytes) });
    cursor = line.byte_end; used.add(origin);
  }
  if (cursor !== reply.content_byte_start + content.length || used.size !== origins.size) fail('Unused origins or unattributed content.');
  if (query.first === 0 && reply.content_byte_start !== 0) fail('Full-prefix blame has an offset.');
  const full = query.first === 0 && reply.end_line === reply.total_lines;
  if (full && await nativeHash('blob', content, selection.object_format, crypto) !== blob) fail('Complete blame contents do not match the native blob.');
  check(); return { selection, query, lines, origins: [...origins.values()], total: reply.total_lines, fullBlobVerified: full, traversal, raw: reply };
}
export async function historicalPage(reply, selection, query, crypto, check) {
  readOnly(reply);
  if (reply.schema_version !== 1 || reply.type !== 'historical_source' || reply.selection !== 'visible-ref-ancestor-v1' ||
      oid(reply.source_ref_tip, selection.object_format) !== selection.tip || oid(reply.at_commit, selection.object_format) !== query.commit) fail('Historical ancestor selection changed.');
  const source = record(reply.source);
  selected(source, selection, selection, query.commit);
  if (source.path_hex !== query.path_hex) fail('Historical path changed.');
  const object = oid(source.object_id, selection.object_format), tree = oid(source.root_tree, selection.object_format); opaque(source.source_rcr);
  if (query.kind === 'tree') {
    if (source.type !== 'source_tree' || source.after_hex !== query.after || source.limit !== query.limit ||
        !Array.isArray(source.entries) || source.entries.length > query.limit || (query.path_hex === null && object !== tree)) fail('Invalid historical directory.');
    let last = query.after ?? '';
    for (const entry of source.entries) {
      bytePath(entry.name_hex);
      if (unhex(entry.name_hex).includes(47) || entry.name_hex <= last || !['file', 'executable', 'directory', 'symlink', 'gitlink'].includes(entry.kind)) fail('Invalid historical directory entry.');
      last = entry.name_hex; oid(entry.object_id, selection.object_format);
    }
    if (source.next_after_hex !== null && (source.entries.length !== query.limit || source.next_after_hex !== last)) fail('Invalid historical directory continuation.');
  } else {
    if (source.type !== 'source_blob' || source.offset !== query.offset || source.symlink_followed !== false ||
        !['file', 'executable', 'symlink'].includes(source.kind)) fail('Invalid historical file.');
    integer(source.total_bytes, 'historical file bytes', query.offset, 16 * 1024 * 1024);
    const bytes = unhex(source.content_hex, query.limit), end = query.offset + bytes.length;
    if (source.returned_bytes !== bytes.length || bytes.length !== Math.min(query.limit, source.total_bytes - query.offset) ||
        source.next_offset !== (end < source.total_bytes ? end : null)) fail('Incomplete historical file range.');
    if (query.offset === 0 && end === source.total_bytes && await nativeHash('blob', bytes, selection.object_format, crypto) !== object) fail('Historical bytes do not match their native object.');
  }
  check(); return { selection, query, source, raw: reply };
}

// The existing native reference-diff endpoint owns graph traversal and comparison.
// This consumer bounds and binds its complete report; it does not reimplement Git
// diff, prove ancestry, grant review authority, or execute a returned patch.
export const COMPARISON_LIMITS = Object.freeze({ max_tree_entries: 100000, max_changes: 512,
  max_text_files: 64, max_blob_bytes: 1024 * 1024, max_output_bytes: 2 * 1024 * 1024,
  max_hunks: 4096, max_diff_work: 1000000 });
function comparisonFields(value, fields) {
  record(value);
  if (Object.keys(value).length !== fields.length || fields.some(name => !Object.hasOwn(value, name))) fail('Incomplete or unsupported comparison fields.');
}
export function comparisonQuery(beforeRef, options = {}) {
  record(options);
  if (Object.keys(options).some(name => !['mode', 'expected_before', 'path_prefixes_hex'].includes(name))) fail('Unsupported comparison option.');
  const mode = options.mode ?? 'direct', paths = options.path_prefixes_hex ?? [];
  if (!['direct', 'merge-base'].includes(mode) || !Array.isArray(paths) || paths.length > 64) fail('Choose a bounded direct or merge-base comparison.');
  const prefixes = paths.map(value => bytePath(value)).sort();
  if (new Set(prefixes).size !== prefixes.length) fail('Duplicate comparison path prefix.');
  return { before_ref: fullRef(beforeRef), mode, expected_before: options.expected_before ?? null, path_prefixes_hex: prefixes };
}
const BLOB_MODES = new Set(['100644', '100755', '120000']);
function comparisonIdentity(value, algorithm) {
  if (value === null) return null;
  comparisonFields(value, ['object_id', 'mode']);
  if (!['040000', '100644', '100755', '120000', '160000'].includes(value.mode)) fail('Unsupported compared entry mode.');
  return { object_id: oid(value.object_id, algorithm), mode: value.mode };
}
function comparisonSpan(span, encoded, total, previous) {
  comparisonFields(span, ['byte_start', 'byte_end', 'line_start', 'line_count']);
  const bytes = unhex(encoded, COMPARISON_LIMITS.max_blob_bytes);
  integer(span.byte_start, 'hunk byte start', previous.bytes, total);
  integer(span.byte_end, 'hunk byte end', span.byte_start, total);
  integer(span.line_start, 'hunk line start', previous.lines, span.byte_start);
  integer(span.line_count, 'hunk line count');
  const count = bytes.reduce((n, byte) => n + Number(byte === 10), 0) + Number(bytes.length > 0 && bytes.at(-1) !== 10);
  if (span.byte_end - span.byte_start !== bytes.length || count !== span.line_count ||
      !Number.isSafeInteger(span.line_start + count) || (span.byte_start === 0 && span.line_start !== 0) ||
      (bytes.length > 0 && span.byte_end < total && bytes.at(-1) !== 10) || bytes.includes(0)) fail('Invalid exact comparison hunk.');
  return { bytes: span.byte_end, lines: span.line_start + count, payload: bytes.length };
}
export function comparisonPage(reply, selection, query, check = () => {}) {
  check(); readOnly(reply);
  comparisonFields(reply, ['type', 'schema_version', 'profile', 'tenant_id', 'repository_id', 'repository_incarnation',
    'object_format', 'source_head', 'snapshot_token', 'mode', 'pull_request', 'read_only', 'transaction_created',
    'published', 'approval_created', 'complete', 'line_origin', 'context_lines', 'before_ref_hex', 'after_ref_hex',
    'requested_before', 'requested_after', 'compared_before', 'before_tree', 'after_tree', 'entry_count', 'path_prefixes_hex', 'entries']);
  const scope = binding(reply, selection.scope), head = snapshot(reply.snapshot_token), algorithm = selection.object_format;
  opaque(reply.source_head);
  const before = oid(reply.requested_before, algorithm), after = oid(reply.requested_after, algorithm), base = oid(reply.compared_before, algorithm);
  const beforeTree = oid(reply.before_tree, algorithm), afterTree = oid(reply.after_tree, algorithm);
  if (reply.type !== 'source_diff' || reply.profile !== 'native-tree-review-v1' || reply.pull_request !== null ||
      reply.approval_created !== false || reply.complete !== true || reply.line_origin !== 0 || reply.context_lines !== 3 ||
      scope.format !== algorithm || head !== selection.head || reply.mode !== query.mode ||
      reply.before_ref_hex !== referenceHex(query.before_ref) || reply.after_ref_hex !== referenceHex(selection.ref) ||
      after !== selection.tip || (referenceHex(query.before_ref) === referenceHex(selection.ref) && before !== after) ||
      (before === after && base !== before) || (query.expected_before !== null && before !== query.expected_before) ||
      (query.mode === 'direct' && base !== before) ||
      JSON.stringify(reply.path_prefixes_hex) !== JSON.stringify(query.path_prefixes_hex)) fail('Comparison changed its exact references, tips, snapshot or profile.');
  if (!Array.isArray(reply.entries) || reply.entries.length > COMPARISON_LIMITS.max_changes || reply.entry_count !== reply.entries.length ||
      (beforeTree === afterTree && reply.entries.length !== 0) || (base === after && beforeTree !== afterTree)) fail('Incomplete or contradictory comparison.');
  let previous = '', payload = 0, hunks = 0, texts = 0;
  const charge = amount => { payload += amount; if (payload > COMPARISON_LIMITS.max_output_bytes) fail('Comparison payload limit exceeded.'); };
  const entries = [];
  for (const entry of reply.entries) {
    check();
    const isRenamed = entry?.kind === 'renamed';
    comparisonFields(entry, isRenamed
      ? ['path_hex', 'previous_path_hex', 'similarity_percent', 'kind', 'before', 'after', 'content']
      : ['path_hex', 'kind', 'before', 'after', 'content']);
    bytePath(entry.path_hex);
    if (entry.path_hex <= previous || (query.path_prefixes_hex.length && !query.path_prefixes_hex.some(prefix =>
      entry.path_hex === prefix || entry.path_hex.startsWith(`${prefix}2f`)))) fail('Comparison path order or filter changed.');
    previous = entry.path_hex; charge(entry.path_hex.length / 2);
    if (isRenamed) {
      bytePath(entry.previous_path_hex);
      if (entry.previous_path_hex === entry.path_hex || (query.path_prefixes_hex.length && !query.path_prefixes_hex.some(prefix =>
        entry.previous_path_hex === prefix || entry.previous_path_hex.startsWith(`${prefix}2f`)))) fail('Rename previous path order or filter changed.');
      integer(entry.similarity_percent, 'rename similarity percent', 1, 100);
      charge(entry.previous_path_hex.length / 2);
    }
    const a = comparisonIdentity(entry.before, algorithm), b = comparisonIdentity(entry.after, algorithm);
    const regularFile = side => side !== null && ['100644', '100755'].includes(side.mode);
    const kind = isRenamed && regularFile(a) && regularFile(b) ? 'renamed'
      : a === null && b !== null ? 'added' : a !== null && b === null ? 'deleted' : a && b
      ? (Number.parseInt(a.mode, 8) & 0o170000) !== (Number.parseInt(b.mode, 8) & 0o170000) ? 'type_changed'
        : a.mode !== b.mode ? 'mode_changed' : a.object_id !== b.object_id ? 'modified' : null : null;
    if (kind === null || entry.kind !== kind) fail('Comparison change kind contradicts entry identities.');
    const content = record(entry.content), aBlob = a !== null && BLOB_MODES.has(a.mode), bBlob = b !== null && BLOB_MODES.has(b.mode);
    if (['identical', 'object_only'].includes(content.kind)) {
      comparisonFields(content, ['kind']);
      if (content.kind === 'identical' ? !aBlob || !bBlob || a.object_id !== b.object_id : aBlob || bBlob) fail('Invalid object-only comparison.');
    } else if (['binary', 'text'].includes(content.kind)) {
      comparisonFields(content, content.kind === 'binary' ? ['kind', 'before_bytes', 'after_bytes']
        : ['kind', 'algorithm', 'additions', 'deletions', 'before_bytes', 'after_bytes', 'hunks']);
      for (const field of ['before_bytes', 'after_bytes']) integer(content[field], 'compared blob bytes', 0, COMPARISON_LIMITS.max_blob_bytes);
      if ((!aBlob && content.before_bytes !== 0) || (!bBlob && content.after_bytes !== 0) || (!aBlob && !bBlob)) fail('Blob sizes disagree with compared objects.');
      if (content.kind === 'text') {
        text(content.algorithm, 128, 'comparison algorithm', true);
        integer(content.additions, 'line additions', 0, content.after_bytes); integer(content.deletions, 'line deletions', 0, content.before_bytes);
        if (++texts > COMPARISON_LIMITS.max_text_files || !Array.isArray(content.hunks) ||
            (hunks += content.hunks.length) > COMPARISON_LIMITS.max_hunks) fail('Comparison text or hunk limit exceeded.');
        let old = { bytes: 0, lines: 0 }, next = { bytes: 0, lines: 0 };
        for (const hunk of content.hunks) {
          check(); comparisonFields(hunk, ['old', 'new', 'before_hex', 'after_hex']);
          old = comparisonSpan(hunk.old, hunk.before_hex, content.before_bytes, old);
          next = comparisonSpan(hunk.new, hunk.after_hex, content.after_bytes, next);
          charge(old.payload + next.payload);
        }
      }
    } else fail('Unknown comparison content is not an empty diff.');
    entries.push({ ...entry, before: a, after: b });
  }
  check();
  return { selection, query: { ...query, expected_before: before }, before, after, base,
    beforeTree, afterTree, entries, raw: reply };
}
